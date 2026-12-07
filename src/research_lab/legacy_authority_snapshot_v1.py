"""Bounded private audit of supplied legacy SQLite bytes; never an importer.

No paths, Runtime, mutation operators, credentials, network or external artifact
reads. A matching hash is an integrity check, not source authentication. Original
event hashes are checked with the original pure Python codec, not a Rust codec.
Relational rows are validated and accounted, never claimed to be event replay.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, fields
import hashlib
import json
import math
import sqlite3
from typing import Any

from .contracts import canonical_json


LEGACY_CODEC_PROFILE = "python_canonical_json_utf8_v1"
PROFILE = "legacy_authority_snapshot_audit_v1"
ZERO_HEAD = "0" * 64
MAX_MONEY = 9_000_000_000_000_000_000
ACTIVE = frozenset({"dispatching", "running", "uncertain"})
TERMINAL = frozenset({"completed", "failed", "refused", "cancelled_unsent"})
STATUSES = ACTIVE | TERMINAL | {"queued"}
CAPACITIES = {"cpu": 2, "gpu": 1, "investigator": 2, "deployment_control": 1}

# Intentionally fixed, not imported from an executable historical coordinator.
# A source-level fixture compares this exact text with the qualified Runtime.
LEGACY_SCHEMA_SQL = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
 kind TEXT NOT NULL, payload TEXT NOT NULL, previous_hash TEXT NOT NULL,
 hash TEXT UNIQUE NOT NULL, created_at REAL NOT NULL);
CREATE TABLE commands(id TEXT PRIMARY KEY, request_hash TEXT NOT NULL, response TEXT NOT NULL);
CREATE TABLE specifications(id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE executions(id TEXT PRIMARY KEY, spec_id TEXT NOT NULL REFERENCES specifications(id),
 resource TEXT NOT NULL, status TEXT NOT NULL, reservation_nano_usd INTEGER NOT NULL,
 original_reservation_nano_usd INTEGER NOT NULL, settled_spend_nano_usd INTEGER,
 investigator_id TEXT, accepted_result_id TEXT, replication_of TEXT REFERENCES executions(id),
 needs_reconciliation INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL);
CREATE TABLE attempts(id TEXT PRIMARY KEY, execution_id TEXT NOT NULL REFERENCES executions(id),
 ordinal INTEGER NOT NULL, status TEXT NOT NULL, worker_id TEXT, lease_expires_at REAL,
 created_at REAL NOT NULL, reservation_nano_usd INTEGER NOT NULL,
 settled INTEGER NOT NULL DEFAULT 0, UNIQUE(execution_id,ordinal));
CREATE TABLE artifacts(sha256 TEXT PRIMARY KEY, size_bytes INTEGER NOT NULL,
 media_type TEXT NOT NULL, visibility TEXT NOT NULL, purpose TEXT NOT NULL);
CREATE TABLE outcomes(id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL REFERENCES attempts(id),
 status TEXT NOT NULL, receipt TEXT NOT NULL, artifacts TEXT NOT NULL,
 fingerprint TEXT NOT NULL, accepted INTEGER NOT NULL, anomaly INTEGER NOT NULL,
 actual_cost_nano_usd INTEGER, created_at REAL NOT NULL, UNIQUE(attempt_id,fingerprint));
CREATE UNIQUE INDEX accepted_execution_result ON executions(accepted_result_id)
 WHERE accepted_result_id IS NOT NULL;
CREATE TABLE questions(id TEXT PRIMARY KEY, text TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE branches(id TEXT PRIMARY KEY, question_id TEXT NOT NULL REFERENCES questions(id),
 parent_branch_id TEXT REFERENCES branches(id), title TEXT NOT NULL,
 provider TEXT, created_at REAL NOT NULL);
CREATE TABLE records(id TEXT PRIMARY KEY, branch_id TEXT NOT NULL REFERENCES branches(id),
 body TEXT NOT NULL, needs_reassessment INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL);
CREATE TABLE branch_evidence(branch_id TEXT NOT NULL REFERENCES branches(id),
 sha256 TEXT NOT NULL REFERENCES artifacts(sha256), PRIMARY KEY(branch_id,sha256));
CREATE TABLE branch_records(branch_id TEXT NOT NULL REFERENCES branches(id),
 record_id TEXT NOT NULL REFERENCES records(id), PRIMARY KEY(branch_id,record_id));
CREATE TABLE models(id TEXT PRIMARY KEY, body TEXT NOT NULL, created_at REAL NOT NULL);
"""
PINNED_STORAGE_SCHEMA_SHA256 = hashlib.sha256(LEGACY_SCHEMA_SQL.encode("utf-8")).hexdigest()
TABLES = ("meta", "events", "commands", "specifications", "executions", "attempts",
          "artifacts", "outcomes", "questions", "branches", "records", "branch_evidence",
          "branch_records", "models", "sqlite_sequence")
QUALIFIED_COMMAND_KINDS = frozenset({
    "authority.installed", "execution.submitted", "attempt.claimed", "runtime.pause_changed",
    "artifact.registered", "attempt.outcome_recorded", "attempt.reconciled", "recovery.authorized",
    "execution.settled", "question.created", "branch.created", "record.published",
    "model.published", "storage.recovered",
})


class SnapshotAuditError(ValueError):
    """Fixed diagnostic, without private source values or SQLite error text."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class AuditLimits:
    max_database_bytes: int = 128 * 1024 * 1024
    max_total_rows: int = 100_000
    max_cell_bytes: int = 16 * 1024 * 1024
    max_json_depth: int = 64
    max_report_bytes: int = 64 * 1024 * 1024
    max_vm_steps: int = 20_000_000


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise SnapshotAuditError(code)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _digest(value: Any) -> str:
    return _sha(canonical_json(value))


def _is_sha(value: Any) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _text(value: Any, code: str, *, maximum: int = 4096) -> str:
    _require(type(value) is str and 0 < len(value.encode("utf-8")) <= maximum and "\x00" not in value, code)
    return value


def _integer(value: Any, code: str, *, maximum: int = MAX_MONEY) -> int:
    _require(type(value) is int and 0 <= value <= maximum, code)
    return value


def _flag(value: Any, code: str) -> bool:
    _require(type(value) is int and value in (0, 1), code)
    return bool(value)


def _json(text: Any, limits: AuditLimits) -> Any:
    _require(type(text) is str and len(text.encode("utf-8")) <= limits.max_cell_bytes, "invalid_json_cell")

    def pairs(items):
        value = {}
        for key, item in items:
            _require(key not in value, "duplicate_json_key")
            value[key] = item
        return value

    def constant(_value):
        raise SnapshotAuditError("nonfinite_json")

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
        stack = [(value, 0)]
        while stack:
            item, depth = stack.pop()
            _require(depth <= limits.max_json_depth, "json_depth_exceeded")
            if type(item) is float:
                _require(math.isfinite(item), "nonfinite_json")
            elif type(item) is dict:
                stack.extend((child, depth + 1) for child in item.values())
            elif type(item) is list:
                stack.extend((child, depth + 1) for child in item)
        canonical_json(value)  # Reject lone surrogates and unsupported numeric encodings.
        return value
    except (ValueError, UnicodeError, RecursionError, OverflowError) as exc:
        if isinstance(exc, SnapshotAuditError):
            raise
        raise SnapshotAuditError("invalid_json_cell") from None


def _cell(value: Any, limits: AuditLimits) -> list[Any]:
    if type(value) is str:
        _require(len(value.encode("utf-8")) <= limits.max_cell_bytes, "cell_limit_exceeded")
        return ["text", value]
    if type(value) is bytes:
        _require(len(value) <= limits.max_cell_bytes, "cell_limit_exceeded")
        return ["blob", value.hex()]
    if value is None:
        return ["null", None]
    if type(value) is int:
        return ["integer", value]
    _require(type(value) is float and math.isfinite(value), "invalid_sqlite_scalar")
    return ["real", value]


def _schema(connection: sqlite3.Connection) -> list[tuple]:
    return connection.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name,tbl_name"
    ).fetchmany(129)


def _shape(connection: sqlite3.Connection) -> dict[str, Any]:
    # Names are the fixed profile list, never taken from the supplied database.
    return {name: {
        "columns": connection.execute(f'PRAGMA main.table_xinfo("{name}")').fetchmany(129),
        "foreign_keys": connection.execute(f'PRAGMA main.foreign_key_list("{name}")').fetchmany(129),
        "indexes": connection.execute(f'PRAGMA main.index_list("{name}")').fetchmany(129),
    } for name in TABLES}


def _read_tables(connection: sqlite3.Connection, limits: AuditLimits) -> tuple[dict, list]:
    tables, inventory, total = {}, [], 0
    for name in TABLES:
        cursor = connection.execute(f'SELECT * FROM "{name}"')
        columns = [item[0] for item in cursor.description]
        rows = cursor.fetchmany(limits.max_total_rows - total + 1)
        total += len(rows)
        _require(total <= limits.max_total_rows, "row_limit_exceeded")
        hashes = sorted(_digest([_cell(cell, limits) for cell in row]) for row in rows)
        inventory.append({"table": name, "columns": columns, "row_count": len(rows),
                          "rows_sha256": _digest(hashes)})
        tables[name] = [dict(zip(columns, row)) for row in rows]
    return tables, inventory


def _verify_events(tables: dict, limits: AuditLimits, unresolved: list) -> dict:
    previous, by_head, outcome_events = ZERO_HEAD, {}, {}
    for sequence, row in enumerate(sorted(tables["events"], key=lambda r: r["seq"]), 1):
        _require(type(row["seq"]) is int and row["seq"] == sequence, "event_sequence_invalid")
        _text(row["id"], "event_id_invalid")
        _text(row["kind"], "event_kind_invalid")
        _require(type(row["created_at"]) is float and math.isfinite(row["created_at"]), "event_time_invalid")
        payload = _json(row["payload"], limits)
        _require(type(payload) is dict, "event_payload_invalid")
        event = {"seq": sequence, "id": row["id"], "kind": row["kind"], "payload": payload,
                 "previous_hash": row["previous_hash"], "created_at": row["created_at"]}
        calculated = _digest(event)
        _require(row["previous_hash"] == previous and row["hash"] == calculated, "event_chain_invalid")
        by_head[calculated] = event
        if row["kind"] in {"attempt.outcome_recorded", "attempt.reconciled"}:
            result = payload.get("result")
            _require(type(result) is dict and type(result.get("outcome_id")) is str, "outcome_event_invalid")
            outcome_events.setdefault(result["outcome_id"], []).append(event)
        previous = calculated
    _require(bool(by_head), "missing_initial_event")
    first = next(iter(by_head.values()))
    _require(first["kind"] == "runtime.initialized", "missing_initial_event")
    _require(type(first["payload"].get("schema_version")) is int and first["payload"]["schema_version"] == 1 and
             first["payload"].get("storage_schema_digest") == PINNED_STORAGE_SCHEMA_SHA256,
             "initial_schema_invalid")
    command_joins = 0
    for row in tables["commands"]:
        _text(row["id"], "command_id_invalid")
        _require(_is_sha(row["request_hash"]), "command_hash_invalid")
        response = _json(row["response"], limits)
        _require(type(response) is dict and _is_sha(response.get("head")), "command_response_invalid")
        event = by_head.get(response["head"])
        _require(event is not None and "result" in event["payload"], "command_event_missing")
        without_head = {key: value for key, value in response.items() if key != "head"}
        _require(canonical_json(without_head) == canonical_json(event["payload"]["result"]),
                 "command_result_mismatch")
        if event["kind"] in QUALIFIED_COMMAND_KINDS:
            request = {"kind": event["kind"], "payload": {
                key: value for key, value in event["payload"].items() if key != "result"}}
            _require(row["request_hash"] == _digest(request), "command_request_mismatch")
        else:
            unresolved.append({"code": "unqualified_command_request_profile", "command_id": row["id"],
                               "event_id": event["id"], "kind": event["kind"]})
        command_joins += 1
    return {"event_head": previous, "event_count": len(by_head), "command_event_joins": command_joins,
            "outcome_events": outcome_events}


def _meta(tables: dict, limits: AuditLimits, unresolved: list) -> tuple[dict, dict]:
    values, identities = {}, []
    expected = {"schema_version", "storage_schema_digest", "budget_nano_usd", "authority", "paused"}
    unknown = []
    for row in sorted(tables["meta"], key=lambda item: item["key"]):
        key = _text(row["key"], "meta_key_invalid")
        raw = row["value"]
        parsed = _json(raw, limits)
        identities.append({"key": key, "value_sha256": _sha(raw.encode("utf-8")),
                           "value_bytes": len(raw.encode("utf-8"))})
        if key in expected:
            values[key] = parsed
        else:
            unknown.append(key)
            category = "unknown"
            for prefix, label in (
                ("fixed.role.target.fence.v1:", "target_fence"),
                ("fixed.role.target.fence.v2:", "target_fence"),
                ("fixed.role.effect.ownership.v1:", "effect_ownership"),
                ("fixed.role.effect.ownership.v2:", "effect_ownership"),
                ("deployment.control.", "deployment_policy"),
                ("investigator.session:", "investigator_session"),
            ):
                if key.startswith(prefix):
                    category = label
                    break
            unresolved.append({"code": "uninterpreted_meta", "key": key, "category": category})
    _require(set(values) == expected, "required_meta_missing")
    _require(type(values["schema_version"]) is int and values["schema_version"] == 1 and
             values["storage_schema_digest"] == PINNED_STORAGE_SCHEMA_SHA256, "meta_schema_invalid")
    _require(type(values["paused"]) is bool, "pause_value_invalid")
    ceiling = _integer(values["budget_nano_usd"], "ceiling_invalid")
    authority = values["authority"]
    released = 0
    if authority is not None:
        _require(type(authority) is dict and authority.get("released") is True, "authority_invalid")
        _text(authority.get("source"), "authority_invalid")
        _text(authority.get("ref"), "authority_invalid")
        released = _integer(authority.get("budget_nano_usd"), "released_amount_invalid")
        _require(released <= ceiling, "released_exceeds_ceiling")
    return {"ceiling": ceiling, "released": released, "paused": values["paused"],
            "installed": authority is not None}, {
        "count": len(identities), "inventory_sha256": _digest(identities),
        "identities": identities, "unresolved_keys": unknown}


def _artifacts(tables: dict) -> dict:
    inventory = sorted(tables["artifacts"], key=lambda row: row["sha256"])
    for row in inventory:
        _require(_is_sha(row["sha256"]), "artifact_digest_invalid")
        _integer(row["size_bytes"], "artifact_size_invalid")
        for key in ("media_type", "visibility", "purpose"):
            _text(row[key], "artifact_metadata_invalid")
    return {"count": len(inventory), "inventory_sha256": _digest(inventory), "inventory": inventory,
            "file_presence_verified": False, "content_bytes_verified": False}


def _relations_and_accounting(tables: dict, meta: dict, event_check: dict,
                             limits: AuditLimits, unresolved: list) -> tuple[dict, dict]:
    specs = {}
    for row in tables["specifications"]:
        body = _json(row["body"], limits)
        _require(type(body) is dict and row["id"] == "spec_" + _digest(body), "specification_identity_invalid")
        specs[row["id"]] = body
    runs = {row["id"]: row for row in tables["executions"]}
    attempts = {row["id"]: row for row in tables["attempts"]}
    outcomes = {row["id"]: row for row in tables["outcomes"]}
    artifacts = {row["sha256"] for row in tables["artifacts"]}
    by_run = {key: [] for key in runs}
    by_attempt = {key: [] for key in attempts}
    for row in tables["attempts"]:
        _text(row["id"], "attempt_identity_invalid")
        _require(row["execution_id"] in runs, "attempt_owner_missing")
        _require(type(row["ordinal"]) is int and row["ordinal"] > 0, "attempt_ordinal_invalid")
        _integer(row["reservation_nano_usd"], "attempt_reservation_invalid")
        _flag(row["settled"], "attempt_settled_invalid")
        _text(row["status"], "attempt_status_invalid")
        if row["worker_id"] is not None:
            _text(row["worker_id"], "worker_identity_invalid")
        if row["lease_expires_at"] is not None:
            _require(type(row["lease_expires_at"]) is float and math.isfinite(row["lease_expires_at"]),
                     "lease_value_invalid")
        _require(type(row["created_at"]) is float and math.isfinite(row["created_at"]), "attempt_time_invalid")
        _require(not row["settled"] or row["status"] not in ACTIVE | {"queued"}, "settled_active_attempt")
        if row["status"] not in STATUSES:
            unresolved.append({"code": "unknown_attempt_status", "attempt_id": row["id"], "status": row["status"]})
        by_run[row["execution_id"]].append(row)
    for row in tables["outcomes"]:
        _text(row["id"], "outcome_identity_invalid")
        _require(row["attempt_id"] in attempts, "outcome_owner_missing")
        _text(row["status"], "outcome_status_invalid")
        _require(_is_sha(row["fingerprint"]), "outcome_fingerprint_invalid")
        _flag(row["accepted"], "outcome_accepted_invalid")
        _flag(row["anomaly"], "outcome_anomaly_invalid")
        _require(not row["accepted"] or (row["status"] == "completed" and not row["anomaly"]),
                 "accepted_outcome_invalid")
        if row["actual_cost_nano_usd"] is not None:
            _integer(row["actual_cost_nano_usd"], "outcome_cost_invalid")
        receipt, refs = _json(row["receipt"], limits), _json(row["artifacts"], limits)
        _require(type(refs) is list and all(_is_sha(ref) and ref in artifacts for ref in refs),
                 "outcome_artifact_reference_invalid")
        joined = event_check["outcome_events"].get(row["id"], [])
        for event in joined:
            payload = {key: value for key, value in event["payload"].items() if key != "result"}
            _require(set(payload) == {"attempt_id", "status", "receipt", "artifacts", "actual_cost_nano_usd"},
                     "outcome_event_shape_invalid")
            original_refs = payload["artifacts"]
            _require(type(original_refs) is list, "outcome_event_artifacts_invalid")
            normalized = [ref.get("sha256") if type(ref) is dict else ref for ref in original_refs]
            _require(_digest(payload) == row["fingerprint"] and payload["attempt_id"] == row["attempt_id"] and
                     payload["status"] == row["status"] and
                     canonical_json(payload["receipt"]) == canonical_json(receipt) and normalized == refs and
                     canonical_json(payload["actual_cost_nano_usd"]) == canonical_json(row["actual_cost_nano_usd"]),
                     "outcome_event_mismatch")
        if not joined:
            unresolved.append({"code": "outcome_without_qualified_event", "outcome_id": row["id"]})
        if row["status"] not in STATUSES:
            unresolved.append({"code": "unknown_outcome_status", "outcome_id": row["id"], "status": row["status"]})
        by_attempt[row["attempt_id"]].append(row)
    for outcome_id in event_check["outcome_events"]:
        _require(outcome_id in outcomes, "outcome_event_row_missing")
    occupancy = {resource: {"active_attempt_ids": [], "potentially_active_attempt_ids": [],
                           "active_count": 0, "limit": capacity, "over_capacity": False}
                 for resource, capacity in CAPACITIES.items()}
    unknown_occupancy = {}
    ledger, nominal, debit, effective = [], 0, 0, 0
    for row in sorted(runs.values(), key=lambda item: item["id"]):
        identifier = _text(row["id"], "execution_identity_invalid")
        _require(row["spec_id"] in specs, "execution_specification_missing")
        _text(row["resource"], "execution_resource_invalid")
        _text(row["status"], "execution_status_invalid")
        reservation = _integer(row["reservation_nano_usd"], "execution_reservation_invalid")
        _integer(row["original_reservation_nano_usd"], "original_reservation_invalid")
        settled_spend = row["settled_spend_nano_usd"]
        if settled_spend is not None:
            _integer(settled_spend, "settled_spend_invalid")
        _flag(row["needs_reconciliation"], "reconciliation_flag_invalid")
        if row["investigator_id"] is not None:
            _text(row["investigator_id"], "investigator_identity_invalid")
        run_attempts = sorted(by_run[identifier], key=lambda item: item["ordinal"])
        _require(bool(run_attempts) and [item["ordinal"] for item in run_attempts] == list(range(1, len(run_attempts) + 1)),
                 "execution_attempt_sequence_invalid")
        if row["status"] not in STATUSES:
            unresolved.append({"code": "unknown_execution_status", "execution_id": identifier, "status": row["status"]})
        if row["resource"] not in CAPACITIES:
            unresolved.append({"code": "unknown_resource", "execution_id": identifier, "resource": row["resource"]})
        _require(row["replication_of"] is None or
                 (row["replication_of"] in runs and row["replication_of"] != identifier and
                  runs[row["replication_of"]]["spec_id"] == row["spec_id"]), "replication_reference_invalid")
        if row["accepted_result_id"] is not None:
            accepted = outcomes.get(row["accepted_result_id"])
            _require(accepted is not None and accepted["accepted"] == 1 and
                     attempts[accepted["attempt_id"]]["execution_id"] == identifier, "accepted_result_owner_invalid")
        accepted_ids = [outcome["id"] for attempt in run_attempts for outcome in by_attempt[attempt["id"]]
                        if outcome["accepted"]]
        _require(len(accepted_ids) <= 1 and
                 (not accepted_ids or accepted_ids == [row["accepted_result_id"]]), "accepted_result_link_invalid")
        known_sum, settled_known, unsettled, attempt_reports = 0, 0, 0, []
        for attempt in run_attempts:
            costs = [outcome["actual_cost_nano_usd"] for outcome in by_attempt[attempt["id"]]
                     if outcome["actual_cost_nano_usd"] is not None]
            known = max(costs) if costs else None
            known_sum += known or 0
            if attempt["settled"]:
                _require(settled_spend is not None, "settled_attempt_without_debit")
                settled_known += known or 0
            else:
                unsettled += max(attempt["reservation_nano_usd"], known or 0)
            entry = occupancy.get(row["resource"])
            if entry is None:
                entry = unknown_occupancy.setdefault(row["resource"], {
                    "active_attempt_ids": [], "potentially_active_attempt_ids": [], "active_count": 0,
                    "limit": None, "over_capacity": None})
            if attempt["status"] in ACTIVE:
                entry["active_attempt_ids"].append(attempt["id"])
            elif attempt["status"] not in STATUSES:
                entry["potentially_active_attempt_ids"].append(attempt["id"])
            attempt_reports.append({"attempt_id": attempt["id"], "ordinal": attempt["ordinal"],
                "status": attempt["status"], "worker_id": attempt["worker_id"],
                "lease_expires_at": attempt["lease_expires_at"],
                "reservation_nano_usd": attempt["reservation_nano_usd"], "settled": bool(attempt["settled"]),
                "known_cost_nano_usd": known,
                "outcome_ids": sorted(outcome["id"] for outcome in by_attempt[attempt["id"]])})
        hold = max(reservation, unsettled + max(0, settled_known - (settled_spend or 0)))
        nominal += reservation
        debit += settled_spend or 0
        effective += hold
        ledger.append({"execution_id": identifier, "specification_id": row["spec_id"],
            "resource": row["resource"], "status": row["status"],
            "original_reservation_nano_usd": row["original_reservation_nano_usd"],
            "reservation_nano_usd": reservation, "settled_spend_nano_usd": settled_spend,
            "known_cost_nano_usd": known_sum, "settled_known_nano_usd": settled_known,
            "unsettled_nano_usd": unsettled, "effective_hold_nano_usd": hold,
            "needs_reconciliation": bool(row["needs_reconciliation"]),
            "accepted_result_id": row["accepted_result_id"], "replication_of": row["replication_of"],
            "investigator_id": row["investigator_id"], "attempts": attempt_reports})
    for entry in [*occupancy.values(), *unknown_occupancy.values()]:
        entry["active_attempt_ids"].sort()
        entry["potentially_active_attempt_ids"].sort()
        entry["active_count"] = len(entry["active_attempt_ids"])
        entry["potentially_active_count"] = len(entry["potentially_active_attempt_ids"])
        entry["capacity_interpretation_complete"] = entry["limit"] is not None and not entry["potentially_active_count"]
        if entry["limit"] is not None:
            entry["over_capacity"] = entry["active_count"] > entry["limit"]
    occupancy["unknown_resources"] = unknown_occupancy
    return {"ceiling_nano_usd": meta["ceiling"], "released_nano_usd": meta["released"],
            "nominal_hold_nano_usd": nominal, "effective_hold_nano_usd": effective,
            "settled_debit_nano_usd": debit, "available_nano_usd": min(meta["ceiling"], meta["released"]) - effective - debit,
            "unreserved_liability_nano_usd": effective - nominal, "executions": ledger,
            "spendable_authority_installed": False}, occupancy


def audit_snapshot(database_bytes: bytes, *, expected_database_sha256: str,
                   expected_storage_schema_sha256: str, expected_codec: str = LEGACY_CODEC_PROFILE,
                   limits: AuditLimits = AuditLimits()) -> dict:
    """Audit an explicit private snapshot, with no filesystem or activation effects.

    Only the fixed source schema/codec is supported. Limits may be lowered, never
    raised above this profile. Returned private data is not investigator evidence.
    Unsupported WAL headers are rejected without rewriting any source byte.
    """
    _require(type(limits) is AuditLimits, "invalid_limits")
    maximum = AuditLimits()
    for field in fields(AuditLimits):
        value = getattr(limits, field.name)
        _require(type(value) is int and 0 < value <= getattr(maximum, field.name), "invalid_limits")
    _require(type(database_bytes) is bytes and 100 <= len(database_bytes) <= limits.max_database_bytes,
             "database_size_invalid")
    _require(_is_sha(expected_database_sha256) and _sha(database_bytes) == expected_database_sha256,
             "database_digest_mismatch")
    _require(expected_storage_schema_sha256 == PINNED_STORAGE_SCHEMA_SHA256 and
             expected_codec == LEGACY_CODEC_PROFILE, "unsupported_source_profile")
    _require(database_bytes[:16] == b"SQLite format 3\x00", "sqlite_header_invalid")
    _require(database_bytes[18:20] == b"\x01\x01", "unsupported_snapshot_mode")
    connection = None
    try:
        connection = sqlite3.connect(":memory:", isolation_level=None)
        connection.enable_load_extension(False)
        connection.deserialize(database_bytes)
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limits.max_cell_bytes)
        connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096)
        connection.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 128)
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA foreign_keys=ON")
        remaining = limits.max_vm_steps

        def progress():
            nonlocal remaining
            remaining -= 1000
            return int(remaining < 0)

        connection.set_progress_handler(progress, 1000)
        allowed_pragmas = {"trusted_schema", "query_only", "foreign_keys", "table_xinfo",
                           "foreign_key_list", "index_list", "integrity_check", "foreign_key_check"}

        def authorize(action, arg1, arg2, database, source):
            if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ):
                return sqlite3.SQLITE_OK if database in (None, "main") else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_PRAGMA and arg1 in allowed_pragmas:
                return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY

        connection.set_authorizer(authorize)
        schema = _schema(connection)
        with closing(sqlite3.connect(":memory:")) as reference:
            reference.executescript(LEGACY_SCHEMA_SQL)
            _require(schema == _schema(reference) and _shape(connection) == _shape(reference),
                     "actual_schema_mismatch")
        integrity = connection.execute("PRAGMA main.integrity_check(1)").fetchmany(2)
        _require(integrity == [("ok",)], "sqlite_integrity_failed")
        _require(not connection.execute("PRAGMA main.foreign_key_check").fetchmany(1), "foreign_key_violation")
        tables, row_inventory = _read_tables(connection, limits)
        unresolved = []
        meta, meta_report = _meta(tables, limits, unresolved)
        event_check = _verify_events(tables, limits, unresolved)
        accounting, occupancy = _relations_and_accounting(tables, meta, event_check, limits, unresolved)
        report = {"schema_version": 1, "profile": PROFILE, "private": True,
            "database_sha256": expected_database_sha256, "database_bytes": len(database_bytes),
            "logical_database_sha256": _digest({"schema": schema, "tables": row_inventory}),
            "source": {"schema_version": 1, "storage_schema_sha256": PINNED_STORAGE_SCHEMA_SHA256,
                       "codec": LEGACY_CODEC_PROFILE, "event_head": event_check["event_head"],
                       "event_count": event_check["event_count"],
                       "command_event_joins": event_check["command_event_joins"],
                       "paused": meta["paused"], "authority_present_in_snapshot": meta["installed"]},
            "tables": row_inventory, "accounting": accounting, "occupancy": occupancy,
            "artifacts": _artifacts(tables), "meta": meta_report, "unresolved": unresolved,
            "trust": {"database_hash_matched": True, "sqlite_integrity_verified": True,
                      "fixed_schema_verified": True, "original_event_chain_verified": True,
                      "source_authenticated": False, "relational_state_replayed": False,
                      "artifact_contents_verified": False, "external_liabilities_complete": False,
                      "fence_verified": False, "authority_activated": False, "dispatch_authorized": False},
            "limitations": ["Integrity and relational invariants do not authenticate the source.",
                "Custom legacy mutations and extension state were not semantically replayed.",
                "Legacy cost observations and settlements are retained facts, not verified provider invoices.",
                "Registered artifacts are an inventory only; no artifact files were inspected.",
                "All monetary values describe the archived ledger, not currently spendable funds.",
                "Unknown external charges, target fences and remote effects are not proved absent.",
                "Lease expiry is diagnostic and does not prove an attempt unsent."]}
        _require(len(canonical_json(report)) <= limits.max_report_bytes, "report_limit_exceeded")
        return report
    except SnapshotAuditError:
        raise
    except (sqlite3.Error, ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        raise SnapshotAuditError("snapshot_validation_failed") from None
    finally:
        if connection is not None:
            connection.close()
