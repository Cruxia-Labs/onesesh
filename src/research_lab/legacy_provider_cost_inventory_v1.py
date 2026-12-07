"""Redacted provider-cost inputs from already copied legacy SQLite bytes.

This extracts original metadata, not prices or a liability bound. The fixed
auditor/map run first. No Runtime, filesystem, artifact loader or transport is
available. Registered sizes and preparation limits do not verify request bytes;
public usage does not authenticate the private billing evidence it references.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import re
import sqlite3

from .contracts import canonical_json
from .legacy_obligation_map_v1 import map_snapshot
from .legacy_operation_inventory_v1 import digest, identity
from .legacy_operation_profiles_v1 import SOURCE_CONTRACTS

PROFILE = "legacy_provider_cost_inventory_v1"
MAX_OUTPUT = 2 * 1024 * 1024
MAX_ROWS = 4096
MAX_METADATA_BYTES = 16 * 1024 * 1024
PREFIXES = ("provider.policy:", "provider.preparation:", "provider.execution:")
EVENT_KINDS = ("provider.policy_installed", "provider.preparation_retained", "provider.billing_fact_authorized")
POLICY_FIELDS = set("schema_version policy_id route source_sha256 reservation_nano_usd max_request_bytes max_output_tokens timeout_seconds mode qualification_evidence transport_self_qualified".split())
PREPARATION_FIELDS = set("schema_version preparation_payload session_id request_session_version policy_id policy_sha256 request_sha256 execution_id attempt_id".split())
PAYLOAD_FIELDS = set("session_id policy_id expected_version max_output_tokens tools_sha256 system_sha256".split())


class ProviderCostInventoryError(ValueError):
    """A fixed diagnostic only; never original values or SQL error text."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _need(value, code):
    if not value:
        raise ProviderCostInventoryError(code)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _hash(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _int(value, minimum=0, maximum=2**63 - 1):
    return type(value) is int and minimum <= value <= maximum


def _text(value):
    return type(value) is str and 0 < len(value) <= 120


def _rows(raw):
    """Only fixed queries after the complete original audit has succeeded."""
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
        connection.enable_load_extension(False)
        connection.deserialize(raw)
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_METADATA_BYTES)
        connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096)
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        remaining = 2_000_000

        def progress():
            nonlocal remaining
            remaining -= 1000
            return int(remaining < 0)

        connection.set_progress_handler(progress, 1000)
        connection.set_authorizer(lambda action, a, b, db, source:
            sqlite3.SQLITE_OK if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ)
            and db in (None, "main") else sqlite3.SQLITE_DENY)

        def rows(query, params=()):
            value = connection.execute(query, params).fetchmany(MAX_ROWS + 1)
            _need(len(value) <= MAX_ROWS, "provider_inventory_row_limit")
            return value

        specs = rows("SELECT id,body FROM specifications ORDER BY id")
        runs = rows("SELECT id,spec_id FROM executions ORDER BY id")
        outcomes = rows("SELECT id,attempt_id,receipt,artifacts FROM outcomes ORDER BY id")
        artifacts = rows("SELECT sha256,size_bytes,media_type,visibility,purpose FROM artifacts ORDER BY sha256")
        metadata = []
        for prefix in PREFIXES:
            # No response, continuation, authority, session or arbitrary meta
            # family is projected by this reader.
            metadata.extend(rows("SELECT key,value FROM meta WHERE key>=? AND key<? ORDER BY key",
                                 (prefix, prefix[:-1] + ";")))
        events = rows("SELECT seq,hash,kind,payload FROM events WHERE kind IN (?,?,?) ORDER BY seq", EVENT_KINDS)
    _need(len(metadata) <= MAX_ROWS and sum(len(r[1].encode()) for r in metadata) <= MAX_METADATA_BYTES,
          "provider_metadata_limit")
    return specs, runs, outcomes, artifacts, metadata, events


def _metadata_ref(key, raw):
    return {"key_sha256": digest(key), "original_json_sha256": _sha(raw.encode()),
            "canonical_value_sha256": digest(json.loads(raw))}


def _artifact_ref(sha, artifacts):
    row = artifacts.get(sha)
    return {"sha256": sha, "registered": row is not None,
            "registered_size_bytes": row[1] if row else None,
            "registered_row_sha256": digest(list(row)) if row else None,
            "registered_private": row[3] == "private_continuation" if row else None,
            "body_verified": False}


def _policy(value, policy_id, spec):
    _need(type(value) is dict and set(value) == POLICY_FIELDS, "policy_schema_unsupported")
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["transport_self_qualified"] is False, "policy_schema_unsupported")
    _need(_text(value["policy_id"]) and value["policy_id"] == policy_id, "policy_identity_conflict")
    route = value["route"]
    expected = dict(name=spec["route"], model=spec["model"], endpoint=spec["endpoint"],
                    key_environment="ANTHROPIC_API_KEY" if spec["route"] == "anthropic_direct" else "OPENROUTER_API_KEY",
                    continuation_format=spec["continuation_format"])
    _need(type(route) is dict and canonical_json(route) == canonical_json(expected), "policy_route_conflict")
    sources = value["source_sha256"]
    _need(type(sources) is dict and 1 <= len(sources) <= 32 and all(
        type(k) is str and re.fullmatch(r"[A-Za-z0-9_/.-]{1,120}\.py", k) and _hash(v)
        for k, v in sources.items()), "policy_source_map_unsupported")
    for field, maximum in (("reservation_nano_usd", 10**15), ("max_request_bytes", 4*1024*1024),
                           ("max_output_tokens", 65536), ("timeout_seconds", 7200)):
        _need(_int(value[field], 1, maximum), "policy_bounds_invalid")
    _need(type(value["mode"]) is str and value["mode"] in {"unqualified_live_smoke", "approved_production"},
          "policy_mode_unsupported")
    evidence = value["qualification_evidence"]
    _need(type(evidence) is list and len(evidence) <= 256 and all(_hash(x) for x in evidence)
          and (value["mode"] != "approved_production" or evidence), "policy_evidence_unsupported")
    return {"schema_version": 1, "policy_sha256": digest(value), "policy_id_sha256": digest(policy_id),
            "source_map_sha256": digest(sources), "route": spec["route"], "model": spec["model"],
            **{k: value[k] for k in ("reservation_nano_usd", "max_request_bytes", "max_output_tokens", "timeout_seconds", "mode")},
            "qualification_evidence_sha256": evidence, "producer_authenticated": False,
            "reservation_is_cost_bound": False}


def _binding(value, spec, execution_id, attempt_ids):
    _need(type(value) is dict and set(value) in (PREPARATION_FIELDS | {"bound_session_version"},
        PREPARATION_FIELDS | {"bound_session_version", "context_sha256"}), "execution_binding_schema_unsupported")
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1, "execution_binding_schema_unsupported")
    _need(value["execution_id"] == execution_id and type(value["attempt_id"]) is str and value["attempt_id"] in attempt_ids
        and value["session_id"] == spec["session_id"] and value["request_sha256"] == spec["request_sha256"]
        and type(value["request_session_version"]) is int and value["request_session_version"] == spec["session_version"],
        "execution_binding_owner_conflict")
    _need(_int(value["bound_session_version"], spec["session_version"] + 1)
        and _text(value["policy_id"]) and _hash(value["policy_sha256"]), "execution_binding_schema_unsupported")
    _need("context_sha256" not in value or value["context_sha256"] is None or _hash(value["context_sha256"]),
          "execution_binding_schema_unsupported")
    p = value["preparation_payload"]
    _need(type(p) is dict and set(p) == PAYLOAD_FIELDS, "preparation_schema_unsupported")
    _need(p["session_id"] == value["session_id"] and p["policy_id"] == value["policy_id"]
        and type(p["expected_version"]) is int and p["expected_version"] == value["request_session_version"],
        "preparation_owner_conflict")
    _need(_int(p["max_output_tokens"], 1, 65536) and _hash(p["tools_sha256"]) and _hash(p["system_sha256"]),
          "preparation_schema_unsupported")
    return {k: v for k, v in value.items() if k != "bound_session_version"}


def _event_ref(row):
    return {"sequence": row[0], "event_sha256": row[1], "payload_sha256": digest(json.loads(row[3]))}


def _limits(execution_id, spec, attempts, metadata, events, artifacts, dispatch_hashes):
    result = {"state": "missing", "reason_codes": [], "binding": None, "preparations": [],
              "policy": None, "requested_max_output_tokens": None, "request_body_verified": False,
              "policy_installation_events": [], "preparation_events": []}
    pair = metadata.get("provider.execution:" + execution_id)
    if pair is None:
        result["reason_codes"].append("execution_binding_missing")
        return result
    key, raw = pair
    result["binding"] = _metadata_ref(key, raw)
    try:
        value = json.loads(raw)
        prepared = _binding(value, spec, execution_id, attempts)
        matches = [(k, r) for k, r in metadata.values() if k.startswith("provider.preparation:")
                   and canonical_json(json.loads(r)) == canonical_json(prepared)]
        _need(bool(matches), "preparation_metadata_missing")
        result["preparations"] = [_metadata_ref(k, r) for k, r in matches]
        policy_pair = metadata.get("provider.policy:" + value["policy_id"])
        _need(policy_pair is not None, "policy_metadata_missing")
        policy = json.loads(policy_pair[1])
        projection = _policy(policy, value["policy_id"], spec)
        _need(projection["policy_sha256"] == value["policy_sha256"]
              and all(x == value["policy_sha256"] for x in dispatch_hashes), "policy_hash_conflict")
        requested = prepared["preparation_payload"]["max_output_tokens"]
        _need(requested <= policy["max_output_tokens"], "prepared_output_exceeds_policy")
        request = artifacts.get(spec["request_sha256"])
        _need(request is not None, "request_registration_missing")
        _need(request[1] <= policy["max_request_bytes"] and request[3] == "private_continuation"
              and request[4] == "private_continuation" and request[2] == "application/json", "request_registration_conflict")
        result["policy"] = {**projection, "metadata": _metadata_ref(*policy_pair)}
        result["requested_max_output_tokens"] = requested
        for event in events:
            body = json.loads(event[3])
            if event[2] == "provider.policy_installed" and type(body) is dict and set(body) == {"policy", "result"}:
                expected = {"policy_id": value["policy_id"], "policy_sha256": digest(policy),
                            "mode": policy["mode"], "transport_self_qualified": False}
                if canonical_json(body) == canonical_json({"policy": policy, "result": expected}):
                    result["policy_installation_events"].append(_event_ref(event))
            elif event[2] == "provider.preparation_retained":
                expected = {"binding": prepared, "result": {"execution_id": execution_id, "attempt_id": value["attempt_id"]}}
                if canonical_json(body) == canonical_json(expected):
                    result["preparation_events"].append(_event_ref(event))
        if not result["policy_installation_events"]: result["reason_codes"].append("policy_installation_event_missing")
        if not result["preparation_events"]: result["reason_codes"].append("preparation_event_missing")
        result["state"] = "retained_metadata_matched" if not result["reason_codes"] else "incomplete"
    except ProviderCostInventoryError as exc:
        result["state"] = "conflicting" if "conflict" in exc.code or "exceeds" in exc.code else "incomplete"
        result["reason_codes"].append(exc.code)
    return result


def _billing(execution_id, attempt_ids, events, artifacts):
    result = []
    for event in events:
        if event[2] != "provider.billing_fact_authorized": continue
        body = json.loads(event[3])
        if type(body) is not dict or body.get("execution_id") != execution_id: continue
        projected = {**_event_ref(event), "state": "unsupported", "reason_codes": [],
                     "attempt": None, "recorded_authorized_cost_nano_usd": None, "evidence": None,
                     "billing_evidence_verified": False}
        valid = set(body) == {"execution_id", "actual_cost_nano_usd", "billing_evidence_sha256", "result"}
        payload = {k: body.get(k) for k in ("execution_id", "actual_cost_nano_usd", "billing_evidence_sha256")}
        returned = body.get("result")
        valid = valid and _int(payload["actual_cost_nano_usd"], 0, 10**15) and _hash(payload["billing_evidence_sha256"])
        valid = valid and type(returned) is dict and set(returned) == set(payload) | {"attempt_id", "settlement_authorized"}
        if valid:
            valid = (type(returned["attempt_id"]) is str and returned["attempt_id"] in attempt_ids
                and returned["settlement_authorized"] is False
                and canonical_json({k: returned[k] for k in payload}) == canonical_json(payload))
        if valid:
            projected.update(state="retained_fact_reference", attempt=identity(returned["attempt_id"], "attempt"),
                recorded_authorized_cost_nano_usd=payload["actual_cost_nano_usd"],
                evidence=_artifact_ref(payload["billing_evidence_sha256"], artifacts))
        else:
            projected["reason_codes"].append("billing_fact_shape_or_owner_conflict")
        result.append(projected)
    return result


def inventory_provider_costs(database_bytes: bytes, *, expected_database_sha256: str,
                             expected_logical_sha256: str, expected_event_head: str,
                             expected_event_count: int) -> dict:
    """Preserve every selected provider row, including unsupported metadata.

    Investigator-resource rows and provider-selector rows are included even if
    their contract is malformed. Modal is counted separately, not mislabelled
    as an LLM provider request. No assumption of exactly fifteen is imposed on
    generated or later snapshots; the selected copied source determines counts.
    """
    try:
        mapped = map_snapshot(database_bytes, expected_database_sha256=expected_database_sha256,
            expected_logical_sha256=expected_logical_sha256, expected_event_head=expected_event_head,
            expected_event_count=expected_event_count)
        specs, runs, outcomes, artifact_rows, meta_rows, events = _rows(database_bytes)
        _need(len(specs) == mapped["counts"]["specifications"] and len(runs) == mapped["counts"]["executions"]
            and len(outcomes) == mapped["counts"]["outcomes"], "provider_inventory_coverage_differs")
        spec_values = {sid: (raw, json.loads(raw)) for sid, raw in specs}
        spec_map = {s["specification_id"]: s for s in mapped["specifications"]}
        run_map = {digest(eid): (eid, sid) for eid, sid in runs}
        out_map = {digest(oid): (oid, aid, raw, json.loads(refs)) for oid, aid, raw, refs in outcomes}
        artifacts = {row[0]: row for row in artifact_rows}
        metadata = {key: (key, raw) for key, raw in meta_rows}
        _need(len(spec_values) == len(specs) and len(run_map) == len(runs) and len(out_map) == len(outcomes)
              and len(metadata) == len(meta_rows), "provider_inventory_duplicate")
        rows = []
        excluded_modal = 0
        for execution in mapped["executions"]:
            eid, sid = run_map[execution["identity_sha256"]]
            _need(sid == execution["specification_id"], "provider_execution_join_differs")
            raw, spec = spec_values[sid]
            contract = spec_map[sid]["contract"]
            _need(_sha(raw.encode()) == spec_map[sid]["original_json_sha256"], "provider_specification_join_differs")
            selected = execution["resource"] == "investigator" or (type(spec) is dict and spec.get("kind") == "investigator_provider")
            if not selected:
                if contract["producer_profile"] in {"modal_runtime_witness_v2", "modal_registry_image_import_v1"}: excluded_modal += 1
                continue
            valid = contract["disposition"] == "recognized" and contract["producer_profile"] == "investigator_provider"
            row = {"execution": identity(eid, "exec"), "specification_sha256": sid,
                "specification_original_json_sha256": spec_map[sid]["original_json_sha256"],
                "specification_canonical_sha256": spec_map[sid]["canonical_value_sha256"],
                "specification_disposition": contract["disposition"], "specification_reason_codes": contract["reason_codes"],
                "source_contracts": contract["source_contracts"], "route": spec["route"] if valid else None,
                "model": spec["model"] if valid else None, "request": _artifact_ref(spec["request_sha256"], artifacts) if valid else None,
                "release_source_map_sha256": spec["release_source_digest"] if valid else None,
                "status": execution["status"], "retained_effective_hold_nano_usd": execution["retained_effective_hold_nano_usd"],
                "retained_settled_debit_nano_usd": execution["retained_settled_debit_nano_usd"],
                "attempts": [], "distinct_public_receipt_usage": []}
            dispatch_hashes = []
            attempts = {}
            distinct = {}
            for attempt in execution["attempts"]:
                # Match the raw original attempt through each owned outcome;
                # binding's ID is independently joined through the audited ID.
                a = {k: attempt[k] for k in ("id", "identity_sha256", "ordinal", "status", "settled",
                     "retained_reservation_nano_usd", "maximum_recorded_cost_nano_usd", "outcomes_with_unknown_cost")}
                a["outcomes"] = []
                if attempt["id"] is not None: attempts[attempt["id"]] = attempt["identity_sha256"]
                for outcome in attempt["outcomes"]:
                    oid, aid, receipt_raw, refs = out_map[outcome["identity_sha256"]]
                    _need(digest(aid) == attempt["identity_sha256"] and _sha(receipt_raw.encode()) == outcome["receipt"]["original_json_sha256"]
                        and digest(refs) == outcome["artifact_references_sha256"], "provider_outcome_join_differs")
                    attempts[aid] = attempt["identity_sha256"]
                    receipt = json.loads(receipt_raw)
                    c = outcome["contract"]
                    o = {"outcome": identity(oid, "outcome"), "status": outcome["status"],
                         "receipt_original_json_sha256": outcome["receipt"]["original_json_sha256"],
                         "receipt_canonical_sha256": outcome["receipt"]["canonical_value_sha256"],
                         "disposition": c["disposition"], "profile": c["producer_profile"], "reason_codes": c["reason_codes"],
                         "recorded_cost_nano_usd": outcome["recorded_cost_nano_usd"],
                         "usage": None, "custody": [], "provider_request_id_sha256": None}
                    if valid and c["disposition"] == "recognized":
                        if c["producer_profile"] == "provider_dispatch":
                            dispatch_hashes.append(receipt["policy_sha256"])
                            o["dispatch_policy_sha256"] = receipt["policy_sha256"]
                        elif c["producer_profile"] == "investigator_provider_receipt":
                            o["usage"] = receipt["usage"]
                            o["response_outcome"] = receipt["outcome"]
                            o["provider_request_id_sha256"] = receipt["provider_request_id_sha256"]
                            for role in ("response_artifact_sha256", "proof_artifact_sha256"):
                                if receipt[role] is not None:
                                    o["custody"].append({"role": role, **_artifact_ref(receipt[role], artifacts)})
                            key = digest(receipt)
                            entry = distinct.setdefault(key, {"receipt_canonical_sha256": key, "usage": receipt["usage"], "outcomes": []})
                            entry["outcomes"].append(identity(oid, "outcome"))
                    a["outcomes"].append(o)
                row["attempts"].append(a)
            row["distinct_public_receipt_usage"] = [distinct[k] for k in sorted(distinct)]
            row["limits"] = _limits(eid, spec, attempts, metadata, events, artifacts, dispatch_hashes) if valid else {
                "state": "unsupported", "reason_codes": ["provider_specification_not_recognized"]}
            row["billing_fact_references"] = _billing(eid, attempts, events, artifacts)
            rows.append(row)
        result = {"schema_version": 1, "profile": PROFILE, "source": mapped["source"],
            "original_mapping_sha256": digest(mapped), "source_counts": mapped["counts"],
            "counts": {"provider_executions": len(rows), "provider_attempts": sum(len(r["attempts"]) for r in rows),
                "provider_outcomes": sum(len(a["outcomes"]) for r in rows for a in r["attempts"]),
                "excluded_modal_executions": excluded_modal, "other_executions": len(runs)-len(rows)-excluded_modal},
            "executions": rows, "metadata_contract_source_sha256": SOURCE_CONTRACTS["provider_execution.py"],
            "retained_provider_accounting": {
                "effective_hold_nano_usd": sum(r["retained_effective_hold_nano_usd"] for r in rows),
                "settled_debit_nano_usd": sum(r["retained_settled_debit_nano_usd"] or 0 for r in rows)},
            "trust": {"source_authenticated": False, "current_source_freshness": False,
                "request_bodies_verified": False, "private_billing_evidence_verified": False,
                "historical_rates_verified": False, "external_liability_bounded": False,
                "settlement_authorized": False, "dispatch_eligible": False},
            "limitations": ["Copied metadata and public usage only; no request or private receipt artifact was opened.",
                "Policy limits and registered byte lengths are not a verified token or charge bound.",
                "Repeated completion receipts remain history; distinct usage entries are not independent charges.",
                "Original ledger debit/hold and billing references are preserved without repricing or settlement.",
                "No current balance, account identity, issuer tariff or source freshness is established."]}
        _need(len(canonical_json(result)) <= MAX_OUTPUT, "provider_inventory_output_limit")
        return result
    except ProviderCostInventoryError:
        raise
    except (ValueError, TypeError, KeyError, IndexError, sqlite3.Error, UnicodeError, OverflowError, RecursionError):
        raise ProviderCostInventoryError("provider_inventory_failed") from None
