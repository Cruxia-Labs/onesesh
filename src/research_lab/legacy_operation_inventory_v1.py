"""Bounded, redacted inventory of every operation in a supplied legacy snapshot.

This is a discovery input for the fixed liability mapper, not that mapper.
Recognizing a selector does not prove producer semantics, cost or eligibility.
No files, Runtime, artifact bodies, credentials or network are accessed here.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import re
import sqlite3

from .contracts import canonical_json
from .legacy_authority_snapshot_v1 import (
    AuditLimits, LEGACY_CODEC_PROFILE, PINNED_STORAGE_SCHEMA_SHA256, audit_snapshot,
)

PROFILE = "legacy_operation_inventory_v1"
MAX_SPECIFICATIONS = 256
MAX_EXECUTIONS = 256
MAX_ATTEMPTS = 512
MAX_OUTCOMES = 2048
MAX_OUTPUT = 512 * 1024
KINDS = {
    "investigator_provider": None,
    "cloud_effect": 1,
    "ecr_control_v1": 1,
    "docker_registry_transfer_v1": 1,
    "docker_registry_cloud_transfer_v1": 1,
    "docker_registry_cloud_transfer_v2": 1,
    "modal_registry_image_import_v1": 1,
    "modal_runtime_witness_v2": 2,
    "additional_existing_host_witness_011": 1,
    "verified_image_build_completion_v1": 1,
    "investigator_provider_receipt": 1,
}
OPERATIONS = {
    "cloud_effect": frozenset({"lightsail:CreateInstances", "lightsail:CreateDisk", "lightsail:AttachDisk",
        "lightsail:PutInstancePublicPorts", "s3:CreateBucket", "s3:PutPublicAccessBlock",
        "s3:PutBucketOwnershipControls", "s3:PutBucketVersioning", "s3:PutBucketEncryption", "s3:PutBucketPolicy"}),
    "ecr_control_v1": frozenset({"create_repository", "describe_repository", "read_image", "issue_token"}),
}
KNOWN_FIELDS = frozenset({
    "schema_version", "kind", "operation", "operation_id", "account_id", "account_scope_sha256",
    "region", "route", "model", "endpoint", "continuation_format", "request_sha256", "session_id",
    "session_version", "release_id", "release_source_digest", "release_sha256", "key", "phase",
    "source_image_id", "repository", "repository_arn", "image_digest", "registry_id", "target",
    "worker_id", "parent_sha256", "checkpoint_sha256", "input_sha256", "manifest_sha256",
    "receipt_sha256", "private_receipts_retained", "error", "status", "outcome", "actual_cost_nano_usd",
    "backend", "local_worker", "execution_boundary", "branch_id", "destination", "manifest_digest",
})
STATUSES = frozenset({"queued", "dispatching", "running", "uncertain", "completed", "failed", "refused", "cancelled_unsent"})
RESOURCES = frozenset({"cpu", "gpu", "investigator", "deployment_control", "operational_disk"})


class OperationInventoryError(ValueError):
    """Only fixed diagnostic codes; never private input or SQL text."""


def need(value, code):
    if not value:
        raise OperationInventoryError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(canonical_json(value))


def identity(value, prefix):
    # Arbitrary custom identifiers are still covered by digest, never echoed.
    return {"id": value if type(value) is str and re.fullmatch(prefix + r"_[0-9a-f]{32}", value) else None,
            "identity_sha256": digest(value)}


def shape(value):
    """Top-level field names are allowlisted; all values remain private."""
    if type(value) is not dict:
        return {"object": False, "known_fields": [], "unknown_fields": 0, "field_set_sha256": digest([])}
    names = sorted(value)
    return {"object": True, "known_fields": sorted(set(names) & KNOWN_FIELDS),
            "unknown_fields": len(set(names) - KNOWN_FIELDS), "field_set_sha256": digest(names)}


def selectors(value):
    if type(value) is not dict:
        return {"kind": None, "schema_matches_known_selector": False, "operation": None}
    raw_kind = value.get("kind")
    kind = raw_kind if type(raw_kind) is str and raw_kind in KINDS else None
    schema = value.get("schema_version")
    matches = kind is not None and ((KINDS[kind] is None and "schema_version" not in value)
        or (type(schema) is int and schema == KINDS[kind]))
    operation = value.get("operation")
    selected_operation = operation if (matches and type(operation) is str
        and operation in OPERATIONS.get(kind, ())) else None
    return {"kind": kind, "schema_matches_known_selector": matches, "operation": selected_operation}


def body_summary(raw):
    value = json.loads(raw)
    return {"original_json_sha256": sha(raw.encode("utf-8")), "canonical_value_sha256": digest(value),
            "shape": shape(value), "selectors": selectors(value)}


def inventory_snapshot(database_bytes: bytes, *, expected_database_sha256: str,
                       expected_logical_sha256: str, expected_event_head: str,
                       expected_event_count: int) -> dict:
    """Inventory the complete fixed source, including settled and unknown work.

    Only supplied standalone copied bytes are opened in memory. The original
    auditor authenticates neither the source nor external bills; neither do we.
    """
    need(type(expected_event_count) is int and expected_event_count >= 0, "invalid_expected_count")
    for value in (expected_database_sha256, expected_logical_sha256, expected_event_head):
        need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "invalid_expected_digest")
    report = audit_snapshot(database_bytes, expected_database_sha256=expected_database_sha256,
        expected_storage_schema_sha256=PINNED_STORAGE_SCHEMA_SHA256, expected_codec=LEGACY_CODEC_PROFILE,
        limits=AuditLimits())
    need(report["logical_database_sha256"] == expected_logical_sha256
        and report["source"]["event_head"] == expected_event_head
        and report["source"]["event_count"] == expected_event_count, "snapshot_selection_differs")
    table_counts = {row["table"]: row["row_count"] for row in report["tables"]}
    limits = {"specifications": MAX_SPECIFICATIONS, "executions": MAX_EXECUTIONS,
              "attempts": MAX_ATTEMPTS, "outcomes": MAX_OUTCOMES}
    need(all(table_counts[name] <= maximum for name, maximum in limits.items()), "inventory_row_limit")
    try:
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
            connection.enable_load_extension(False)
            connection.deserialize(database_bytes)
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024)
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
            specifications = connection.execute("SELECT id,body FROM specifications ORDER BY id").fetchmany(MAX_SPECIFICATIONS + 1)
            executions = connection.execute("SELECT id,spec_id FROM executions ORDER BY id").fetchmany(MAX_EXECUTIONS + 1)
            attempts = connection.execute("SELECT id,execution_id FROM attempts ORDER BY id").fetchmany(MAX_ATTEMPTS + 1)
            outcomes = connection.execute("SELECT id,attempt_id,status,receipt,artifacts,fingerprint,accepted,anomaly,actual_cost_nano_usd FROM outcomes ORDER BY id").fetchmany(MAX_OUTCOMES + 1)
        for name, rows in zip(limits, (specifications, executions, attempts, outcomes)):
            need(len(rows) == table_counts[name], "inventory_coverage_differs")
        by_execution = dict(executions)
        ledger = {row["execution_id"]: row for row in report["accounting"]["executions"]}
        by_attempt = {a["attempt_id"]: a for e in ledger.values() for a in e["attempts"]}
        need(set(by_execution) == set(ledger) and {a[0] for a in attempts} == set(by_attempt), "audit_inventory_join_differs")
        owned_outcomes = {}
        for outcome_id, attempt_id, status, receipt, artifacts, fingerprint, accepted, anomaly, cost in outcomes:
            owned_outcomes.setdefault(attempt_id, []).append({**identity(outcome_id, "outcome"),
                "status": status if status in STATUSES else None, "status_sha256": digest(status),
                "receipt": body_summary(receipt), "artifact_references_sha256": digest(json.loads(artifacts)),
                "fingerprint": fingerprint, "accepted": bool(accepted), "anomaly": bool(anomaly),
                "recorded_cost_nano_usd": cost})
        rows = []
        for attempt_id, execution_id in attempts:
            a, e = by_attempt[attempt_id], ledger[execution_id]
            need(attempt_id in {item["attempt_id"] for item in e["attempts"]}, "attempt_owner_differs")
            attached = owned_outcomes.get(attempt_id, [])
            need(len(attached) == len(a["outcome_ids"]), "outcome_coverage_differs")
            rows.append({**identity(attempt_id, "attempt"), "execution": identity(execution_id, "exec"),
                "specification_id": by_execution[execution_id], "ordinal": a["ordinal"],
                "resource": e["resource"] if e["resource"] in RESOURCES else None,
                "resource_sha256": digest(e["resource"]), "status": a["status"] if a["status"] in STATUSES else None,
                "status_sha256": digest(a["status"]), "settled": a["settled"],
                "retained_reservation_nano_usd": a["reservation_nano_usd"],
                "maximum_recorded_cost_nano_usd": a["known_cost_nano_usd"],
                "outcomes_with_unknown_cost": sum(o["recorded_cost_nano_usd"] is None for o in attached),
                "outcomes": attached})
        result = {"schema_version": 1, "profile": PROFILE,
            "source": {"database_sha256": expected_database_sha256, "logical_database_sha256": expected_logical_sha256,
                "event_head": expected_event_head, "event_count": expected_event_count,
                "audit_sha256": digest(report)},
            "counts": {name: table_counts[name] for name in limits},
            "specifications": [{"specification_id": sid, **body_summary(raw)} for sid, raw in specifications],
            "executions": [{**identity(eid, "exec"), "specification_id": sid,
                "resource": ledger[eid]["resource"] if ledger[eid]["resource"] in RESOURCES else None,
                "resource_sha256": digest(ledger[eid]["resource"]),
                "status": ledger[eid]["status"] if ledger[eid]["status"] in STATUSES else None,
                "status_sha256": digest(ledger[eid]["status"]),
                "retained_effective_hold_nano_usd": ledger[eid]["effective_hold_nano_usd"],
                "retained_settled_debit_nano_usd": ledger[eid]["settled_spend_nano_usd"],
                "needs_reconciliation": ledger[eid]["needs_reconciliation"],
                "attempt_count": len(ledger[eid]["attempts"])} for eid, sid in executions],
            "attempts": rows,
            "retained_accounting": {key: report["accounting"][key] for key in
                ("ceiling_nano_usd", "released_nano_usd", "effective_hold_nano_usd", "settled_debit_nano_usd")},
            "coverage": {"all_specifications": True, "all_executions": True, "all_attempts": True, "all_outcomes": True},
            "trust": {"selector_semantics_qualified": False, "external_liabilities_bounded": False,
                "target_exclusion_qualified": False, "source_authenticated": False,
                "source_freshness_verified": False, "authority_activated": False, "dispatch_authorized": False},
            "limitations": ["Recognized selectors are discovery hints, not producer or cost evidence.",
                "Recorded reservations and costs remain archived facts, not invoices or external bounds.",
                "No private JSON value, artifact body, source path or authorization body is returned.",
                "This complete copied-source inventory does not prove that a later source is unchanged."]}
        need(len(canonical_json(result)) <= MAX_OUTPUT, "inventory_output_limit")
        return result
    except OperationInventoryError:
        raise
    except (sqlite3.Error, ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        raise OperationInventoryError("inventory_failed") from None
