"""Complete private-byte obligation projection with closed producer contracts.

This classifies retained specification/receipt structure, not historical
producer execution, external cost or live target disjointness. No filesystem,
artifact loader, credential, Runtime, provider, authority or writer is used.
Unsupported records remain in the complete map with their original obligations.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
import json
import math
import sqlite3

from .contracts import canonical_json
from .legacy_operation_inventory_v1 import (
    inventory_snapshot, identity, digest, MAX_SPECIFICATIONS, MAX_EXECUTIONS,
    MAX_OUTCOMES,
)
from .legacy_operation_profiles_v1 import classify_specification, classify_outcome


PROFILE = "legacy_obligation_map_v1"
MAX_OUTPUT = 2 * 1024 * 1024


class ObligationMapError(ValueError):
    """Only fixed diagnostic codes, never original values or SQL."""


def _need(value, code):
    if not value:
        raise ObligationMapError(code)


def _rows(raw):
    # The original fixed-schema auditor has already accepted these exact bytes.
    # This connection reads only the additional original values needed by the
    # closed classifiers. It cannot execute a supplied query or load extensions.
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as connection:
        connection.enable_load_extension(False)
        connection.deserialize(raw)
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
        specs = connection.execute("SELECT id,body FROM specifications ORDER BY id").fetchmany(MAX_SPECIFICATIONS + 1)
        runs = connection.execute("SELECT id,spec_id,replication_of,investigator_id,accepted_result_id FROM executions ORDER BY id").fetchmany(MAX_EXECUTIONS + 1)
        outcomes = connection.execute("SELECT id,attempt_id,status,receipt,artifacts,created_at FROM outcomes ORDER BY created_at,id").fetchmany(MAX_OUTCOMES + 1)
    return specs, runs, outcomes


def _optional_identity(value, prefix):
    return None if value is None else identity(value, prefix)


def _identity_joins(contract, *, execution, attempt, executions, attempts, outcomes):
    """Join declared embedded identities against original audited rows.

    The closed producer validator supplies the role, never an arbitrary
    claimant's assertion. A provenance reference may refer to another original
    execution; it must not be mistaken for the current outcome's owner.
    """
    failures = []
    requirements = contract["identity_requirements"]
    _need(type(requirements) is list and len(requirements) <= 128, "identity_requirement_contract")
    for item in requirements:
        _need(type(item) is dict and "role" in item and "identity_sha256" in item, "identity_requirement_contract")
        role, key = item["role"], item["identity_sha256"]
        _need(role in {"owner_execution", "owner_attempt", "referenced_execution", "referenced_attempt", "referenced_outcome"},
              "identity_requirement_contract")
        expected = {"role", "identity_sha256"}
        if role in {"referenced_attempt", "referenced_outcome"}: expected.add("execution_identity_sha256")
        if role == "referenced_outcome": expected.add("attempt_identity_sha256")
        _need(set(item) == expected, "identity_requirement_contract")
        if role == "owner_execution": valid = execution is not None and key == execution
        elif role == "owner_attempt": valid = attempt is not None and key == attempt
        elif role == "referenced_execution": valid = key in executions
        elif role == "referenced_attempt": valid = attempts.get(key) == item["execution_identity_sha256"]
        else: valid = outcomes.get(key) == (item["execution_identity_sha256"], item["attempt_identity_sha256"])
        if not valid:
            failures.append(role)
    unresolved = "unresolved_embedded_identity" in contract["reason_codes"]
    result = {**contract, "audited_identity_joins": {"declared_requirements": len(requirements),
        "all_declared_matched": not failures, "unmatched_roles": sorted(set(failures)),
        "unresolved_embedded_identity": unresolved}}
    if failures:
        result["disposition"] = "conflicting"
        result["semantic_schema_valid"] = False
        result["reason_codes"] = [*contract["reason_codes"], "embedded_original_identity_mismatch"]
    elif unresolved and result["disposition"] == "recognized":
        result["disposition"] = "unsupported"
    return result


def map_snapshot(database_bytes: bytes, *, expected_database_sha256: str,
                 expected_logical_sha256: str, expected_event_head: str,
                 expected_event_count: int) -> dict:
    """Return every original execution/attempt, including unrecognized work.

    The source selection and complete relational audit are mandatory. A
    recognized receipt remains only a schema/request/artifact-reference join;
    it does not authenticate its producer or establish a financial upper bound.
    """
    try:
        inv = inventory_snapshot(database_bytes,
            expected_database_sha256=expected_database_sha256,
            expected_logical_sha256=expected_logical_sha256,
            expected_event_head=expected_event_head,
            expected_event_count=expected_event_count)
        specs, runs, outcomes = _rows(database_bytes)
        counts = inv["counts"]
        _need(len(specs) == counts["specifications"] and len(runs) == counts["executions"]
              and len(outcomes) == counts["outcomes"], "complete_source_rows_required")
        # The frozen legacy audit deliberately does not type-check this
        # presentation field. SQLite REAL affinity can retain arbitrary text
        # or blobs, so validate before sorting or returning any timestamp.
        _need(all(type(row[5]) is float and math.isfinite(row[5]) for row in outcomes),
              "original_outcome_timestamp_invalid")
        specifications = {key: json.loads(body) for key, body in specs}
        inventory_specs = {row["specification_id"]: row for row in inv["specifications"]}
        _need(len(specifications) == len(specs) and set(specifications) == set(inventory_specs),
              "specification_coverage_differs")
        execution_keys = {row["identity_sha256"] for row in inv["executions"]}
        attempt_keys = {row["identity_sha256"]: row["execution"]["identity_sha256"] for row in inv["attempts"]}
        outcome_keys = {outcome["identity_sha256"]: (row["execution"]["identity_sha256"], row["identity_sha256"])
                        for row in inv["attempts"] for outcome in row["outcomes"]}
        classified_specs = {}
        for key, value in specifications.items():
            _need(digest(value) == inventory_specs[key]["canonical_value_sha256"], "original_specification_join")
            contract = _identity_joins(classify_specification(value), execution=None, attempt=None,
                executions=execution_keys, attempts=attempt_keys, outcomes=outcome_keys)
            classified_specs[key] = {**inventory_specs[key], "contract": contract}

        run_values = {digest(row[0]): row for row in runs}
        _need(len(run_values) == len(runs), "execution_identity_collision")
        original_outcomes = {digest(row[0]): row for row in outcomes}
        _need(len(original_outcomes) == len(outcomes), "outcome_identity_collision")
        attached, visited_outcomes = {}, set()
        spec_counts, outcome_counts = Counter(), Counter()
        for row in classified_specs.values():
            spec_counts[row["contract"]["disposition"]] += 1
        for original in inv["attempts"]:
            attempt = dict(original)
            owned = []
            # Preserve original timestamp order. Stable digest tie-breaking is
            # deterministic presentation, never proof of causal order.
            ordered = sorted(original["outcomes"], key=lambda o:
                (original_outcomes[o["identity_sha256"]][5], o["identity_sha256"]))
            for position, prior in enumerate(ordered):
                oid = prior["identity_sha256"]
                _need(oid in original_outcomes and oid not in visited_outcomes, "outcome_coverage_differs")
                original_id, owner, status, receipt, artifacts, created_at = original_outcomes[oid]
                _need(digest(owner) == original["identity_sha256"] and digest(status) == prior["status_sha256"],
                      "original_outcome_owner_differs")
                value, references = json.loads(receipt), json.loads(artifacts)
                _need(digest(value) == prior["receipt"]["canonical_value_sha256"]
                      and digest(references) == prior["artifact_references_sha256"], "original_outcome_body_differs")
                contract = classify_outcome(value, specification=specifications[original["specification_id"]],
                                           outcome_status=status, artifact_hashes=references)
                contract = _identity_joins(contract, execution=original["execution"]["identity_sha256"],
                    attempt=original["identity_sha256"], executions=execution_keys, attempts=attempt_keys, outcomes=outcome_keys)
                owned.append({**prior, "source_timestamp": created_at,
                              "within_attempt_source_order": position, "contract": contract})
                outcome_counts[contract["disposition"]] += 1
                visited_outcomes.add(oid)
            attempt["outcomes"] = owned
            attempt["source_timestamp_ties"] = len({o["source_timestamp"] for o in owned}) < len(owned)
            attempt["financial_evidence"] = {
                "state": "archived_recorded_amounts_only",
                "external_total_bound_nano_usd": None,
                "external_remaining_bound_nano_usd": None,
                "recorded_cost_is_authenticated_charge": False,
                "reservation_is_external_bound": False,
            }
            attached.setdefault(original["execution"]["identity_sha256"], []).append(attempt)
        _need(visited_outcomes == set(original_outcomes), "unmapped_original_outcomes")

        mapped = []
        for original in inv["executions"]:
            key = original["identity_sha256"]
            _need(key in run_values, "execution_coverage_differs")
            original_id, sid, replication, investigator, accepted = run_values[key]
            _need(sid == original["specification_id"] and sid in classified_specs, "original_execution_spec_differs")
            attempts = sorted(attached.pop(key, []), key=lambda item: item["ordinal"])
            _need(len(attempts) == original["attempt_count"], "original_attempt_coverage_differs")
            spec_contract = classified_specs[sid]["contract"]
            receipt_dispositions = [o["contract"]["disposition"] for a in attempts for o in a["outcomes"]]
            if spec_contract["disposition"] == "conflicting" or "conflicting" in receipt_dispositions:
                disposition = "conflicting"
            elif spec_contract["disposition"] == "unsupported" or "unsupported" in receipt_dispositions:
                disposition = "unsupported"
            else:
                disposition = "recognized"
            mapped.append({**original, "replication_of": _optional_identity(replication, "exec"),
                "investigator": _optional_identity(investigator, "investigator"),
                "accepted_result": _optional_identity(accepted, "outcome"),
                "specification_contract_disposition": spec_contract["disposition"],
                "combined_contract_disposition": disposition,
                "attempts": attempts,
                "required_followup": ["authenticate_original_producer_and_artifact_custody",
                    "bind_current_target_exclusions", "establish_applicable_finite_exposure_bound"],
                "collection_owner_installed": False, "dispatch_eligible": False})
        _need(not attached and sum(len(row["attempts"]) for row in mapped) == counts["attempts"],
              "unmapped_original_attempts")
        report = {"schema_version": 1, "profile": PROFILE, "source": inv["source"],
            "original_inventory_sha256": digest(inv), "counts": counts,
            "specifications": [classified_specs[key] for key in sorted(classified_specs)],
            "executions": mapped, "retained_accounting": inv["retained_accounting"],
            "contract_dispositions": {"specifications": dict(sorted(spec_counts.items())),
                                      "outcomes": dict(sorted(outcome_counts.items()))},
            "coverage": dict(inv["coverage"]),
            "trust": {"source_authenticated": False, "source_freshness_verified": False,
                "historical_producer_authenticated": False, "artifact_contents_verified": False,
                "external_liabilities_bounded": False, "target_exclusion_qualified": False,
                "collection_owners_installed": False, "authority_activated": False, "dispatch_authorized": False},
            "limitations": ["Closed producer contracts validate retained structure and reference joins only.",
                "Unknown and conflicting records retain every original outcome, cost, hold and capacity status.",
                "Archived debit is counted once per execution; per-attempt outcome high-water amounts must not be summed as invoices.",
                "Outcome order uses original recorded timestamps with digest tie-breaking; it is not a proof of causal order.",
                "A terminal outcome is not evidence that later costs, recurring resources or earlier uncertain effects disappeared.",
                "No private artifact body is loaded; required evidence references remain unverified until separately qualified."]}
        _need(len(canonical_json(report)) <= MAX_OUTPUT, "mapping_output_limit")
        return report
    except ObligationMapError:
        raise
    except (sqlite3.Error, ValueError, TypeError, KeyError, UnicodeError, OverflowError, RecursionError):
        raise ObligationMapError("mapping_failed") from None
