"""Closed prospective schema-3 plans; parsing is not accepted-plan authority.

The original adaptive-provider grammar is unchanged. Each additional entry
describes ONE deliberate scientific execution, not a retry or a mutable repeat
count. Existing ModeStore/finite consumers do not yet accept this version.
"""
import json
import re

from .contracts import canonical_json, digest
from . import investigator_plan_admission_v1 as provider

ENTRY_FIELDS = frozenset({"entry_id", "stage_id", "original_compilation_id",
    "original_preparation_sha256", "original_execution_id", "original_attempt_id",
    "scientific_spec_id", "semantic_work_sha256", "session_id", "branch_id",
    "original_publication_id", "reason", "reservation_nano_usd"})
MAX_ENTRIES = 64
MAX_BYTES = 65536


def validate_entry(value):
    provider.need(type(value) is dict and set(value) == ENTRY_FIELDS,
                  "Closed scientific replication entry required")
    for key in ("entry_id", "stage_id", "session_id", "branch_id"):
        provider.identifier(value[key])
    for key, prefix, count in (("original_compilation_id", "rint_", 64),
            ("original_execution_id", "exec_", 32), ("original_attempt_id", "attempt_", 32),
            ("scientific_spec_id", "spec_", 64), ("original_publication_id", "rcat_", 64)):
        provider.need(type(value[key]) is str and re.fullmatch(prefix + "[0-9a-f]{" + str(count) + "}", value[key]),
                      "Scientific replication identity differs")
    for key in ("original_preparation_sha256", "semantic_work_sha256"):
        provider.sha(value[key])
    provider.integer(value["reservation_nano_usd"], 9 * 10**18, 1)
    provider.need(type(value["reason"]) is str and bool(value["reason"].strip())
                  and len(value["reason"].encode()) <= 4096, "Explicit bounded replication reason required")
    return json.loads(canonical_json(value))


def normalize_plan(value):
    provider.need(type(value) is dict and set(value) == provider.BASE | {
        "schema_version", "provider_turns", "scientific_replications"}, "Closed version-3 plan required")
    provider.need(type(value["schema_version"]) is int and value["schema_version"] == 3)
    base = {key: item for key, item in value.items() if key != "scientific_replications"}
    base["schema_version"] = 2
    base, _ = provider.normalize_plan(base, {"cpu", "gpu", "investigator"})
    entries = value["scientific_replications"]
    provider.need(type(entries) is list and 1 <= len(entries) <= MAX_ENTRIES)
    entries = [validate_entry(entry) for entry in entries]
    provider.need("cpu" in base["resources"] and
        len({entry["entry_id"] for entry in entries}) == len(entries) and
        len({entry["stage_id"] for entry in entries}) == len(entries),
        "Replication requires CPU and distinct entry/stage identities")
    for entry in entries:
        provider.need(entry["session_id"] == base["provider_turns"]["session_id"] and
            entry["scientific_spec_id"] in base["allowed_spec_ids"] and
            entry["reservation_nano_usd"] <= base["max_reservation_nano_usd"],
            "Replication exceeds the explicit plan scope")
    result = dict(base, schema_version=3, scientific_replications=entries)
    provider.need(len(canonical_json(result)) <= MAX_BYTES, "Scientific replication plan too large")
    return result, digest(result)


def select_entry(plan, entry_id):
    normalized, plan_sha256 = normalize_plan(plan)
    provider.identifier(entry_id)
    matches = [entry for entry in normalized["scientific_replications"] if entry["entry_id"] == entry_id]
    provider.need(len(matches) == 1, "Exact replication entry missing")
    entry = matches[0]
    # Stable input for a future immutable allocation writer; not a stored record.
    allocation_key = digest(dict(plan_sha256=plan_sha256, entry=entry))
    return dict(plan_sha256=plan_sha256, entry=entry, entry_sha256=digest(entry), allocation_key=allocation_key)
