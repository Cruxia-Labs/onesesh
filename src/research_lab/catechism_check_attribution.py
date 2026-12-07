"""Retain the operator's attribution for one admitted ORDER comparison."""
import hashlib
import json

from . import catechism_order_visit as visit
from . import order_visit_journal as journal
from .catechism_origin import _id
from .catechism_record_return import snapshot
from .contracts import require, require_digest
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


ROLES = ("proposer", "authorizer", "executor")


def _reported(actors):
    require(isinstance(actors, dict) and set(actors) == set(ROLES) and any(actors.values()),
            "Name at least one known participant in the comparison")
    for value in actors.values():
        require(value is None or (isinstance(value, str) and value == value.strip()
                and value.isprintable() and 0 < len(value.encode()) <= 256),
                "Use a single-line name or source reference of at most 256 bytes for each known role")
    return actors


def comparison_roles(episode, handle, check_sha256, *, actors=None):
    """An omitted actors argument reads the first report and its original grant receipt."""
    require_digest(check_sha256)
    handle, _ = snapshot(episode, handle, expected_head=None)
    inv = handle["investigation_id"]
    check = dict(grant_id=visit._grant_id(handle, "check", check_sha256), grant_version=1, sha256=check_sha256)
    admitted = visit._creation(episode, handle, check)
    result = json.loads(episode._read_granted_evidence(inv, check["grant_id"], check["grant_version"], check_sha256))
    require(result.get("schema") == "catechism-july-order-choice-check/1", "Expected a granted ORDER comparison")
    gid = _id("order-check-roles", inv, check_sha256)
    base = dict(schema="catechism-order-check-roles/1", investigation_id=inv, comparison=check,
                comparison_admission={k: admitted[k] for k in ("command_id", "request_hash", "sequence", "head")},
                recorded_by="authenticated episode operator", role_evidence="operator report")
    if actors is not None:
        _reported(actors)
    try:
        original = episode.lab.entity("scientific_grant:" + gid)
    except NotFound:
        if actors is None:
            raise
        raw = canonical_bytes(dict(**base, reported=actors))
        sha = hashlib.sha256(raw).hexdigest()
        binding = dict(grant_id=gid, grant_version=1, sha256=sha)
        journal.derived_grant(episode, handle, binding, [check],
                              retain=lambda: episode.lab.retain_artifact(raw, expected_sha256=sha))
    else:
        binding = dict(grant_id=gid, grant_version=1, sha256=original["data"]["artifact_sha256"])
    receipt = journal.derived_grant(episode, handle, binding, [check])
    raw = episode._read_granted_evidence(inv, gid, binding["grant_version"], binding["sha256"])
    report = json.loads(raw)
    require(raw == canonical_bytes(dict(**base, reported=_reported(report["reported"])))
            and admitted["sequence"] < receipt["sequence"], "Comparison attribution differs from its source")
    if actors is not None and actors != report["reported"]:
        raise Conflict("A different attribution is already recorded for this comparison")
    return dict(report=report, grant=binding, receipt=receipt)
