"""Retain and reopen accepted study plans within their originating evidence grants."""
import hashlib
import json

from .catechism_decoder_selection import protocol as selected_protocol
from .catechism_origin import _id
from .contracts import canonical_json, require, require_digest
from .order_visit_journal import derived_grant
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


def _binding(handle, pin, *, order=False):
    return dict(grant_id=_id("order-plan" if order else "calibration-plan", handle["investigation_id"], pin), grant_version=1, sha256=pin)


def _read(episode, handle, binding):
    return episode.read_evidence(handle, binding["grant_id"], grant_version=binding["grant_version"],
                                 expected_sha256=binding["sha256"])


def owner_derived_grant(episode, handle, binding, parent, *, raw=None, command_id=None):
    """Verify or retain a source-dependent owner-local record. Provider disclosure is permanently excluded."""
    return owner_grant_from_sources(episode, handle, binding, [parent], raw=raw, command_id=command_id)


def owner_grant_from_sources(episode, handle, binding, parents, *, raw=None, command_id=None):
    """Commit all source versions with the grant. An omitted body means lookup only."""
    gid = binding["grant_id"]
    key = "scientific_grant:" + gid
    command_id = gid if command_id is None else command_id
    versions = {p["grant_id"]: p["grant_version"] for p in parents}
    require(versions and len(versions) == len(parents) and gid not in versions, "Expected distinct grant parents")
    command = dict(schema_version=2, command_id=command_id, type="science.grant", expected_head=None,
                   preconditions={key: 0, **{"scientific_grant:" + k: v for k, v in versions.items()}},
                   payload=dict(grant_id=gid, investigation_id=handle["investigation_id"], active=True,
                                artifact_sha256=binding["sha256"], source_grant_ids=sorted(versions),
                                provider_disclosure=False))
    try:
        receipt = episode.lab.receipt(command_id, expected_request_hash=hashlib.sha256(canonical_bytes(command)).hexdigest())
    except NotFound:
        if raw is None:
            raise
        episode.lab.retain_artifact(raw, expected_sha256=binding["sha256"])
        receipt = episode.lab.execute_scientific_grant(command)
    require(receipt["outcome"] == {"entity_key": key, "version": 1}, "Different owner-local grant receipt")


def retain_plan(episode, handle, plan, pin, *, order=False):
    """Prepare a source-bound grant. The separate plan.accept selects it for this investigation."""
    raw = canonical_json(plan)
    binding = _binding(handle, pin, order=order)
    if order:
        owner_derived_grant(episode, handle, binding, plan["source"], raw=raw)
    else:
        derived_grant(episode, handle, binding, [plan["source"]],
                      retain=lambda: episode.lab.retain_artifact(raw, expected_sha256=pin))
    require(_read(episode, handle, binding) == raw, "Retained plan differs from the proposal")
    return binding


def open_accepted_plan(episode, handle, *, expected_sha256=None, order=False):
    """Return verified plan bytes from the episode without a checkpoint, client file or write."""
    episode._check_handle(handle)
    key = "investigation:" + handle["investigation_id"]
    row = episode.lab.entity(key)
    require(row["data"]["session_id"] == handle["session_id"], "Plan belongs to another session")
    pin = row["data"]["accepted_plan_sha256"]
    if pin is None:
        raise NotFound("This investigation has no accepted plan")
    require_digest(pin)
    if expected_sha256 is not None:
        require(pin == expected_sha256, "The investigation has a different accepted plan")
    binding = _binding(handle, pin, order=order)
    try:
        raw = _read(episode, handle, binding)
    except NotFound as exc:
        kind = "ORDER" if order else "calibration"
        raise NotFound(f"No accessible retained {kind} plan. Older acceptances may require the original plan file.") from exc
    plan = json.loads(raw)
    require(canonical_json(plan) == raw, "Expected canonical plan bytes")
    protocol = selected_protocol(order=order, plan=plan)
    protocol.check_plan(episode, handle, plan, pin)
    if order:
        owner_derived_grant(episode, handle, binding, plan["source"])
    else:
        derived_grant(episode, handle, binding, [plan["source"]])
    if episode.lab.entity(key)["version"] != row["version"]:
        raise Conflict("The investigation changed while reading its accepted plan")
    return raw
