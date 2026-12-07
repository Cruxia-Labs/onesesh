"""Retain an operator's teaching proposal for another operator before training admission."""
import json

from .catechism_adoption import _bound_grants, _envelope, _read, _scope, _view
from .catechism_codex import _id
from .catechism_order_records import _binding, _source_grant, _versions
from .contracts import canonical_json, digest, require
from .rust_client_v1 import Conflict, NotFound


def _document(packet, source):
    selection = packet["prepared"]["selection"]
    intervention = selection["intervention"]
    return dict(schema_version=1, kind="hypothesis", statement=(
        f"Proposed adapter training for {intervention['hypothesis_id']} in {selection['execution_id']}. "
        f"The proposal selects {intervention['permitted_change']['updates']} updates."),
        sources=[dict(kind="artifact", grant_id=source["grant_id"])],
        dependencies=[dict(kind="declared", version=1, record_id=packet["prepared"]["revision_record_id"])],
        revises=None)


def retain(episode, handle, *, proposal, prepared, plan_sha256):
    """Publish the selected proposal as a hypothesis. Its development cases stay outside the packet."""
    inv = _scope(episode, handle)
    packet = dict(schema="catechism-prepared-teaching/1", plan_sha256=plan_sha256,
                  proposal=proposal, prepared=prepared)
    raw = canonical_json(packet)
    source = _binding(inv, "teaching-proposal", raw)
    rid = _id("teaching-proposal", inv, source["sha256"])
    try:
        episode.lab.receipt(rid)
    except NotFound:
        parents = list(prepared["teaching"]["sources"].values())
        _source_grant(episode, handle, source, raw, parents, create=True)
        document = canonical_json(_document(packet, source))
        own = _binding(inv, "document", document)
        _source_grant(episode, handle, own, document, [source], create=True)
        revision_id = prepared["revision_record_id"]
        revision = _view(episode, handle, revision_id, head=episode.lab.info()["head"])
        inherited = _bound_grants(revision["record"]["data"])
        registry = "scientific_registry:" + inv
        versions = {registry: episode.lab.entity(registry)["version"], "scientific_record:" + rid: 0,
                    "scientific_record:" + revision_id: 1, **_versions([*inherited.values(), source, own])}
        command = _envelope(rid, "record.publish", versions, dict(record_id=rid, investigation_id=inv,
                            document_sha256=own["sha256"], grant_ids=[source["grant_id"], own["grant_id"]]))
        try:
            episode.lab.execute_scientific_record(command)
        except Conflict as conflict:
            # A concurrent operator may have published this content-bound record
            # at a different registry version. Only its retained receipt can settle that case.
            try:
                episode.lab.receipt(rid)
            except NotFound:
                raise conflict
    return reopen(episode, handle, rid)


def reopen(episode, handle, record_id):
    """Read the exact original selection and current grants using only an episode and a visible record ID."""
    inv = _scope(episode, handle)
    head = episode.lab.info()["head"]
    view = _view(episode, handle, record_id, head=head)
    doc = json.loads(view["document_json"])
    require(doc["kind"] == "hypothesis" and len(doc["sources"]) == 1
            and doc["sources"][0]["kind"] == "artifact", "Expected a retained teaching proposal")
    grants = _bound_grants(view["record"]["data"])
    source = grants[doc["sources"][0]["grant_id"]]
    require(record_id == _id("teaching-proposal", inv, source["sha256"]),
            "Record does not identify this episode's exact teaching proposal")
    raw = _read(episode, handle, source)
    packet = json.loads(raw)
    prepared = packet["prepared"]
    require(packet["schema"] == "catechism-prepared-teaching/1" and raw == canonical_json(packet)
            and source == _binding(inv, "teaching-proposal", raw)
            and canonical_json(_document(packet, source)).decode() == view["document_json"]
            and digest(packet["proposal"]) == prepared["proposal_sha256"]
            and digest(prepared["selection"]) == prepared["selection_sha256"]
            and digest(prepared["teaching"]) == prepared["teaching_sha256"]
            and prepared["selection"]["episode"] == prepared["teaching"]["episode"]
            == {k: handle[k] for k in ("generation", "session_id", "investigation_id")},
            "Retained teaching proposal differs from its published evidence")
    _source_grant(episode, handle, source, raw, list(prepared["teaching"]["sources"].values()), create=False)
    receipt = episode.lab.receipt(record_id)
    require(receipt["outcome"].get("record_id") == record_id and receipt["outcome"].get("dispatch_authorized") is False,
            "Expected a retained scientific proposal receipt")
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed while reopening the teaching proposal")
    return {**prepared, "proposal_record_id": record_id, "plan_sha256": packet["plan_sha256"],
            "proposal": packet["proposal"], "open_review_ids": view["review_state"]["data"]["open_review_ids"]}
