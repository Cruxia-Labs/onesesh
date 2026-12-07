"""Publish and reopen scientific interpretations from verified local ORDER turns."""
import hashlib
import json

from .catechism_decoder_selection import protocol as selected_protocol
from . import order_visit_journal as journal
from .catechism_adoption import _bound_grants, _envelope, _read, _view
from .catechism_codex import _id
from .contracts import require
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _versions(bindings):
    return {"scientific_grant:" + b["grant_id"]: b["grant_version"] for b in bindings}


def _binding(inv, role, raw):
    sha = _sha(raw)
    return dict(grant_id=_id("order-source", inv, role, sha), grant_version=1, sha256=sha)


def _source_grant(episode, handle, binding, raw, parents, *, create):
    def retain():
        return episode.lab.retain_artifact(raw, expected_sha256=binding["sha256"])

    journal.derived_grant(episode, handle, binding, parents, retain=retain if create else None)
    require(_read(episode, handle, binding) == raw, "Different evidence for the returned interpretation")


def _provenance(stage, stage_sha, returned):
    turn = stage["turn"]
    receipt = turn["receipt"]
    return dict(schema="catechism-order-model-attribution/1", phase=stage["phase"],
                plan_sha256=stage["plan_sha256"], question_sha256=stage["question_sha256"],
                stage_sha256=stage_sha, model_id=stage["model_id"], parent_sha256=receipt["parent_sha256"],
                tensor_sha256=receipt["tensor_sha256"], numerical_receipt_sha256=turn["receipt_sha256"],
                prompt_sha256=receipt["prompt_sha256"], answer_sha256=receipt["decoded_text_sha256"],
                opening_sha256=stage["opening_sha256"], delivered_sha256=stage["delivered_sha256"],
                returned={k: returned[k] for k in ("command_id", "request_hash", "head", "sequence")},
                sources=stage["sources"], recorded_by="authenticated episode operator",
                turn_executor="supervised local decoder", decoder_source_sha256=receipt["source_sha256"],
                comparison_authorization=stage["sources"][1] if stage["phase"] == "revision" else None,
                check_proposer="unrecorded", check_executor="unrecorded", scientific_validity_established=False)


def interpretation_record(episode, handle, *, plan, expected_plan_sha256, phase, publish, check=None):
    """Use the retained numerical output as the statement. The read path cannot grant or publish."""
    visit = selected_protocol(order=True, plan=plan)
    raw = visit.read_stage(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256,
                           phase=phase, check=check)
    stage = json.loads(raw)
    returned = journal.returned_receipt(episode, handle, plan_sha=expected_plan_sha256, phase=phase,
                                        after=journal.PHASES[phase], sources=stage["sources"])
    statement = stage["turn"]["receipt"]["decoded_text"]
    require(0 < len(statement.encode()) <= 32768, "Original exceeds the scientific statement size or is empty")
    inv = handle["investigation_id"]
    rid = _id("order-record", inv, expected_plan_sha256, phase)
    head = episode.lab.info()["head"]
    try:
        view = _view(episode, handle, rid, head=head)
    except NotFound:
        if not publish:
            raise
        view = None
    inherited = {}
    previous = None
    if phase == "revision":
        previous = _id("order-record", inv, expected_plan_sha256, "initial")
        first = interpretation_record(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256,
                                      phase="initial", publish=False)
        require(first["record_id"] == previous and first["stage_sha256"] == stage["opening_sha256"],
                "Revision refers to a different published opening")
        inherited = {b["grant_id"]: b for b in first["grants"]}

    stage_sha = _sha(raw)
    item = journal.item_id(handle, expected_plan_sha256, phase)
    original = journal.stage_binding(item, {"sha256": stage_sha})
    witness = _provenance(stage, stage_sha, returned)
    witness["stage_grant"] = original
    witness_raw = canonical_bytes(witness)
    witness_binding = _binding(inv, "attribution", witness_raw)
    inputs = [*stage["sources"], original]
    sources = [*inputs, witness_binding]
    doc = dict(schema_version=1, kind="interpretation", statement=statement,
               sources=[dict(kind="artifact", grant_id=b["grant_id"]) for b in sources],
               dependencies=[dict(record_id=previous, version=1, kind="declared")] if previous else [],
               revises=previous)
    doc_raw = canonical_bytes(doc)
    own = _binding(inv, "document", doc_raw)
    create = view is None
    parents = {**inherited, **{b["grant_id"]: b for b in inputs}}
    _source_grant(episode, handle, witness_binding, witness_raw, list(parents.values()), create=create)
    parents[witness_binding["grant_id"]] = witness_binding
    _source_grant(episode, handle, own, doc_raw, list(parents.values()), create=create)
    expected = {**parents, own["grant_id"]: own}
    if create:
        registry = "scientific_registry:" + inv
        try:
            version = episode.lab.entity(registry)["version"]
        except NotFound:
            version = 0
        preconditions = {registry: version, "scientific_record:" + rid: 0, **_versions(expected.values())}
        if previous:
            preconditions["scientific_record:" + previous] = 1
        command = _envelope(rid, "record.publish", preconditions, dict(record_id=rid, investigation_id=inv,
                            document_sha256=own["sha256"], grant_ids=[b["grant_id"] for b in [*sources, own]]))
        episode.lab.execute_scientific_record(command)
        head = episode.lab.info()["head"]
        view = _view(episode, handle, rid, head=head)
    row = view["record"]
    data = row["data"]
    require(row["key"] == "scientific_record:" + rid and row["version"] == 1 and data["record_id"] == rid
            and data["investigation_id"] == inv and data["document"] == dict(sha256=own["sha256"], size_bytes=len(doc_raw))
            and view["document_json"].encode() == doc_raw and _bound_grants(data) == expected
            and all(data[k] == doc[k] for k in ("kind", "sources", "dependencies", "revises"))
            and data["scientific_validity_established"] is False, "Stored interpretation differs from returned model words")
    receipt = episode.lab.receipt(rid)
    require(receipt["outcome"].get("record_id") == rid and receipt["outcome"].get("dispatch_authorized") is False
            and returned["sequence"] < receipt["sequence"], "Missing publication receipt for the original turn")
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed while reopening the interpretation")
    return dict(record_id=rid, phase=phase, document_sha256=own["sha256"], document_grant=own,
                document=doc, grants=list(expected.values()), stage_sha256=stage_sha, stage_grant=original,
                model_id=stage["model_id"],
                opening_sha256=stage["opening_sha256"], delivered_sha256=stage["delivered_sha256"],
                attribution=witness, attribution_grant=witness_binding, receipt=receipt)
