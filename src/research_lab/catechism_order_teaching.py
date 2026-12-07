"""Prepare a supervised adapter selection from two published numerical interpretations."""
from dataclasses import asdict
import hashlib
import json
import re

from .backends import catechism_adapter_dev as reader, catechism_adapter_learn as writer
from . import order_visit_journal as journal
from .catechism_adoption import _bound_grants, _read, _view
from .catechism_codex import _id
from .catechism_order_records import _binding, _provenance, _source_grant, interpretation_record
from .catechism_teaching_return import retain
from .contracts import ArtifactRef, ResearchIntervention, ResourceBounds, canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _ref(raw, media, visibility):
    return ArtifactRef(_sha(raw), len(raw), media, visibility)


def _frame(record_id, role, doc_sha, statement):
    # Keep byte offsets in the investigator's UTF-8 text, including literal
    # newlines, quotes and backslashes. The header never becomes a training span.
    header = canonical_json(dict(schema="catechism-order-teaching-text/1", role=role,
                                 record_id=record_id, document_sha256=doc_sha)) + b"\n"
    return header + statement.encode("utf-8"), len(header)


def framed_revision_record(investigation_id, grant, raw):
    """Read the revision named in a teaching frame. The caller verifies the original turn."""
    expected_grant = _id("order-source", investigation_id, "teaching-text", grant["sha256"])
    end = raw.find(b"\n", 0, 512)
    header = raw[:end] if end >= 0 else b""
    try:
        frame = json.loads(header) if header.startswith(b"{") else None
    except (ValueError, UnicodeError):
        frame = None
    is_frame = isinstance(frame, dict) and frame.get("schema") == "catechism-order-teaching-text/1"
    if not is_frame and grant["grant_id"] != expected_grant:
        return None
    require(is_frame and grant["grant_id"] == expected_grant and frame.get("role") == "revision"
            and isinstance(frame.get("record_id"), str) and re.fullmatch(r"cx-order-record-[a-f0-9]{64}", frame["record_id"])
            and set(frame) == {"schema", "role", "record_id", "document_sha256"}
            and canonical_json(frame) == header, "Expected the original ORDER revision teaching frame")
    require_digest(frame["document_sha256"])
    return frame["record_id"]


def read_published_turn(episode, handle, record_id, *, role, head, expected_chat_selection=None):
    """Join the scoped scientific document to its original numerical turn and return receipt."""
    require(role in ("decision", "revision"), "Expected the opening decision or subsequent revision")
    episode._check_handle(handle)
    episode._check_generation()
    inv = handle["investigation_id"]
    view = _view(episode, handle, record_id, head=head)
    row = view["record"]
    data = row["data"]
    raw = view["document_json"].encode("utf-8")
    doc = json.loads(raw)
    require(row["key"] == "scientific_record:" + record_id and row["version"] == 1
            and data["record_id"] == record_id and data["investigation_id"] == inv
            and data["kind"] == doc["kind"] == "interpretation"
            and data["document"] == dict(sha256=_sha(raw), size_bytes=len(raw)),
            "Expected this investigation's native interpretation")
    bound = _bound_grants(data)
    own = _binding(inv, "document", raw)
    require(bound.get(own["grant_id"]) == own and _read(episode, handle, own) == raw
            and bool(doc["sources"]), "Missing original interpretation grant")
    witness_grant = bound.get(doc["sources"][-1]["grant_id"])
    require(witness_grant is not None, "Missing ORDER model attribution")
    witness_raw = _read(episode, handle, witness_grant)
    witness = json.loads(witness_raw)
    phase = "initial" if role == "decision" else "revision"
    require(witness_grant == _binding(inv, "attribution", witness_raw)
            and witness.get("schema") == "catechism-order-model-attribution/1"
            and witness.get("phase") == phase
            and _id("order-record", inv, witness["plan_sha256"], phase) == record_id
            and witness["answer_sha256"] == _sha(doc["statement"].encode("utf-8")),
            "Model attribution differs from the selected interpretation")
    pins = dict(plan_sha=witness["plan_sha256"], phase=phase, after=journal.PHASES[phase], sources=witness["sources"])
    returned = journal.returned_receipt(episode, handle, **pins)
    stage_raw = journal.read_original(episode, handle, **pins)
    stage = json.loads(stage_raw)
    stage_sha = _sha(stage_raw)
    item = journal.item_id(handle, pins["plan_sha"], phase)
    original = journal.stage_binding(item, {"sha256": stage_sha})
    require(witness == {**_provenance(stage, stage_sha, returned), "stage_grant": original}
            and stage["phase"] == phase and stage["plan_sha256"] == pins["plan_sha"]
            and stage["turn"]["receipt"]["decoded_text"] == doc["statement"]
            and bound.get(original["grant_id"]) == original, "Interpretation differs from its committed model turn")
    if expected_chat_selection is not None:
        require(stage.get("prompt_format", {}).get("selection_sha256") == expected_chat_selection,
                "Development used a different chat format from the source revision")
    return stage, own, doc


def teaching_source(episode, handle, record_id, *, role, head, expected_chat_selection=None):
    """Reconstruct one granted teaching text from its exact native scientific document."""
    _, own, doc = read_published_turn(episode, handle, record_id, role=role, head=head,
                                      expected_chat_selection=expected_chat_selection)
    frame, offset = _frame(record_id, role, own["sha256"], doc["statement"])
    binding = _binding(handle["investigation_id"], "teaching-text", frame)
    _source_grant(episode, handle, binding, frame, [own], create=False)
    return binding, frame, offset


def _examples(examples, originals, offsets):
    require(type(examples) is list and 1 <= len(examples) <= 4096, "Select one to 4096 teaching examples")

    def translate(spans, allowed):
        require(type(spans) is list and 1 <= len(spans) <= 16, "Select between one and 16 original spans")
        translated = []
        for span in spans:
            writer._keys(span, ("source", "start", "end"))
            role, start, end = span["source"], span["start"], span["end"]
            require(type(role) is str and role in allowed and type(start) is int and type(end) is int
                    and 0 <= start < end <= len(originals[role]) and end - start <= 32768,
                    "Teaching span lies outside the selected original")
            # Both selected offsets must be on UTF-8 boundaries.
            originals[role][start:end].decode("utf-8")
            translated.append(dict(source=role, start=offsets[role] + start, end=offsets[role] + end))
        return translated

    result = []
    for example in examples:
        writer._keys(example, ("prompt", "completion"))
        prompt = translate(example["prompt"], ("decision", "result"))
        require(any(s["source"] == "result" for s in prompt), "The prompt must use the delivered result")
        result.append(dict(prompt=prompt, completion=translate(example["completion"], ("revision",))))
    return result


def prepare(episode, handle, *, plan, expected_plan_sha256, proposal, protocol, expected_protocol_sha256):
    """Retain the evidence-bound proposal and writer inputs for a separate training decision."""
    writer._keys(proposal, ("schema", "owner_id", "author_id", "execution_id", "hypothesis_id", "updates",
                            "timeout_seconds", "memory_mib", "source_sha256", "examples"))
    require(proposal["schema"] == "catechism-order-teaching-proposal/1", "Different teaching proposal schema")
    for key in ("owner_id", "author_id", "execution_id", "hypothesis_id"):
        writer._name(proposal[key])
    require(type(proposal["updates"]) is int and 1 <= proposal["updates"] <= 1500, "Invalid selected update count")
    bounds = ResourceBounds(max_cost_nusd=0, timeout_seconds=proposal["timeout_seconds"], memory_mib=proposal["memory_mib"])
    require_digest(expected_protocol_sha256)
    require(digest(protocol) == expected_protocol_sha256, "Development protocol differs from the frozen selection")
    before = episode.lab.info()["head"]
    options = dict(plan=plan, expected_plan_sha256=expected_plan_sha256, publish=False)
    first = interpretation_record(episode, handle, phase="initial", **options)
    last = interpretation_record(episode, handle, phase="revision", **options)
    parent = plan["model"]
    reader._protocol(protocol, parent["tokenizer_sha256"])
    if protocol["schema"] == "catechism-adapter-development/2":
        require("chat_renderer" in plan and protocol["chat_renderer"] == plan["chat_renderer"],
                "Development cases must use the originating ORDER investigator's selected chat format")
    require(parent["parent_sha256"] == digest(parent["parent_files"])
            and parent["parent_model_id"] == "model_" + digest(["catechism-local-parent/1", parent["parent_sha256"]])
            and all(r["model_id"] == parent["parent_model_id"] and r["attribution"]["parent_sha256"] == parent["parent_sha256"]
                    for r in (first, last)) and last["document"]["revises"] == first["record_id"]
            and last["opening_sha256"] == first["stage_sha256"], "Teaching lineage differs from the two model turns")
    check = last["attribution"]["comparison_authorization"]
    require(check["sha256"] == last["delivered_sha256"] and
            proposal["source_sha256"] == dict(decision=first["document_sha256"], result=check["sha256"],
                                               revision=last["document_sha256"]),
            "Teaching proposal selects different evidence")
    result = _read(episode, handle, check)
    records = {"decision": first, "revision": last}
    sources = {"result": check}
    originals = {"result": result}
    frames = {"result": result}
    offsets = {"result": 0}
    for role, record in records.items():
        statement = record["document"]["statement"]
        frames[role], offsets[role] = _frame(record["record_id"], role, record["document_sha256"], statement)
        originals[role] = statement.encode("utf-8")
        sources[role] = _binding(handle["investigation_id"], "teaching-text", frames[role])
    scope = {k: handle[k] for k in ("generation", "session_id", "investigation_id")}
    packet = dict(schema="catechism-supervised-teaching/1", episode=scope, author_id=proposal["author_id"],
                  tokenizer_sha256=parent["tokenizer_sha256"], sources=sources,
                  examples=_examples(proposal["examples"], originals, offsets))
    encoded = canonical_json(packet)
    require(len(encoded) <= 1024**2 and 0 < len(result) <= 8 * 1024**2, "Selected teaching inputs exceed writer bounds")
    iv = ResearchIntervention(hypothesis_id=proposal["hypothesis_id"], parent_model_id=parent["parent_model_id"],
            backend=writer.BACKEND, permitted_change=dict(writer.RECIPE, updates=proposal["updates"]),
            evidence=tuple(_ref(frames[r], "application/json" if r == "result" else "text/plain", "evidence")
                           for r in writer.ROLES),
            training_data=_ref(encoded, "application/json", "training"), objective=writer.OBJECTIVE,
            resources=bounds, evaluation_spec_id="spec_" + expected_protocol_sha256, runtime_digest=digest(writer.runtime()))
    selection = dict(schema="catechism-local-learn-selection/1", episode=scope, owner_id=proposal["owner_id"],
                     execution_id=proposal["execution_id"], parent_sha256=parent["parent_sha256"],
                     responds_to_sha256=sources["decision"]["sha256"], intervention=asdict(iv), intervention_id=iv.id)
    if episode.lab.info()["head"] != before:
        raise Conflict("Authority changed while preparing the teaching proposal")
    for role, record in records.items():
        _source_grant(episode, handle, sources[role], frames[role], [record["document_grant"]], create=True)
    head = episode.lab.info()["head"]
    for role in writer.ROLES:
        require(_read(episode, handle, sources[role]) == frames[role], "Selected teaching grant changed")
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed while checking the prepared sources")
    prepared = dict(selection=selection, selection_sha256=digest(selection), teaching=packet, teaching_sha256=_sha(encoded),
                    initial_record_id=first["record_id"], revision_record_id=last["record_id"],
                    proposal_sha256=digest(proposal), development_sha256=expected_protocol_sha256)
    return retain(episode, handle, proposal=proposal, prepared=prepared, plan_sha256=expected_plan_sha256)
