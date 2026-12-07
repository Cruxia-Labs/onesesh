"""An explicit local adapter choice by the authenticated owner of a Catechism episode."""
import hashlib
import json
import re
from urllib.parse import urlencode

from .catechism_codex import _id
from .contracts import require, require_digest
from .rust_client_v1 import ARTIFACT_LIMIT, Conflict, NotFound, canonical_bytes


EVIDENCE = {
    "selection": "catechism-local-learn-selection/1",
    "candidate": "catechism-local-learn-candidate/2",
    "protocol": "catechism-adapter-development/1",
    "readback": "catechism-adapter-development-readback/2",
}
CHAT_DEVELOPMENT_SCHEMAS = {
    "protocol": "catechism-adapter-development/2",
    "readback": "catechism-adapter-development-readback/3",
}
TEACHING = ("decision", "result", "revision")
CHOICES = {"adopt": "Adopt", "decline": "Decline"}


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _scope(episode, handle):
    episode._check_handle(handle)
    episode._check_generation()
    inv = handle["investigation_id"]
    if episode.lab.entity("investigation:" + inv)["data"]["session_id"] != handle["session_id"]:
        raise Conflict("Different investigation owner")
    return inv


def _envelope(command_id, kind, preconditions, payload):
    return dict(schema_version=2, command_id=command_id, type=kind, expected_head=None,
                preconditions=preconditions, payload=payload)


def _grant_id(inv, role, sha):
    return _id("fork-source", inv, role, sha)


def _grant(episode, handle, role, raw, sha):
    inv = handle["investigation_id"]
    gid = _grant_id(inv, role, sha)
    cmd = _envelope(gid, "science.grant", {"scientific_grant:" + gid: 0},
                    dict(grant_id=gid, investigation_id=inv, active=True, artifact_sha256=sha))
    try:
        episode.lab.receipt(gid, expected_request_hash=_sha(canonical_bytes(cmd)))
    except NotFound:
        episode.lab.retain_artifact(raw, expected_sha256=sha)
        episode.lab.execute_scientific_grant(cmd)
    binding = dict(grant_id=gid, grant_version=1, sha256=sha)
    require(_read(episode, handle, binding) == raw, "Granted local evidence differs")
    return binding


def grant_source(episode, handle, role, raw, *, expected_sha256):
    """Grant a standalone receipt. Its native lifetime is independent of the operational child choice."""
    _scope(episode, handle)
    require_digest(expected_sha256)
    require(isinstance(role, str) and role in EVIDENCE and type(raw) is bytes
            and 0 < len(raw) <= ARTIFACT_LIMIT and _sha(raw) == expected_sha256,
            "Expected the reviewed bytes and a known evidence role")
    value = json.loads(raw)
    require(type(value) is dict and isinstance(value.get("schema"), str) and
            (value["schema"] == EVIDENCE[role] or value["schema"] == CHAT_DEVELOPMENT_SCHEMAS.get(role)),
            "Evidence schema differs from role")
    return _grant(episode, handle, role, raw, expected_sha256)


def _read(episode, handle, binding):
    require(type(binding) is dict and set(binding) == {"grant_id", "grant_version", "sha256"}
            and type(binding["grant_version"]) is int and binding["grant_version"] > 0, "Invalid evidence grant")
    require_digest(binding["sha256"])
    return episode.read_evidence(handle, binding["grant_id"], grant_version=binding["grant_version"],
                                 expected_sha256=binding["sha256"])


def _check_originals(episode, handle, originals, expected_sha256):
    from .backends.catechism_adapter_selection import validate_handoff

    require(isinstance(originals, dict) and set(originals) == set(EVIDENCE), "Select all four original evidence roles")
    checked = validate_handoff(**originals, expected_sha256=expected_sha256)
    require(checked["episode"] == {k: handle[k] for k in ("generation", "session_id", "investigation_id")},
            "Local verification belongs to another episode")
    teaching = json.loads(originals["candidate"])["grants"]
    require(isinstance(teaching, dict) and set(teaching) == set(TEACHING), "Candidate teaching grants differ")
    for role in ("decision", "result"):
        _read(episode, handle, teaching[role])
    revision_bytes = _read(episode, handle, teaching["revision"])
    expected_ids = [_grant_id(handle["investigation_id"], role, expected_sha256[role]) for role in EVIDENCE]
    expected_ids.extend(teaching[role]["grant_id"] for role in TEACHING)
    require(len(set(expected_ids)) == len(expected_ids), "Evidence grant roles overlap")
    return checked, teaching, revision_bytes


def prepare(episode, handle, *, originals, expected_sha256):
    """Check all four receipts and current teaching grants before issuing any standalone metadata grants."""
    _scope(episode, handle)
    head = episode.lab.info()["head"]
    _check_originals(episode, handle, originals, expected_sha256)
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed during decision preparation")
    return {role: grant_source(episode, handle, role, originals[role], expected_sha256=expected_sha256[role])
            for role in EVIDENCE}


def _evidence(episode, handle, grants):
    require(type(grants) is dict and set(grants) == set(EVIDENCE), "Select all four original evidence roles")
    originals = {}
    for role in EVIDENCE:
        binding = grants[role]
        require(type(binding) is dict and type(binding.get("sha256")) is str and
                binding.get("grant_id") == _grant_id(handle["investigation_id"], role, binding["sha256"]) and
                binding.get("grant_version") == 1, "Different role-specific grant")
        originals[role] = _read(episode, handle, binding)
    checked, teaching, revision_bytes = _check_originals(
        episode, handle, originals, {role: grants[role]["sha256"] for role in EVIDENCE})
    bindings = [*(grants[r] for r in EVIDENCE), *(teaching[r] for r in TEACHING)]
    return checked, bindings, teaching["revision"], revision_bytes


def _document(choice, reason, model_id, bindings, revision_record_id):
    require(type(choice) is str and choice in CHOICES, "Choose adopt or decline explicitly")
    require(type(reason) is str and reason.strip(), "Supply the owner's reason")
    statement = f"{CHOICES[choice]} local adapter {model_id}.\n{reason}"
    require(len(statement.encode()) <= 32768, "Decision statement exceeds the native record bound")
    return dict(schema_version=1, kind="decision", statement=statement,
                sources=[dict(kind="artifact", grant_id=b["grant_id"]) for b in bindings],
                dependencies=[] if revision_record_id is None else
                [dict(record_id=revision_record_id, version=1, kind="declared")], revises=None)


def _allow(choice, checked):
    require(choice != "adopt" or checked["development_passed"] is True,
            "The selected child did not pass the precommitted development check")


def _view(episode, handle, record_id, *, head):
    require(isinstance(record_id, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,120}", record_id) is not None,
            "Invalid scientific record ID")
    query = urlencode(dict(generation=handle["generation"], expected_head=head))
    return episode.lab._read(f"/v2/sessions/{handle['session_id']}/investigations/"
                             f"{handle['investigation_id']}/records/{record_id}?{query}", dict)


def _bound_grants(data):
    return {b["grant_id"]: dict(grant_id=b["grant_id"], grant_version=b["version"], sha256=b["artifact_sha256"])
            for b in data["grant_bindings"]}


def _revision(episode, handle, revision_record_id, revision_grant, *, head, expected_chat_selection=None):
    if revision_record_id is None:
        return {}
    view = _view(episode, handle, revision_record_id, head=head)
    row = view["record"]
    data = row["data"]
    raw = view["document_json"].encode()
    document_sha = _sha(raw)
    require(row["key"] == "scientific_record:" + revision_record_id and row["version"] == 1
            and data["record_id"] == revision_record_id and data["investigation_id"] == handle["investigation_id"]
            and data["kind"] == "interpretation" and json.loads(raw)["kind"] == "interpretation"
            and data["document"] == dict(sha256=document_sha, size_bytes=len(raw)),
            "Revision record differs from candidate's original teaching source")
    if revision_grant["sha256"] != document_sha:
        require(re.fullmatch(r"cx-order-record-[0-9a-f]{64}", revision_record_id) is not None,
                "Revision record differs from candidate's original teaching source")
        from .catechism_order_teaching import teaching_source

        expected, _, _ = teaching_source(episode, handle, revision_record_id, role="revision", head=head,
                                         expected_chat_selection=expected_chat_selection)
        require(revision_grant == expected, "Revision record differs from candidate's original teaching source")
    elif expected_chat_selection is not None and revision_record_id.startswith("cx-order-record-"):
        from .catechism_order_teaching import read_published_turn

        _, original, _ = read_published_turn(episode, handle, revision_record_id, role="revision", head=head,
                                             expected_chat_selection=expected_chat_selection)
        require(revision_grant == original, "Revision grant differs from the original ORDER document")
    return _bound_grants(data)


def decide(episode, handle, *, choice, grants, reason, revision_record_id=None):
    """Publish one adopt/decline decision per candidate in this episode. A failed comparison may be declined."""
    inv = _scope(episode, handle)
    from .catechism_order_teaching import framed_revision_record

    checked, bindings, revision_grant, revision_bytes = _evidence(episode, handle, grants)
    _allow(choice, checked)
    sha = checked["candidate_sha256"]
    rid = _id("fork-decision", inv, sha)
    try:
        episode.lab.entity("scientific_record:" + rid)
    except NotFound:
        framed = framed_revision_record(inv, revision_grant, revision_bytes)
        if framed is not None:
            require(revision_record_id in (None, framed), "Selected revision differs from the ORDER teaching source")
            revision_record_id = framed
        doc = _document(choice, reason, checked["model_id"], bindings, revision_record_id)
        presentation = checked.get("development_chat_selection_sha256") if choice == "adopt" else None
        inherited = _revision(episode, handle, revision_record_id, revision_grant,
                              head=episode.lab.info()["head"], expected_chat_selection=presentation)
        raw = canonical_bytes(doc)
        own_id = _grant_id(inv, "decision-document", _sha(raw))
        require(len(set(inherited) | {b["grant_id"] for b in bindings} | {own_id}) <= 64,
                "Decision exceeds the native inherited grant bound")
        own = _grant(episode, handle, "decision-document", raw, _sha(raw))
        registry = "scientific_registry:" + inv
        try:
            registry_version = episode.lab.entity(registry)["version"]
        except NotFound:
            registry_version = 0
        all_bindings = [*bindings, own]
        conditions = {registry: registry_version, "scientific_record:" + rid: 0,
                      **{"scientific_grant:" + b["grant_id"]: b["grant_version"]
                         for b in [*inherited.values(), *all_bindings]}}
        if revision_record_id is not None:
            conditions["scientific_record:" + revision_record_id] = 1
        cmd = _envelope(rid, "record.publish", conditions, dict(record_id=rid, investigation_id=inv,
                        document_sha256=own["sha256"], grant_ids=[b["grant_id"] for b in all_bindings]))
        episode.lab.execute_scientific_record(cmd)
    existing = lookup(episode, handle, candidate_sha256=sha)
    # A retry of an older decision must use the dependency actually committed.
    if revision_record_id is None and existing["revision_record_id"] is not None:
        revision_record_id = framed_revision_record(inv, revision_grant, revision_bytes)
    if (existing["choice"], existing["reason"], existing["grants"], existing["revision_record_id"]) != (
        choice, reason, grants, revision_record_id
    ):
        raise Conflict("A different owner decision already exists for this candidate")
    return existing


def lookup(episode, handle, *, candidate_sha256):
    """Reopen an exact committed decision and recheck its full current source access. No grant is created."""
    require_digest(candidate_sha256)
    inv = _scope(episode, handle)
    rid = _id("fork-decision", inv, candidate_sha256)
    head = episode.lab.info()["head"]
    view = _view(episode, handle, rid, head=head)
    row = view["record"]
    data = row["data"]
    raw = view["document_json"].encode()
    doc = json.loads(raw)
    require(row["key"] == "scientific_record:" + rid and row["version"] == 1 and data["record_id"] == rid
            and data["investigation_id"] == inv and data["kind"] == "decision" and
            data["document"] == dict(sha256=_sha(raw), size_bytes=len(raw)), "Different native decision")
    by_id = _bound_grants(data)
    sources = doc["sources"]
    require(len(sources) == len(EVIDENCE) + len(TEACHING), "Incomplete native decision links")
    grants = {role: by_id[src["grant_id"]] for role, src in zip(EVIDENCE, sources[:len(EVIDENCE)], strict=True)}
    checked, bindings, revision_grant, _ = _evidence(episode, handle, grants)
    require(checked["candidate_sha256"] == candidate_sha256, "Decision belongs to another candidate")
    dependencies = doc["dependencies"]
    require(dependencies == data["dependencies"] and len(dependencies) <= 1, "Different native decision dependencies")
    revision_record_id = dependencies[0]["record_id"] if dependencies else None
    header, separator, reason = doc["statement"].partition("\n")
    choice = header.partition(" ")[0].lower()
    require(separator and canonical_bytes(_document(choice, reason, checked["model_id"], bindings, revision_record_id)) == raw,
            "Owner decision does not match its verified evidence")
    _allow(choice, checked)
    presentation = checked.get("development_chat_selection_sha256") if choice == "adopt" else None
    inherited = _revision(episode, handle, revision_record_id, revision_grant, head=head,
                          expected_chat_selection=presentation)
    own = dict(grant_id=_grant_id(inv, "decision-document", _sha(raw)), grant_version=1, sha256=_sha(raw))
    require(by_id == {**inherited, **{b["grant_id"]: b for b in [*bindings, own]}} and
            _read(episode, handle, own) == raw,
            "Decision source or native grant versions differ")
    receipt = episode.lab.receipt(rid)
    require(receipt["outcome"].get("record_id") == rid and receipt["outcome"].get("dispatch_authorized") is False,
            "Missing authenticated native decision receipt")
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed during decision readback")
    return dict(choice=choice, reason=reason, grants=grants, checked=checked, record_id=rid, receipt=receipt,
                recorded_by="authenticated episode owner", scope="episode_local_adapter",
                revision_record_id=revision_record_id, open_review_ids=view["review_state"]["data"]["open_review_ids"])
