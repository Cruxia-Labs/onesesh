"""Commit the private cohort originals before handing the unaided pair to a curator."""
import hashlib
import json
import os
import stat
from pathlib import Path

from . import catechism_adoption
from .catechism_codex import _id
from .catechism_comparison import _render, _verify_numerical_receipt
from .catechism_exposure import ARMS, read_model_inputs
from .contracts import canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(directory_fd, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "Expected a bounded regular cohort file")
        raw = source.read(limit + 1)
        require(len(raw) == info.st_size, "Cohort file size changed")
        return raw


def _json(raw, expected_sha):
    require_digest(expected_sha)
    require(_sha(raw) == expected_sha, "Cohort original differs from its selected digest")
    obj = json.loads(raw)
    require(isinstance(obj, dict) and canonical_json(obj) == raw, "Expected an original canonical JSON object")
    return obj


def _inspect(episode, handle, directory_fd, manifest_sha, head, access_head):
    require_digest(head)
    m = _json(_read(directory_fd, "manifest.json", 65536), manifest_sha)
    cached = m["schema"] == "catechism-local-cohort/3"
    chat_cohort = m["schema"] == "catechism-local-cohort/2" or (cached and "chat_renderer" in m)
    require((cached or chat_cohort or m["schema"] == "catechism-local-cohort/1") and m["head"] == head
            and m["generation"] == handle["generation"] and m["first_investigation_id"] == handle["investigation_id"],
            "Cohort was prepared at a different head, investigation or generation")
    for field in ("assignment_sha256", "candidate_sha256"):
        require_digest(m[field])
    assignment = _json(_read(directory_fd, "assignment.json", 256 * 1024), m["assignment_sha256"])
    require(assignment["first_episode"]["investigation_id"] == handle["investigation_id"],
            "Assignment belongs to a different first episode")
    exposure, inputs = read_model_inputs(episode.lab, assignment, expected_assignment_sha256=m["assignment_sha256"],
                                         expected_head=access_head)
    decision = catechism_adoption.lookup(episode, handle, candidate_sha256=m["candidate_sha256"])
    checked = decision["checked"]
    require(decision["record_id"] == m["decision_id"] and decision["choice"] == "adopt"
            and checked["development_passed"] is True and checked["candidate_sha256"] == m["candidate_sha256"],
            "Cohort does not match the current owner decision")
    selected = None
    if not cached:
        require(not ({"decoder", "origin_tokenizer_sha256", "reader_runtime"} & m.keys()),
                "Previous cohort versions cannot select the cached decoder")
    if chat_cohort or cached:
        from .catechism_cohort_origin import origin_chat_binding, resolve_origin_format
        from .catechism_exposure import verify_retrieval_origin

        require_digest(m["origin_plan_sha256"])
        origin = origin_chat_binding(episode, handle, decision)
        require(origin is not None and origin["plan_sha256"] == m["origin_plan_sha256"]
                and m["origin_parent_tensor_sha256"] == origin["parent_tensor_sha256"],
                "Cohort renderer or parent tensor differs from the adopted investigator's first visit")
        if cached:
            require(origin.get("decoder") and m["decoder"] == origin["decoder"]
                    and m["origin_tokenizer_sha256"] == origin["tokenizer_sha256"]
                    and m["reader_runtime"] == checked["reader_runtime"]
                    and chat_cohort == ("selection_sha256" in origin),
                    "Cohort decoder or framing differs from the source revision")
        else:
            require("decoder" not in origin, "Second visit must preserve the originating cached decoder")
        if chat_cohort:
            selected = resolve_origin_format(origin, m["origin_plan_sha256"], m["chat_renderer"])
            require(m["renderer"] == selected["schema"], "Different cohort renderer")
        else:
            require(m["renderer"] == "catechism-content-alias-json/1", "Different raw cohort renderer")
        version = m["retrieval_grant_version"]
        require(type(version) is int and version > 0, "Expected an originating retrieval grant version")
        verify_retrieval_origin(episode.lab, assignment, expected_head=access_head, grant_version=version)
        intent = {k: v for k, v in m.items() if k not in ("schema", "proposals")}
        intent["schema"] = "catechism-local-cohort-intent/3" if cached else "catechism-local-cohort-intent/2"
        require(_read(directory_fd, "intent.json", 65536) == canonical_json(intent),
                "Cohort differs from its pre-generation intent")
    else:
        require(m["renderer"] == "catechism-content-alias-json/1"
                and not ({"chat_renderer", "origin_plan_sha256", "origin_parent_tensor_sha256", "retrieval_grant_version"} & m.keys()),
                "Different cohort renderer")
    require(m["request_sha256s"] == exposure["request_sha256s"]
            and m["prompt_sha256s"] == {role: _sha(_render(messages, selected)) for role, messages in inputs.items()},
            "Cohort differs from the currently accessible original requests")
    require(all(set(m[key]) == set(ARMS) for key in ("proposals", "prompt_sha256s", "request_sha256s")),
            "Incomplete cohort role inventory")
    summaries = m["proposals"]
    pair = {}
    original_texts = {}
    for role in ARMS:
        p = summaries[role]
        text_name, receipt_name = role + ".txt", role + ".json"
        require((p["text_file"], p["receipt_file"]) == (text_name, receipt_name), "Different original file selection")
        # These are precisely the filenames produced by run_cohort, never manifest-supplied paths.
        r = _json(_read(directory_fd, receipt_name, 8 * 1024**2), p["receipt_sha256"])
        raw = _read(directory_fd, text_name, 8 * 1024**2)
        if chat_cohort or cached:
            _verify_numerical_receipt(m, inputs[role], r, origin_context=origin.get("model_context_tokens"))
        require_digest(m["request_sha256s"][role])
        for key in ("tokenizer_sha256", "tensor_sha256", "decoded_text_sha256", "prompt_sha256"):
            require_digest(r[key])
        proposal_schema = "catechism-local-proposal/3" if cached else "catechism-local-proposal/1"
        require(r["schema"] == proposal_schema and r["role"] == role
                and raw == r["decoded_text"].encode("utf-8") and _sha(raw) == r["decoded_text_sha256"]
                and r["prompt_sha256"] == m["prompt_sha256s"][role] == _sha(r["prompt"].encode("utf-8"))
                and all(p[k] == r[k] for k in ("model_id", "tensor_sha256", "prompt_sha256", "decoded_text_sha256",
                                               "generated_length", "stop_reason", "tokenizer_sha256"))
                and len(r["prompt_token_ids"]) == p["token_count"]
                and digest(r["prompt_token_ids"]) == p["prompt_tokens_sha256"]
                and digest(r["generation"]) == p["decoding_sha256"]
                and 0 < len(r["generated_token_ids"]) == r["generated_length"] <= m["max_new_tokens"]
                and r["generation"]["max_new_tokens"] == m["max_new_tokens"]
                and r["generation"]["stop_token_ids"] == m["stop_token_ids"]
                and r["memory_mib"] == m["memory_mib"] and r["timeout_seconds"] == m["timeout_seconds"],
                "Proposal bytes or generation metadata differ from the cohort")
        require(r["model_id"] == checked["model_id" if role == "child" else "parent_model_id"]
                and r["parent_sha256"] == checked["parent_sha256"]
                and r["adapter_sha256"] == (checked["adapter_sha256"] if role == "child" else None)
                and r["candidate_sha256"] == (m["candidate_sha256"] if role == "child" else None)
                and (role != "child" or r["tensor_sha256"] == checked["tensor_sha256"]),
                "Proposal model differs from the selected parent or child")
        if role in ("parent", "child"):
            pair[role] = [p["decoded_text_sha256"], p["receipt_sha256"]]
            original_texts[role] = r["decoded_text"]
    require(m["prompt_sha256s"]["parent"] == m["prompt_sha256s"]["child"] != m["prompt_sha256s"]["parent_with_retrieval"]
            and summaries["parent"]["tensor_sha256"] == summaries["parent_with_retrieval"]["tensor_sha256"]
            and summaries["parent"]["prompt_tokens_sha256"] == summaries["child"]["prompt_tokens_sha256"]
            and summaries["parent"]["prompt_tokens_sha256"] != summaries["parent_with_retrieval"]["prompt_tokens_sha256"]
            and len({(p["tokenizer_sha256"], p["decoding_sha256"]) for p in summaries.values()}) == 1,
            "Cohort conditions differ")
    identity = _id("proposal-pair", handle["generation"], handle["investigation_id"], m["assignment_sha256"])
    commitment = digest(["catechism-local-unaided-pair/1", handle["investigation_id"], head, manifest_sha, pair])
    # The curator's two-case comparison uses only bindings recovered from these same verified originals.
    parent_outputs = {}
    for role in ("parent", "parent_with_retrieval"):
        parent_outputs[role] = {key: summaries[role][key] for key in (
            "model_id", "tensor_sha256", "tokenizer_sha256", "decoded_text_sha256", "receipt_sha256",
            "prompt_sha256", "prompt_tokens_sha256", "decoding_sha256")}
        parent_outputs[role]["request_sha256"] = m["request_sha256s"][role]
    bindings = {
        "case": {k: assignment[k] for k in ("question_sha256", "case_source_sha256s")},
        "arms": assignment["arms"],
        "manifest_sha256": manifest_sha,
        "parent_outputs": parent_outputs,
        "conditions": {"candidate_sha256": m["candidate_sha256"], "decision_id": decision["record_id"],
                       "revision_id": decision.get("revision_record_id"), "first_episode": assignment["first_episode"],
                       "renderer": m["renderer"], "system_sha256": digest(inputs["parent"][0]),
                       "tokenizer": summaries["parent"]["tokenizer_sha256"],
                       "decoding": summaries["parent"]["decoding_sha256"],
                       "memory_mib": m["memory_mib"], "timeout_seconds": m["timeout_seconds"]},
    }
    if chat_cohort or cached:
        bindings["conditions"].update(origin_plan_sha256=m["origin_plan_sha256"],
                                      origin_parent_tensor_sha256=m["origin_parent_tensor_sha256"],
                                      retrieval_grant_version=m["retrieval_grant_version"])
    if chat_cohort:
        bindings["conditions"]["chat_renderer_sha256"] = digest(selected)
    if cached:
        bindings["conditions"]["decoder_sha256"] = digest(m["decoder"])
    return identity, commitment, original_texts, bindings, decision


def _checked_pair(episode, handle, directory_fd, expected_manifest_sha256, expected_head, *, create):
    episode._check_handle(handle)
    episode._check_generation()
    access_head = episode.lab.info()["head"]
    grant_id, pair_sha, texts, bindings, decision = _inspect(
        episode, handle, directory_fd, expected_manifest_sha256, expected_head, access_head)
    # Only this opaque record leaves local custody. Neither the proposals nor their arm mapping enter a context.
    raw = canonical_json({"schema": "catechism-local-pair-commitment/1", "pair_sha256": pair_sha})
    artifact = _sha(raw)
    cmd = {"type": "science.grant", "schema_version": 2, "command_id": grant_id, "expected_head": expected_head,
           "preconditions": {"scientific_grant:" + grant_id: 0},
           "payload": {"grant_id": grant_id, "investigation_id": handle["investigation_id"],
                       "artifact_sha256": artifact, "active": True}}
    lab = episode.lab
    try:
        receipt = lab.receipt(grant_id, expected_request_hash=_sha(canonical_bytes(cmd)))
    except NotFound:
        if not create:
            raise
        if bindings["conditions"]["renderer"] == "catechism-content-alias-json/1" and "decoder_sha256" not in bindings["conditions"]:
            from .catechism_cohort_origin import origin_chat_binding
            require(origin_chat_binding(episode, handle, decision) is None,
                    "A new commitment for a native-chat first visit or a cached decoder must preserve its prompt format and decoder")
        if lab.info()["head"] != expected_head:
            raise Conflict("The cohort head is stale")
        lab.retain_artifact(raw, expected_sha256=artifact)
        receipt = lab.execute_scientific_grant(cmd)  # Native CAS also covers the gap after the preflight.
        access_head = receipt["head"]
    scoped = lab.read_episode_evidence(handle["session_id"], handle["investigation_id"], grant_id, grant_version=1,
                                       generation=handle["generation"], expected_sha256=artifact,
                                       expected_size_bytes=len(raw))
    require(scoped == raw, "Committed evidence differs from the private pair")
    if lab.info()["head"] != access_head:
        raise Conflict("Authority changed while verifying the pair; recover the original receipt")
    proof = {"grant_id": grant_id, "pair_sha256": pair_sha, "artifact_sha256": artifact, "receipt": receipt}
    return proof, texts, access_head, bindings


def _pair(episode, handle, directory, expected_manifest_sha256, expected_head, *, create):
    fd = os.open(Path(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        proof, _, _, _ = _checked_pair(episode, handle, fd, expected_manifest_sha256, expected_head, create=create)
        return proof
    finally:
        os.close(fd)


def commit_pair(episode, handle, *, directory, expected_manifest_sha256, expected_head):
    """Commit once at the cohort's head. On uncertain delivery recover with lookup_pair."""
    return _pair(episode, handle, directory, expected_manifest_sha256, expected_head, create=True)


def lookup_pair(episode, handle, *, directory, expected_manifest_sha256, expected_head):
    """Recheck private originals, current permissions and the exact prior receipt using reads only."""
    return _pair(episode, handle, directory, expected_manifest_sha256, expected_head, create=False)
