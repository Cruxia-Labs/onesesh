"""Return a supervised check to the adopted child after both unaided cases are scored."""

import os
import stat

from . import catechism_scoring as scoring
from .backends import catechism_chat_renderer as chat
from .backends.catechism_local_turn import protocol_content
from .backends.catechism_proposal import MAX_PROMPT_BYTES, MAX_RECEIPT_BYTES, MAX_SEQUENCE
from .catechism_commitment import _json, _read, _sha
from .catechism_comparison import _normalized_messages, _verify_numerical_receipt
from .catechism_exposure import read_model_inputs
from .contracts import canonical_json, require, require_digest
from .rust_client_v1 import Conflict, canonical_bytes


def _check_result(lab, arm, generation, binding, expected):
    require(type(binding) is dict and set(binding) == {"grant_id", "version", "sha256", "size_bytes"}
            and type(binding["version"]) is int and binding["version"] > 0
            and type(binding["size_bytes"]) is int and 0 < binding["size_bytes"] <= MAX_PROMPT_BYTES,
            "Select a bounded, versioned result grant from the child's investigation")
    require_digest(binding["sha256"])
    raw = lab.read_episode_evidence(arm["session_id"], arm["investigation_id"], binding["grant_id"],
                                    grant_version=binding["version"], generation=generation,
                                    expected_sha256=binding["sha256"], expected_size_bytes=binding["size_bytes"])
    record = _json(raw, binding["sha256"])
    fields = {"schema", *expected, "instrument", "authorized_by", "executed_by", "result"}
    require(set(record) == fields and record["schema"] == "catechism-supervised-check-result/1"
            and all(record[k] == v for k, v in expected.items()),
            "Supervised check does not belong to this case, proposal and scored round")
    require(all(type(record[k]) is str and 0 < len(record[k].strip()) <= 256
                for k in ("instrument", "authorized_by", "executed_by"))
            and type(record["result"]) is str and bool(record["result"]),
            "Expected a complete textual result and the supervisor's attribution")
    return record


def child_followthrough(episode, handle, *, plan, expected_plan_sha256, cohorts, case, result_grant,
                        response=None, expected_response_sha256=None):
    """Prepare model input or validate a supplied worker receipt. Neither path starts a worker."""
    result, _, _ = _checked_child(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256,
        cohorts=cohorts, case=case, result_grant=result_grant, response=response,
        expected_response_sha256=expected_response_sha256)
    return result


def _checked_child(episode, handle, *, plan, expected_plan_sha256, cohorts, case, result_grant,
                   response, expected_response_sha256):
    require(case in scoring.CASES, "Choose the primary or companion case")
    require((response is None) == (expected_response_sha256 is None), "Select the response and its digest together")
    scores, _, group, _ = scoring._scores(episode, handle, plan, expected_plan_sha256, cohorts,
                                         reports=None, report_sha256s=None, commit=False)
    bound = group["bindings"][case]
    arm = bound["arms"]["child"]
    fd = os.open(cohorts[case]["directory"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require((info.st_dev, info.st_ino) == bound["directory_identity"] and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) & 0o077 == 0, "Curator cohort directory changed")
        manifest = _json(_read(fd, "manifest.json", 65536), bound["manifest_sha256"])
        assignment = _json(_read(fd, "assignment.json", 256 * 1024), manifest["assignment_sha256"])
        proposal_sha = manifest["proposals"]["child"]["receipt_sha256"]
        original = _json(_read(fd, "child.json", MAX_RECEIPT_BYTES), proposal_sha)
    finally:
        os.close(fd)
    selection = {"cohort_manifest_sha256": bound["manifest_sha256"], "proposal_sha256": proposal_sha,
                 "score_commitment_sha256": scores["artifact_sha256"]}
    check = _check_result(episode.lab, arm, handle["generation"], result_grant, selection)
    _, visible = read_model_inputs(episode.lab, assignment, expected_assignment_sha256=manifest["assignment_sha256"],
                                   expected_head=group["head"])
    messages = _normalized_messages(visible["child"])
    proposal = original["decoded_text"]
    renderer = manifest.get("chat_renderer")
    if renderer:
        # The raw original is retained. A terminal ChatML delimiter is already supplied by the renderer.
        pins = {"terminal_special_tokens": {str(renderer["end_token_id"]): chat.END}}
        proposal = protocol_content(original, pins)["text"]
    prompt_result = canonical_json({"instrument": check["instrument"], "result": check["result"]}).decode()
    messages.extend([{"role": "assistant", "content": proposal},
                     {"role": "user", "content": "Here is the complete supervised check result. "
                      "Explain what it changes about your proposal and cite the observation.\n" + prompt_result}])
    prompt = chat.render(renderer, messages) if renderer else canonical_bytes(messages)
    require(0 < len(prompt) <= MAX_PROMPT_BYTES, "The complete continuation exceeds the worker's prompt bound")
    limits = {k: manifest[k] for k in ("max_new_tokens", "stop_token_ids", "timeout_seconds", "memory_mib")}
    context = {"schema": "catechism-child-check-context/1", **selection, "case": case,
               "generation": handle["generation"], "arm": arm, "model_id": original["model_id"],
               "tensor_sha256": original["tensor_sha256"], "candidate_sha256": manifest["candidate_sha256"],
               "adoption_record_id": manifest["decision_id"], "original_request_sha256": manifest["request_sha256s"]["child"],
               "result_grant": result_grant,
               "check_attribution": {k: check[k] for k in ("instrument", "authorized_by", "executed_by")},
               "prompt": prompt.decode(), "prompt_sha256": _sha(prompt), "limits": limits,
               "decoder": "kv-cache-v1" if manifest.get("decoder") else "full-prefix-v1"}
    if response is not None:
        require(type(response) is bytes and 0 < len(response) <= MAX_RECEIPT_BYTES,
                "Select the full bounded numerical response")
        receipt = _json(response, expected_response_sha256)
        unchanged = ("schema", "role", "model_id", "tensor_sha256", "candidate_sha256", "parent_sha256",
                     "adapter_sha256", "tokenizer_sha256", "generation", "runtime", "source_sha256", "model_context_tokens")
        require(all(receipt[k] == original[k] for k in unchanged) and receipt["prompt"] == context["prompt"]
                and receipt["prompt_sha256"] == context["prompt_sha256"]
                and _sha(receipt["decoded_text"].encode()) == receipt["decoded_text_sha256"]
                and type(receipt["generated_length"]) is int
                and len(receipt["generated_token_ids"]) == receipt["generated_length"] <= limits["max_new_tokens"]
                and len(receipt["prompt_token_ids"]) + limits["max_new_tokens"] <= min(original["model_context_tokens"], MAX_SEQUENCE),
                "Returned response differs from the adopted child or complete check input")
        _verify_numerical_receipt(manifest, messages, receipt, origin_context=original.get("model_context_tokens"))
        context = {"schema": "catechism-child-check-response/1", "context_sha256": _sha(canonical_json(context)),
                   **selection, "case": case, "result_grant": result_grant, "model_id": original["model_id"],
                   "prompt_sha256": context["prompt_sha256"], "response_sha256": expected_response_sha256,
                   "decoded_text": receipt["decoded_text"]}
    if episode.lab.info()["head"] != group["head"]:
        raise Conflict("Authority changed during the supervised child read")
    return context, arm, group["head"]
