"""Supervise three isolated offline proposal reads on prepared Catechism contexts."""
import hashlib
import json
import os
import stat
from pathlib import Path

from . import catechism_adoption
from .backends import catechism_adapter_learn as originals
from .catechism_exposure import ARMS, read_model_inputs
from .contracts import canonical_json, require, require_digest
from .rust_client_v1 import canonical_bytes


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _normalized_messages(messages):
    """Keep the inspected instructions, question and evidence; normalize only per-session aliases."""
    system, user = messages
    envelope = json.loads(user["content"])
    question, = envelope["owner_messages"]
    question["message_id"] = "q-" + _sha(question["text"].encode())
    for item in envelope["materials"]:
        item["id"] = "grant:" + item["sha256"]
    return [system, {"role": "user", "content": canonical_bytes(envelope).decode()}]


def _render(messages, chat_renderer=None):
    normalized = _normalized_messages(messages)
    if chat_renderer is None:
        return canonical_bytes(normalized)
    from .backends import catechism_chat_renderer as chat
    return chat.render(chat_renderer, normalized)


def _cached_input_tokens(parent, prompts, origin, runtime, max_new_tokens):
    """Measure each complete prompt before the first arm can consume a numerical start."""
    from importlib.metadata import version
    from tokenizers import Tokenizer
    from .backends.catechism_proposal import MAX_PROMPT_BYTES, MAX_SEQUENCE

    require(version("tokenizers") == runtime["tokenizers"], "Cached cohort tokenizer runtime differs")
    path = Path(parent) / "tokenizer.json"
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size > 0, "Expected the selected tokenizer file")
        require(hashlib.file_digest(stream, "sha256").hexdigest() == origin["tokenizer_sha256"],
                "Cached cohort tokenizer differs from the source revision")
        stream.seek(0)
        raw = stream.read(metadata.st_size + 1)
    require(len(raw) == metadata.st_size and _sha(raw) == origin["tokenizer_sha256"],
            "Cached cohort tokenizer changed during selection")
    tokenizer = Tokenizer.from_buffer(raw)
    tokenizer.no_padding()
    tokenizer.no_truncation()
    limit = origin["model_context_tokens"]
    require(type(limit) is int and limit > 0, "Missing numerical context limit from the source revision")
    measured = {}
    for role, prompt in prompts.items():
        require(0 < len(prompt) <= MAX_PROMPT_BYTES, f"Complete {role} prompt exceeds the worker's byte limit")
        tokens = tokenizer.encode(prompt.decode("utf-8"), add_special_tokens=False).ids
        required = len(tokens) + max_new_tokens
        require(tokens and required <= min(limit, MAX_SEQUENCE),
                f"{role} requires {required} tokens ({len(tokens)} input + {max_new_tokens} output), "
                f"model context {limit}, worker limit {MAX_SEQUENCE}")
        measured[role] = tokens
    require(measured["parent"] == measured["child"] != measured["parent_with_retrieval"],
            "Cached cohort tokenizer did not preserve the intended evidence conditions")
    return measured


def _verify_numerical_receipt(plan, messages, receipt, *, origin_context=None):
    from . import catechism_prompt_format as formatting
    from .catechism_local_investigation import _generation, _limits

    selected = plan.get("chat_renderer")
    cached = plan.get("decoder")
    limits = _limits(**{name: plan[name] for name in ("max_new_tokens", "stop_token_ids", "timeout_seconds", "memory_mib")})
    settings = _generation(limits)
    if cached:
        settings = {**settings, "use_cache": True}
        require(receipt["schema"] == "catechism-local-proposal/3" and
                receipt["source_sha256"] == cached["cohort_source_sha256"]
                and receipt["tokenizer_sha256"] == plan["origin_tokenizer_sha256"]
                and receipt["runtime"] == plan["reader_runtime"]
                and limits["stop_token_ids"] == cached["stop_token_ids"],
                "The receipt differs from the cached cohort selection")
    if selected is not None:
        require(selected["end_token_id"] in limits["stop_token_ids"]
                and receipt["tokenizer_sha256"] == selected["tokenizer_sha256"],
                "Cohort chat tokenizer or message boundary differs")
    require(canonical_json(receipt["generation"]) == canonical_json(settings)
            and all(receipt[k] == limits[k] for k in ("timeout_seconds", "memory_mib")),
            "Cohort numerical turn differs from its enrolled tokenizer, decoding or limits")
    if receipt["role"] in ("parent", "parent_with_retrieval"):
        require(receipt["tensor_sha256"] == plan["origin_parent_tensor_sha256"],
                "Second-visit parent tensor differs from the source revision")
    for name in ("prompt_token_ids", "generated_token_ids"):
        require(type(receipt[name]) is list and receipt[name] and
                all(type(t) is int and 0 <= t < 2**32 for t in receipt[name]), "Missing complete cohort token trace")
    if cached:
        from .backends.catechism_proposal import MAX_SEQUENCE
        require(type(origin_context) is int and type(receipt["model_context_tokens"]) is int
                and receipt["model_context_tokens"] == origin_context
                and len(receipt["prompt_token_ids"]) + limits["max_new_tokens"] <= min(origin_context, MAX_SEQUENCE),
                "Cached receipt context or full decode horizon differs from the source revision")
    output = receipt["generated_token_ids"]
    stops = set(limits["stop_token_ids"])
    stopped = output[-1] in stops
    require(not any(t in stops for t in output[:-1]) and
            receipt["stop_reason"] == ("stop_token" if stopped else "max_new_tokens") and
            (stopped or len(output) == limits["max_new_tokens"]), "Cohort token trace differs from its stopping rule")
    if selected is not None:
        formatting.verify_token_framing(plan, {"supplied_messages": messages}, {"receipt": receipt})


def run_cohort(episode, handle, *, assignment, expected_assignment_sha256, expected_head,
               candidate_sha256, parent, adapter, output, max_new_tokens, stop_token_ids,
               timeout_seconds=120, memory_mib=4096, origin_plan_sha256=None):
    """Produce private originals once in a fresh local directory. Each worker gets just its own input."""
    from .backends import catechism_proposal
    from .catechism_cohort_origin import origin_chat_binding, resolve_origin_format

    require(handle["investigation_id"] == assignment["first_episode"]["investigation_id"],
            "Retrieval and model selection must originate in the same investigation")
    lab = episode.lab
    decision = catechism_adoption.lookup(episode, handle, candidate_sha256=candidate_sha256)
    checked = decision["checked"]
    require(decision["choice"] == "adopt" and checked["development_passed"] is True,
            "An adopted child with verified development evidence is required")
    catechism_proposal.check_worker_memory(memory_mib)
    pins = dict(expected_assignment_sha256=expected_assignment_sha256, expected_head=expected_head)
    exposure, inputs = read_model_inputs(lab, assignment, **pins)
    selected = None
    stops = list(stop_token_ids)
    origin = origin_chat_binding(episode, handle, decision)
    decoder = origin.get("decoder") if origin is not None else None
    backend = catechism_proposal
    if decoder:
        from .backends import catechism_kv_cohort as backend
        require(not stops or stops == decoder["stop_token_ids"], "Preserve the first visit's cached stopping rule")
        stops = list(decoder["stop_token_ids"])
    if origin_plan_sha256 is None and origin is not None:
        origin_plan_sha256 = origin["plan_sha256"]
    if origin_plan_sha256 is not None:
        from .backends import catechism_chat_renderer as chat
        from .catechism_local_investigation import _limits
        from .catechism_exposure import verify_retrieval_origin

        require_digest(origin_plan_sha256)
        require(origin is not None and origin_plan_sha256 == origin["plan_sha256"],
                "The comparison plan differs from the adopted child's source revision")
        if "selection_sha256" in origin:
            selected = resolve_origin_format(origin, origin_plan_sha256, chat.select_renderer(parent))
            terminal = selected["end_token_id"]
            if terminal not in stops:
                stops.append(terminal)
        else:
            require(decoder is not None, "The originating plan has no selected prompt format or decoder")
        require_digest(origin["parent_tensor_sha256"])
        _limits(max_new_tokens, stops, timeout_seconds, memory_mib)
        retrieval_grant_version = verify_retrieval_origin(lab, assignment, expected_head=expected_head)
    prompts = {role: _render(inputs[role], selected) for role in ARMS}
    require(prompts["parent"] == prompts["child"] and prompts["parent"] != prompts["parent_with_retrieval"],
            "Normalized unaided inputs differ or the retrieval input lacks its extra material")
    require(type(max_new_tokens) is int and max_new_tokens > 0
            and all(max_new_tokens <= lab.entity("research_context:" + arm["context_id"])["data"]["policy"]["max_output_tokens"]
                    for arm in assignment["arms"].values()), "Output budget exceeds the prepared requests")
    def check_access():
        current = catechism_adoption.lookup(episode, handle, candidate_sha256=candidate_sha256)
        require(current == decision, "The supporting decision changed")
        # The native head advances on any grant change. Reopen the exact currently permitted inputs.
        latest, _ = read_model_inputs(lab, assignment, **pins)
        require(latest == exposure, "Prepared context changed")

    destination = Path(output).absolute()
    require(destination.parent.resolve(strict=True) == destination.parent
            and all(not destination.is_relative_to(Path(p).resolve(strict=True)) for p in (parent, adapter)),
            "Select a fresh directory outside both model snapshots")
    check_access()
    measured = (_cached_input_tokens(parent, prompts, origin, checked["reader_runtime"], max_new_tokens)
                if decoder else None)
    destination.mkdir(mode=0o700)
    originals._publish(destination / "assignment.json", canonical_bytes(assignment))
    plan = dict(generation=exposure["generation"], head=expected_head, assignment_sha256=expected_assignment_sha256,
                first_investigation_id=handle["investigation_id"], decision_id=decision["record_id"],
                candidate_sha256=candidate_sha256, renderer="catechism-content-alias-json/1",
                request_sha256s=exposure["request_sha256s"],
                prompt_sha256s={role: _sha(raw) for role, raw in prompts.items()},
                max_new_tokens=max_new_tokens, stop_token_ids=stops, timeout_seconds=timeout_seconds,
                memory_mib=memory_mib)
    version = 1 if selected is None else 2
    if origin is not None:
        plan.update(origin_plan_sha256=origin_plan_sha256, origin_parent_tensor_sha256=origin["parent_tensor_sha256"],
                    retrieval_grant_version=retrieval_grant_version)
    if selected is not None:
        plan.update(renderer=selected["schema"], chat_renderer=selected)
    if decoder:
        version = 3
        plan.update(decoder=decoder, origin_tokenizer_sha256=origin["tokenizer_sha256"], reader_runtime=checked["reader_runtime"])
    originals._record(destination / "intent.json", dict(schema=f"catechism-local-cohort-intent/{version}", **plan))
    proposals = {}
    for role in ARMS:
        check_access()
        if origin is not None:
            verify_retrieval_origin(lab, assignment, expected_head=expected_head, grant_version=retrieval_grant_version)
        originals._record(destination / (role + ".start.json"), {"role": role, "prompt_sha256": plan["prompt_sha256s"][role]})
        receipt = backend.run(role=role, prompt=prompts[role], parent=parent, checked=checked,
                                        adapter=adapter if role == "child" else None, max_new_tokens=max_new_tokens,
                                        stop_token_ids=plan["stop_token_ids"], timeout_seconds=timeout_seconds,
                                        memory_mib=memory_mib)
        raw = receipt["decoded_text"].encode("utf-8")
        model_id = checked["model_id" if role == "child" else "parent_model_id"]
        schema = "catechism-local-proposal/3" if decoder else "catechism-local-proposal/1"
        require(receipt["schema"] == schema and receipt["role"] == role
                and receipt["prompt"].encode() == prompts[role] and receipt["prompt_sha256"] == plan["prompt_sha256s"][role]
                and receipt["decoded_text_sha256"] == _sha(raw) and receipt["model_id"] == model_id
                and receipt["parent_sha256"] == checked["parent_sha256"]
                and receipt["adapter_sha256"] == (checked["adapter_sha256"] if role == "child" else None)
                and (role != "child" or receipt["tensor_sha256"] == checked["tensor_sha256"])
                and 0 < len(receipt["generated_token_ids"]) == receipt["generated_length"] <= max_new_tokens,
                "Numerical worker receipt differs from the selected proposal")
        if origin is not None:
            _verify_numerical_receipt(plan, inputs[role], receipt, origin_context=origin.get("model_context_tokens"))
        if measured is not None:
            require(receipt["prompt_token_ids"] == measured[role],
                    "Worker's input tokens differ from its complete measured prompt")
        text_file, receipt_file = role + ".txt", role + ".json"
        encoded = canonical_json(receipt)
        originals._publish(destination / receipt_file, encoded)
        originals._publish(destination / text_file, raw)
        # Preserve interrupted originals privately. A revoked source prevents cohort acceptance.
        check_access()
        proposals[role] = dict(text_file=text_file, receipt_file=receipt_file, receipt_sha256=_sha(encoded),
                               token_count=len(receipt["prompt_token_ids"]),
                               prompt_tokens_sha256=_sha(canonical_json(receipt["prompt_token_ids"])),
                               decoding_sha256=_sha(canonical_json(receipt["generation"])),
                               **{k: receipt[k] for k in
                               ("model_id", "tensor_sha256", "prompt_sha256", "decoded_text_sha256",
                                "generated_length", "stop_reason", "tokenizer_sha256")})
    require(proposals["parent"]["tensor_sha256"] == proposals["parent_with_retrieval"]["tensor_sha256"]
            and proposals["parent"]["prompt_tokens_sha256"] == proposals["child"]["prompt_tokens_sha256"]
            and proposals["parent"]["prompt_tokens_sha256"] != proposals["parent_with_retrieval"]["prompt_tokens_sha256"]
            and len({(p["tokenizer_sha256"], p["decoding_sha256"]) for p in proposals.values()}) == 1,
            "Base tensor identity, intended input-token comparison or common decoding settings failed")
    manifest = dict(schema=f"catechism-local-cohort/{version}", **plan, proposals=proposals)
    originals._record(destination / "manifest.json", manifest)
    return manifest
