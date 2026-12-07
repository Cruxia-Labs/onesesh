"""Independent local reader for tokenized Catechism development actions on a LoRA fork.

Run as `python -m research_lab.backends.catechism_adapter_dev --help`. The caller
supplies immutable local snapshots and the original parent, adapter and protocol
digests. Freeze the protocol (including its tokenizer and desired actions) before
training. Use digest(artifact_files(directory, "parent" or "adapter")) for
a snapshot and digest(protocol) for the canonical JSON plan. Use the language
backend dependencies plus PEFT 0.19.1. Each case supplies prompt_ids and
action_ids from the parent's tokenizer; decoding uses only prompt_ids.
The report is development evidence for the selected files. The caller retains
fork provenance, approval, exposure history and the adoption decision.
"""
import argparse
from collections.abc import Mapping
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import stat

from research_lab.contracts import canonical_json, digest, require, require_digest
from . import catechism_chat_development as chat_development


def _file_sha(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Expected a regular checkpoint file")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact_files(root, kind):
    """Return a reproducible content manifest for the model files actually selected."""
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "Expected a local checkpoint directory")
    if kind == "adapter":
        names = {"adapter_config.json", "adapter_model.safetensors"}
    else:
        require(kind == "parent" and not (root / "adapter_config.json").exists(),
                "A standalone base checkpoint is required")
        names = {"config.json", "tokenizer.json"}
        index = root / "model.safetensors.index.json"
        if index.exists():
            require(not index.is_symlink() and index.stat().st_size <= 16 * 1024**2
                    and not (root / "model.safetensors").exists(), "Ambiguous checkpoint layout")
            mapping = json.loads(index.read_bytes())["weight_map"]
            require(isinstance(mapping, dict) and mapping and all(isinstance(s, str) and
                    re.fullmatch(r"model-[0-9]{5}-of-[0-9]{5}\.safetensors", s) for s in mapping.values()),
                    "Expected local shards named in the checkpoint index")
            names.update(mapping.values())
            names.add(index.name)
        else:
            names.add("model.safetensors")
        if (root / "generation_config.json").exists():
            names.add("generation_config.json")
    return {name: _file_sha(root / name) for name in sorted(names)}


def _protocol(plan, tokenizer_sha):
    require(isinstance(plan, Mapping), "Expected an independent development protocol")
    chat = plan.get("schema") == chat_development.SCHEMA
    keys = {"schema", "tokenizer_sha256", "max_new_tokens", "stop_token_ids", "cases"}
    if chat:
        keys.update(("chat_renderer", "presentation_sources"))
    require(set(plan) == keys and (chat or plan["schema"] == "catechism-adapter-development/1")
            and plan["tokenizer_sha256"] == tokenizer_sha,
            "Development protocol or tokenizer differs")
    horizon = plan["max_new_tokens"]
    require(type(horizon) is int and 1 <= horizon <= 32, "Expected a bounded decode horizon")
    def tokens(item, lo, hi):
        return isinstance(item, list) and lo <= len(item) <= hi and all(type(t) is int and t >= 0 for t in item)
    stops = plan["stop_token_ids"]
    require(tokens(stops, 0, 32) and len(stops) == len(set(stops)), "Invalid stop tokens")
    cases = plan["cases"]
    require(isinstance(cases, list) and 2 <= len(cases) <= 128, "Expected development and preservation cases")
    for case in cases:
        case_fields = (chat_development.CASE_FIELDS | chat_development.FROZEN_FIELDS if chat
                       else {"id", "role", "prompt_ids", "action_ids"})
        require(isinstance(case, dict) and set(case) == case_fields
                and isinstance(case["id"], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", case["id"])
                and case["role"] in ("development", "preservation") and tokens(case["prompt_ids"], 1, 2048)
                and tokens(case["action_ids"], 1, horizon), "Invalid development case")
        target = case["action_ids"]
        require(not set(stops).intersection(target[:-1]) and (len(target) == horizon or target[-1] in stops),
                "Action cannot be emitted with this stopping rule")
    require({c["role"] for c in cases} == {"development", "preservation"}
            and len({c["id"] for c in cases}) == len(cases)
            and len({tuple(c["prompt_ids"]) for c in cases}) == len(cases),
            "Distinct prompts and case IDs required in both groups")
    if chat:
        chat_development.validate_declared(plan)


def _parent(root):
    from transformers import AutoModelForCausalLM
    import torch
    model, report = AutoModelForCausalLM.from_pretrained(
        str(root), local_files_only=True, trust_remote_code=False, use_safetensors=True,
        dtype=torch.float32, output_loading_info=True, attn_implementation="eager")
    require(not any(report.get(key) for key in ("missing_keys", "unexpected_keys", "mismatched_keys", "error_msgs")),
            "Base checkpoint did not restore exactly")
    return model.eval()


def _actions(model, plan, tokenizer):
    import torch
    vocab = set(tokenizer.get_vocab().values())
    vocab_size = model.get_output_embeddings().weight.shape[0]
    context_limit = getattr(model.config, "max_position_embeddings", None)
    output = {}
    with torch.inference_mode():
        for case in plan["cases"]:
            require(all(t in vocab and t < vocab_size for t in
                        case["prompt_ids"] + case["action_ids"] + plan["stop_token_ids"]),
                    "Input or expected action is outside the selected vocabulary")
            prompt = torch.tensor([case["prompt_ids"]], dtype=torch.long)
            chat_prompt = None
            if plan["schema"] == chat_development.SCHEMA:
                require(prompt.shape[1] + plan["max_new_tokens"] <= model.config.max_position_embeddings,
                        "Development generation exceeds the selected model's context bound")
                chat_prompt = digest(prompt[0].tolist())
            generated = []
            trajectory = hashlib.sha256()
            for _ in range(plan["max_new_tokens"]):
                require(context_limit is None or prompt.shape[1] <= context_limit,
                        "Development generation exceeds the selected model's context bound")
                scores = model(input_ids=prompt, use_cache=False).logits[0, -1].detach().float().contiguous()
                require(torch.isfinite(scores).all().item(), "Nonfinite development logits")
                trajectory.update(scores.numpy().astype("<f4", copy=False).tobytes())
                token = int(scores.argmax().item())
                generated.append(token)
                if token in plan["stop_token_ids"]:
                    break
                prompt = torch.cat((prompt, torch.tensor([[token]], dtype=torch.long)), dim=1)
            output[case["id"]] = {"tokens": generated, "text": tokenizer.decode(generated, skip_special_tokens=False),
                                  "logits_sha256": trajectory.hexdigest()}
            if chat_prompt is not None:
                output[case["id"]]["prompt_ids_sha256"] = chat_prompt
    return output


def _load_child(base, adapter):
    import torch
    from peft import PeftModel, get_peft_model_state_dict
    from safetensors.torch import load_file
    config = json.loads((adapter / "adapter_config.json").read_bytes())
    require(config.get("peft_type") == "LORA" and config.get("task_type") == "CAUSAL_LM"
            and config.get("bias") == "none" and not config.get("modules_to_save"),
            "Expected an unmerged conventional causal-LM LoRA adapter")
    tensors = load_file(adapter / "adapter_model.safetensors", device="cpu")
    suffixes = (".lora_A.weight", ".lora_B.weight")
    require(tensors and all(k.endswith(suffixes) and t.is_floating_point() and torch.isfinite(t).all().item()
                            for k, t in tensors.items())
            and {k[:-len(suffixes[0])] for k in tensors if k.endswith(suffixes[0])}
            == {k[:-len(suffixes[1])] for k in tensors if k.endswith(suffixes[1])},
            "Expected finite paired LoRA weights")
    child = PeftModel.from_pretrained(base, str(adapter), is_trainable=False, local_files_only=True,
                                      autocast_adapter_dtype=False).eval()
    restored = get_peft_model_state_dict(child, save_embedding_layers=False)
    require(restored.keys() == tensors.keys() and all(t.dtype == restored[name].dtype
            and torch.equal(t, restored[name].detach().cpu()) for name, t in tensors.items()),
            "Independent restore differs from the submitted LoRA tensors")
    return child


CONTEXT_FILE = "loss-contexts.sha256bin"
MAX_CONTEXT_RECORDS = 4096 * (1024 - 1)


def _context_state(tokenizer_sha256, prefix):
    require_digest(tokenizer_sha256)
    state = hashlib.sha256(b"catechism-loss-context/2\0" + bytes.fromhex(tokenizer_sha256))
    for token in prefix:
        state.update(token.to_bytes(4, "big"))
    return state


def prediction_contexts(state, predicted):
    """Commit each input immediately before predicting its next token, omitting the final successor."""
    state = state.copy()
    for token in predicted:
        yield state.digest()
        state.update(token.to_bytes(4, "big"))


def _assessment_contexts(plan, arms):
    contexts = set()
    for case in plan["cases"]:
        state = _context_state(plan["tokenizer_sha256"], case["prompt_ids"])
        for actions in (case["action_ids"], *(arm[case["id"]]["tokens"] for arm in arms)):
            contexts.update(prediction_contexts(state, actions))
    return contexts


def check_loss_contexts(directory, index, assessed):
    """Authenticate the complete fixed-width sidecar with bounded memory and compare exact contexts."""
    require(isinstance(index, dict) and set(index) == {"schema", "sha256", "records"}
            and index["schema"] == "catechism-loss-context-index/1" and type(index["records"]) is int
            and 0 < index["records"] <= MAX_CONTEXT_RECORDS, "Invalid training context index")
    require_digest(index["sha256"])
    size = 32 * index["records"]
    h = hashlib.sha256()
    overlap = False
    with os.fdopen(os.open(directory / CONTEXT_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_size == size, "Wrong training context index size")
        remaining = size
        while remaining:
            block = stream.read(min(64 * 1024, remaining))
            require(bool(block) and len(block) % 32 == 0, "Truncated training context index")
            h.update(block)
            if assessed and not overlap:
                overlap = any(block[i:i+32] in assessed for i in range(0, len(block), 32))
            remaining -= len(block)
        require(not stream.read(1) and h.hexdigest() == index["sha256"], "Training context index digest differs")
    require(not overlap, "Development or preservation next-token context repeats a supervised training context")


def _fork_receipt(adapter, plan, parent_sha, adapter_sha, protocol_sha, candidate_sha, selection_sha):
    require_digest(candidate_sha)
    require_digest(selection_sha)
    path = adapter.parent / "candidate.json"
    require(adapter.name == "adapter" and not path.is_symlink() and path.stat().st_size <= 2 * 1024**2,
            "Expected the published fork receipt alongside its adapter")
    receipt = json.loads(path.read_bytes())
    require(receipt.get("schema") != "catechism-local-learn-candidate/1",
            "Legacy candidate lacks commitments for all supervised training contexts")
    require(digest(receipt) == candidate_sha and receipt["schema"] == "catechism-local-learn-candidate/2"
            and receipt["selection_sha256"] == selection_sha and receipt["protocol_sha256"] == protocol_sha
            and receipt["model_id"] == "model_" + digest(receipt["candidate"])
            and receipt["candidate"]["parents"] == [receipt["parent_model_id"]]
            and receipt["parent_sha256"] == receipt["candidate"]["backend_reference"]["parent_sha256"] == parent_sha
            and receipt["adapter_sha256"] == receipt["candidate"]["backend_reference"]["adapter_sha256"] == adapter_sha,
            "Submitted fork, parent, selection or development protocol differs")
    index = receipt["training_loss_contexts"]
    require(type(receipt["examples"]) is int and type(receipt["trained_examples"]) is int and
            0 < receipt["trained_examples"] <= receipt["examples"] <= 4096 and
            isinstance(index, dict) and type(index.get("records")) is int and
            receipt["trained_examples"] <= index["records"] <= receipt["selected_completion_tokens_seen"],
            "Training context coverage differs from the fork")
    require_digest(receipt["candidate"]["tensor_digest"])
    return receipt["candidate"]["tensor_digest"], index


def compare(parent, adapter, plan, *, parent_sha256, adapter_sha256, protocol_sha256,
            candidate_sha256=None, selection_sha256=None):
    """Read the selected immutable fork; report each decision and the separate acceptance conditions."""
    import torch
    from tokenizers import Tokenizer
    parent, adapter = Path(parent), Path(adapter)
    for pin in (parent_sha256, adapter_sha256, protocol_sha256):
        require_digest(pin)
    require(digest(plan) == protocol_sha256, "Development protocol differs from its frozen digest")
    parent_files = artifact_files(parent, "parent")
    require(digest(parent_files) == parent_sha256 and digest(artifact_files(adapter, "adapter")) == adapter_sha256,
            "Selected parent or adapter bytes differ")
    _protocol(plan, parent_files["tokenizer.json"])
    expected_tensors = None
    index = None
    if candidate_sha256 is not None or selection_sha256 is not None:
        expected_tensors, index = _fork_receipt(adapter, plan, parent_sha256, adapter_sha256, protocol_sha256,
                                        candidate_sha256, selection_sha256)
    chat = plan["schema"] == chat_development.SCHEMA
    tokenizer = chat_development.checked_tokenizer(parent, plan) if chat else Tokenizer.from_file(str(parent / "tokenizer.json"))
    threads = torch.get_num_threads()
    try:
        torch.set_num_threads(1)
        base = _parent(parent)
        plain = _actions(base, plan, tokenizer)
        del base
        child = _load_child(_parent(parent), adapter)
        if expected_tensors is not None:
            from .tiny_data import array_identity
            actual = digest(array_identity({k: v.detach().cpu().numpy() for k, v in child.state_dict().items()}))
            require(actual == expected_tensors, "Independent full model tensor identity differs from the fork")
        enabled = _actions(child, plan, tokenizer)
        with child.disable_adapter():
            disabled = _actions(child, plan, tokenizer)
    finally:
        torch.set_num_threads(threads)
    require(parent_files == artifact_files(parent, "parent") and adapter_sha256 == digest(artifact_files(adapter, "adapter")),
            "Checkpoint changed during the independent read")
    if chat:
        require(chat_development.chat.select_renderer(parent) == plan["chat_renderer"]
                and plan["presentation_sources"] == chat_development.presentation_sources(),
                "Chat presentation changed during the independent read")
    if index is not None:
        assessed = _assessment_contexts(plan, (plain, enabled, disabled))
        check_loss_contexts(adapter.parent, index, assessed)
    gains, regressions, failed_controls, off_differences, rows = [], [], [], [], []
    for case in plan["cases"]:
        key, expected = case["id"], case["action_ids"]
        correct_parent = plain[key]["tokens"] == expected
        correct_child = enabled[key]["tokens"] == expected
        if case["role"] == "development" and correct_child and not correct_parent:
            gains.append(key)
        if correct_parent and not correct_child:
            regressions.append(key)
        if case["role"] == "preservation" and not (correct_parent and correct_child):
            failed_controls.append(key)
        if plain[key] != disabled[key]:
            off_differences.append(key)
        rows.append(dict(id=key, role=case["role"], expected=expected, parent=plain[key], child=enabled[key],
                         adapter_off=disabled[key], parent_correct=correct_parent, child_correct=correct_child))
    report = dict(schema="catechism-adapter-development-readback/1", parent_sha256=parent_sha256,
                adapter_sha256=adapter_sha256, protocol_sha256=protocol_sha256, cases=rows,
                gained_development_actions=gains, lost_actions=regressions, failed_controls=failed_controls,
                adapter_off_differences=off_differences,
                development_passed=bool(gains) and not (regressions or failed_controls or off_differences),
                source_sha256=_file_sha(Path(__file__)), runtime={k: version(k) for k in
                ("torch", "transformers", "peft", "safetensors", "tokenizers")}, device="cpu", dtype="float32")
    if candidate_sha256 is not None:
        report.update(schema="catechism-adapter-development-readback/2", candidate_sha256=candidate_sha256, selection_sha256=selection_sha256,
                      exact_training_prompt_overlap=0, exact_training_context_overlap=0,
                      distinct_assessed_contexts=len(assessed), training_loss_context_records=index["records"],
                      restored_tensor_digest=expected_tensors)
    if chat:
        # Only a bound fork can establish tensor identity and training-context exclusion.
        report["schema"] = (chat_development.READBACK if index is not None
                            else "catechism-adapter-development-diagnostic/1")
        report.update(development_chat_selection_sha256=digest(plan["chat_renderer"]),
                      presentation_sources=chat_development.presentation_sources())
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("parent", "adapter", "protocol"):
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--candidate-sha256", help="Bind the local writer’s published candidate receipt")
    parser.add_argument("--selection-sha256", help="Bind the owner’s original local teaching selection")
    args = parser.parse_args()
    require(args.protocol.stat().st_size <= 2 * 1024**2, "Oversized development protocol")
    plan = json.loads(args.protocol.read_bytes())
    print(canonical_json(compare(args.parent, args.adapter, plan, parent_sha256=args.parent_sha256,
                                 adapter_sha256=args.adapter_sha256, protocol_sha256=args.protocol_sha256,
                                 candidate_sha256=args.candidate_sha256, selection_sha256=args.selection_sha256)).decode())


if __name__ == "__main__":
    main()
