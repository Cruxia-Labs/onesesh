"""One saved-parent turn using the lab's bounded, offline CPU decoder.

The caller supplies the complete rendered prompt and retains the selection between
turns. The local model identity names the selected checkpoint files. Registration,
tool execution, grants and transcript delivery belong to the supervisor.
"""
from importlib.metadata import version
import hashlib
import json
from pathlib import Path
import platform

from research_lab.contracts import digest, require
from . import catechism_adapter_dev as reader
from . import catechism_adapter_learn as writer
from . import catechism_proposal as proposal


RENDERER = "catechism-local-raw-utf8/1"


def _implementation():
    return {
        "turn_source_sha256": reader._file_sha(Path(__file__)),
        "reader_source_sha256": reader._file_sha(Path(reader.__file__)),
        "decoder_source_sha256": reader._file_sha(Path(proposal.__file__)),
        "reader_runtime": {name: version(name) for name in proposal.PACKAGES},
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "numpy": version("numpy"),
    }


def _projection_names(parent, files):
    """Inspect the safetensors headers for the existing adapter writer's four projections."""
    from safetensors import safe_open

    found = set()
    for name in files:
        if not name.endswith(".safetensors"):
            continue
        with safe_open(parent / name, framework="numpy") as weights:
            for key in weights.keys():
                parts = key.rsplit(".", 2)
                if len(parts) < 2 or parts[-1] != "weight" or parts[-2] not in writer.TARGETS:
                    continue
                tensor = weights.get_slice(key)
                shape = tensor.get_shape()
                require(len(shape) == 2 and min(shape) > 0 and tensor.get_dtype() in ("F16", "BF16", "F32", "F64"),
                        "Expected a floating point LoRA projection matrix")
                require(key not in found, "Repeated LoRA projection across weight files")
                found.add(key)
    require({key.rsplit(".", 2)[-2] for key in found} == set(writer.TARGETS),
            "Saved parent lacks the selected adapter projections")
    return sorted(found)


def prepare_parent(parent):
    """Select the local file, tokenizer and software identities before any inference."""
    parent = Path(parent)
    files = reader.artifact_files(parent, "parent")
    parent_sha = digest(files)
    terminal_tokens = _terminal_tokens(parent, files)
    return {
        "schema": "catechism-local-parent-selection/1", "renderer": RENDERER,
        "parent_files": files, "parent_sha256": parent_sha,
        "parent_model_id": "model_" + digest(["catechism-local-parent/1", parent_sha]),
        "tokenizer_sha256": files["tokenizer.json"],
        "terminal_special_tokens": terminal_tokens,
        "lora_projection_names": _projection_names(parent, files),
        **_implementation(),
    }


def _terminal_tokens(parent, files):
    """Select only explicit model EOS IDs that the pinned tokenizer marks special."""
    def load(name):
        raw = (parent / name).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == files[name], "Token configuration changed during selection")
        return json.loads(raw)

    ids = load("config.json").get("eos_token_id")
    if "generation_config.json" in files:
        ids = load("generation_config.json").get("eos_token_id", ids)
    if ids is None:
        return {}
    ids = ids if type(ids) is list else [ids]
    require(all(type(i) is int and i >= 0 for i in ids), "Invalid EOS token ID in saved parent")
    return {str(t["id"]): t["content"] for t in load("tokenizer.json").get("added_tokens", [])
            if t.get("special") is True and t["id"] in ids and type(t["content"]) is str and t["content"]}


def protocol_content(receipt, pins):
    """Remove precisely one selected terminal EOS spelling from the protocol view."""
    text = receipt["decoded_text"]
    last = receipt["generated_token_ids"][-1]
    stopped = receipt["stop_reason"] == "stop_token" and last in receipt["generation"]["stop_token_ids"]
    marker = pins["terminal_special_tokens"].get(str(last)) if stopped else None
    if marker is None:
        return {"text": text, "removed_terminal_id": None}
    require(text.endswith(marker), "Configured terminal token has an unsupported raw rendering")
    return {"text": text[:-len(marker)], "removed_terminal_id": last}


def decode(parent, pins, prompt: bytes, *, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib):
    """Decode one complete prompt per fresh process. Return its original numerical receipt."""
    implementation = _implementation()
    fields = {"schema", "renderer", "parent_files", "parent_sha256", "parent_model_id",
              "tokenizer_sha256", "terminal_special_tokens", "lora_projection_names", *implementation}
    require(type(pins) is dict and set(pins) == fields and pins["schema"] == "catechism-local-parent-selection/1"
            and pins["renderer"] == RENDERER, "Expected the local parent selection and raw UTF-8 renderer")
    require(all(pins[k] == v for k, v in implementation.items()), "Selected decoder or numerical runtime differs")
    files = pins["parent_files"]
    require(type(files) is dict and files.get("tokenizer.json") == pins["tokenizer_sha256"]
            and digest(files) == pins["parent_sha256"]
            and pins["parent_model_id"] == "model_" + digest(["catechism-local-parent/1", pins["parent_sha256"]]),
            "Selected checkpoint files or tokenizer identity differ")
    # The fresh numerical reader independently hashes the selected files both before and after generation.
    receipt = proposal.run(role="parent", prompt=prompt, parent=parent, checked=pins, max_new_tokens=max_new_tokens,
                           stop_token_ids=stop_token_ids, timeout_seconds=timeout_seconds, memory_mib=memory_mib)
    settings = receipt["generation"]
    require(receipt["tokenizer_sha256"] == pins["tokenizer_sha256"]
            and receipt["source_sha256"] == pins["decoder_source_sha256"]
            and receipt["runtime"] == pins["reader_runtime"]
            and pins["terminal_special_tokens"] == _terminal_tokens(Path(parent), files)
            and pins["lora_projection_names"] == _projection_names(Path(parent), files)
            and settings == dict(method="greedy_argmax", max_new_tokens=max_new_tokens, stop_token_ids=list(stop_token_ids),
                                 add_special_tokens=False, skip_special_tokens=False, chat_template=None,
                                 truncation=False, padding=False, use_cache=False, device="cpu", dtype="float32", threads=1),
            "Local decoder settings or identities differ from the selection")
    selected = digest(pins)
    decoding = digest(["catechism-local-decode/1", selected, settings, timeout_seconds, memory_mib])
    return {"schema": "catechism-local-turn/1", "renderer": RENDERER, "selection_sha256": selected,
            "decode_sha256": decoding,
            "receipt_sha256": digest(receipt), "receipt": receipt, "protocol_content": protocol_content(receipt, pins)}
