"""Versioned CPU KV-cache selection for future supervised parent turns."""
from pathlib import Path

from research_lab.contracts import digest, require
from . import catechism_kv_proposal as proposal
from . import catechism_local_turn as legacy
from .catechism_local_turn import RENDERER, protocol_content

SCHEMA = "catechism-local-parent-selection/2"
DECODER = "kv-cache-v1"


def _implementation():
    pins = legacy._implementation()
    return {**pins, "uncached_turn_source_sha256": pins["turn_source_sha256"],
            "proposal_base_source_sha256": pins["decoder_source_sha256"],
            "decoder": DECODER,
            "turn_source_sha256": legacy.reader._file_sha(Path(__file__)),
            "decoder_source_sha256": legacy.reader._file_sha(Path(proposal.__file__))}


def from_parent_selection(selection):
    """Keep the existing checkpoint, tokenizer and renderer while selecting the new code."""
    require(selection["schema"] == "catechism-local-parent-selection/1", "Expected the shared parent inspection")
    return {**selection, "schema": SCHEMA, **_implementation()}


def verify_selection(pins):
    implementation = _implementation()
    fields = {"schema", "renderer", "parent_files", "parent_sha256", "parent_model_id",
              "tokenizer_sha256", "terminal_special_tokens", "lora_projection_names", *implementation}
    require(type(pins) is dict and set(pins) == fields and pins["schema"] == SCHEMA
            and pins["renderer"] == RENDERER, "Expected the local parent selection and raw UTF-8 renderer")
    require(all(pins[k] == v for k, v in implementation.items()), "Selected decoder or numerical runtime differs")
    files = pins["parent_files"]
    require(type(files) is dict and files.get("tokenizer.json") == pins["tokenizer_sha256"]
            and digest(files) == pins["parent_sha256"]
            and pins["parent_model_id"] == "model_" + digest(["catechism-local-parent/1", pins["parent_sha256"]]),
            "Selected checkpoint files or tokenizer identity differ")


def decode(parent, pins, prompt: bytes, *, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib):
    """Decode one complete prompt per fresh process. Return its original numerical receipt."""
    verify_selection(pins)
    files = pins["parent_files"]
    # The fresh numerical reader independently hashes the selected files both before and after generation.
    receipt = proposal.run(role="parent", prompt=prompt, parent=parent, checked=pins, max_new_tokens=max_new_tokens,
                           stop_token_ids=stop_token_ids, timeout_seconds=timeout_seconds, memory_mib=memory_mib)
    settings = receipt["generation"]
    require(receipt["tokenizer_sha256"] == pins["tokenizer_sha256"]
            and receipt["source_sha256"] == pins["decoder_source_sha256"]
            and receipt["runtime"] == pins["reader_runtime"]
            and pins["terminal_special_tokens"] == legacy._terminal_tokens(Path(parent), files)
            and pins["lora_projection_names"] == legacy._projection_names(Path(parent), files)
            and settings == dict(method="greedy_argmax", max_new_tokens=max_new_tokens, stop_token_ids=list(stop_token_ids),
                                 add_special_tokens=False, skip_special_tokens=False, chat_template=None,
                                 truncation=False, padding=False, use_cache=True, device="cpu", dtype="float32", threads=1),
            "Local decoder settings or identities differ from the selection")
    selected = digest(pins)
    decoding = digest(["catechism-local-decode/2", selected, settings, timeout_seconds, memory_mib])
    return {"schema": "catechism-local-turn/2", "renderer": RENDERER, "selection_sha256": selected,
            "decode_sha256": decoding,
            "receipt_sha256": digest(receipt), "receipt": receipt, "protocol_content": protocol_content(receipt, pins)}
