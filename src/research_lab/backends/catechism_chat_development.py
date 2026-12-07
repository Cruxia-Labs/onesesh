"""Compile declared development cases using the selected investigator chat presentation.

This module takes operator-supplied development/preservation messages, never searches
for them, and makes no claim about semantic independence from other cases.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from ..contracts import canonical_json, require
from . import catechism_chat_renderer as chat


SCHEMA = "catechism-adapter-development/2"
READBACK = "catechism-adapter-development-readback/3"
CASE_FIELDS = {"id", "role", "messages", "action_text", "append_chat_end"}
FROZEN_FIELDS = {"prompt_ids", "action_ids", "rendered_prompt_sha256"}


def presentation_sources():
    return {name: hashlib.sha256(Path(path).read_bytes()).hexdigest() for name, path in (
        ("compiler_sha256", __file__), ("renderer_sha256", chat.__file__))}


def _presentation(case, renderer):
    require(isinstance(case, dict) and CASE_FIELDS <= case.keys() and type(case["action_text"]) is str
            and 0 < len(case["action_text"].encode("utf-8")) <= 32768
            and chat.START not in case["action_text"] and chat.END not in case["action_text"]
            and type(case["append_chat_end"]) is bool, "Invalid chat development target or reserved delimiter")
    return chat.render(renderer, case["messages"])


def validate_declared(plan):
    """Check retained declarations without opening model assets or asserting numerical replay."""
    renderer = plan["chat_renderer"]
    chat.validate_selection(renderer)
    require(plan["presentation_sources"] == presentation_sources()
            and renderer["tokenizer_sha256"] == plan["tokenizer_sha256"]
            and renderer["end_token_id"] in plan["stop_token_ids"],
            "Chat development source, tokenizer or stopping rule differs")
    for case in plan["cases"]:
        require(type(case) is dict and set(case) == CASE_FIELDS | FROZEN_FIELDS,
                "Incomplete chat development evidence")
        prompt = _presentation(case, renderer)
        require(hashlib.sha256(prompt).hexdigest() == case["rendered_prompt_sha256"],
                "Chat development prompt differs from its declared messages")
        require((case["action_ids"][-1] == renderer["end_token_id"]) == case["append_chat_end"]
                and renderer["start_token_id"] not in case["action_ids"],
                "Gold action termination differs from the declared chat-end policy")


def _compiled(case, renderer, tokenizer):
    prompt = _presentation(case, renderer)
    rendered = prompt.decode("utf-8")
    ids = tokenizer.encode(rendered, add_special_tokens=False).ids
    full = tokenizer.encode(rendered + case["action_text"], add_special_tokens=False).ids
    require(full[:len(ids)] == ids and len(full) > len(ids), "Ambiguous chat action token boundary")
    action = full[len(ids):]
    require(tokenizer.decode(action, skip_special_tokens=False) == case["action_text"]
            and not {renderer["start_token_id"], renderer["end_token_id"]}.intersection(action),
            "Gold action text does not round-trip through the selected tokenizer")
    if case["append_chat_end"]:
        action.append(renderer["end_token_id"])
    return {**case, "prompt_ids":ids, "action_ids":action,
            "rendered_prompt_sha256":hashlib.sha256(prompt).hexdigest()}


def _tokenizer(parent, renderer):
    from tokenizers import Tokenizer

    directory = chat._directory(parent)
    try:
        raw = chat._regular_bytes(directory, "tokenizer.json", 16 * 1024**2)
    finally:
        os.close(directory)
    require(hashlib.sha256(raw).hexdigest() == renderer["tokenizer_sha256"], "Development tokenizer changed")
    tokenizer = Tokenizer.from_buffer(raw)
    tokenizer.no_truncation()
    tokenizer.no_padding()
    return tokenizer


def compile_chat_protocol(parent, cases, *, max_new_tokens, stop_token_ids=()):
    """Prepare the full protocol before training. Cases declare exact messages, action text and terminator."""
    from . import catechism_adapter_dev as reader

    parent = Path(parent)
    require(type(cases) is list and 2 <= len(cases) <= 128
            and all(type(case) is dict and set(case) == CASE_FIELDS for case in cases),
            "Supply 2..128 complete chat development/preservation cases")
    require(isinstance(stop_token_ids, (list, tuple)), "Expected a list of stop tokens")
    renderer = chat.select_renderer(parent)
    tokenizer = _tokenizer(parent, renderer)
    stops = list(stop_token_ids)
    if renderer["end_token_id"] not in stops:
        stops.append(renderer["end_token_id"])
    plan = {"schema":SCHEMA, "tokenizer_sha256":renderer["tokenizer_sha256"], "chat_renderer":renderer,
            "presentation_sources":presentation_sources(), "max_new_tokens":max_new_tokens, "stop_token_ids":stops,
            "cases":[_compiled(case, renderer, tokenizer) for case in cases]}
    reader._protocol(plan, renderer["tokenizer_sha256"])
    require(len(canonical_json(plan)) <= 2 * 1024**2, "Compiled development protocol exceeds the handoff size limit")
    return plan


def checked_tokenizer(parent, plan):
    renderer = chat.select_renderer(parent)
    require(renderer == plan["chat_renderer"], "Parent chat template differs from the frozen development protocol")
    tokenizer = _tokenizer(parent, renderer)
    for case in plan["cases"]:
        reconstructed = _compiled({key:case[key] for key in CASE_FIELDS}, renderer, tokenizer)
        require(reconstructed == case, "Frozen development token IDs differ from the declared chat text")
    return tokenizer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", required=True, type=Path)
    parser.add_argument("--cases", required=True, type=Path, help="JSON array of declared development and preservation cases")
    parser.add_argument("--max-new-tokens", required=True, type=int)
    parser.add_argument("--stop-token-id", action="append", type=int, default=[])
    args = parser.parse_args()
    from .catechism_adapter_learn import read_original
    cases = json.loads(read_original(args.cases, 2 * 1024**2))
    plan = compile_chat_protocol(args.parent, cases, max_new_tokens=args.max_new_tokens,
                                 stop_token_ids=args.stop_token_id)
    sys.stdout.buffer.write(canonical_json(plan))


if __name__ == "__main__":
    main()
