"""Compile declared single-user development controls for a selected raw UTF-8 investigator."""
import argparse
import hashlib
import json
from importlib.metadata import version
from pathlib import Path
import sys

from ..contracts import canonical_json, digest, require, require_digest
from . import catechism_adapter_dev as reader
from . import catechism_chat_development as development
from . import catechism_local_turn as turn
from .catechism_adapter_learn import read_original


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _selection(document, expected):
    """Accept a saved model selection, its public preparation, or a raw first-visit plan."""
    schema = document["schema"]
    if schema == "catechism-public-parent-preparation/1":
        require(document["selection_sha256"] == expected, "Different prepared parent selection")
        selected = document["local_parent_selection"]
    elif schema in ("catechism-local-order-visit-plan/1", "catechism-local-investigation-plan/1"):
        require("chat_renderer" not in document, "Expected a raw investigator plan")
        selected = document["model"]
    else:
        selected = document
    require_digest(expected)
    require(selected["schema"] in ("catechism-local-parent-selection/1", "catechism-local-parent-selection/2")
            and digest(selected) == expected and selected["renderer"] == turn.RENDERER,
            "Expected the pinned raw parent selection")
    files = selected["parent_files"]
    require(digest(files) == selected["parent_sha256"] and files["tokenizer.json"] == selected["tokenizer_sha256"],
            "Selected tokenizer differs from its parent file manifest")
    return selected


def compile_raw_protocol(parent, declaration, selected, *, selection_sha256, declaration_sha256,
                         eos_token_id, max_new_tokens):
    """Return the ordinary token-only protocol and a separate receipt for its complete textual inputs."""
    selected = _selection(selected, selection_sha256)
    require_digest(declaration_sha256)
    require(_sha(declaration) == declaration_sha256, "Different development declaration")
    cases = json.loads(declaration)
    require(type(cases) is list and 2 <= len(cases) <= 128, "Expected 2..128 declared cases")
    require(type(eos_token_id) is int and 0 <= eos_token_id < 2**32, "Expected a selected model EOS ID")
    require(type(max_new_tokens) is int and 1 <= max_new_tokens <= 32, "Expected the development decode horizon")
    parent = Path(parent)
    tokenizer_version = version("tokenizers")
    require(tokenizer_version == selected["reader_runtime"]["tokenizers"], "Selected tokenizer runtime differs")
    ends = turn._terminal_tokens(parent, selected["parent_files"])
    eos = ends.get(str(eos_token_id))
    require(ends == selected["terminal_special_tokens"] and eos is not None, "Different model EOS selection")
    tokenizer = development._tokenizer(parent, selected)
    require(tokenizer.token_to_id(eos) == eos_token_id, "Selected EOS differs from the local tokenizer")
    protocol = dict(schema="catechism-adapter-development/1", tokenizer_sha256=selected["tokenizer_sha256"],
                    max_new_tokens=max_new_tokens, stop_token_ids=[eos_token_id], cases=[])
    measures = []
    for case in cases:
        require(type(case) is dict and set(case) == development.CASE_FIELDS
                and type(case["messages"]) is list and len(case["messages"]) == 1
                and type(case["messages"][0]) is dict and set(case["messages"][0]) == {"role", "content"}
                and case["messages"][0]["role"] == "user" and type(case["append_chat_end"]) is bool,
                "Raw development requires exactly one declared user message per case")
        prompt, target = case["messages"][0]["content"], case["action_text"]
        require(type(prompt) is str and type(target) is str and prompt and target,
                "Expected nonempty raw user content and exact target text")
        ids = tokenizer.encode(prompt, add_special_tokens=False).ids
        require(tokenizer.decode(ids, skip_special_tokens=False) == prompt,
                "Raw user content does not round-trip through the selected tokenizer")
        full = tokenizer.encode(prompt + target, add_special_tokens=False).ids
        require(full[:len(ids)] == ids, "Ambiguous raw action token boundary")
        action = full[len(ids):]
        require(action and eos_token_id not in action
                and tokenizer.decode(action, skip_special_tokens=False) == target,
                "The raw target does not round-trip to its declared text")
        if case["append_chat_end"]:
            action.append(eos_token_id)
        protocol["cases"].append(dict(id=case["id"], role=case["role"], prompt_ids=ids, action_ids=action))
        measures.append(dict(id=case["id"], role=case["role"], prompt_sha256=_sha(prompt.encode()),
                             prompt_tokens=len(ids), target_tokens=len(action), appended_eos=case["append_chat_end"]))
    reader._protocol(protocol, selected["tokenizer_sha256"])
    require(len(canonical_json(protocol)) <= 2 * 1024**2, "Development protocol exceeds the handoff size bound")
    preparation = dict(schema="catechism-raw-development-preparation/1", renderer=turn.RENDERER,
                       declaration_sha256=declaration_sha256, parent_selection_sha256=selection_sha256,
                       parent_sha256=selected["parent_sha256"], tokenizer_sha256=selected["tokenizer_sha256"],
                       tokenizer_version=tokenizer_version, eos_token_id=eos_token_id, eos_text=eos,
                       max_new_tokens=max_new_tokens, cases=measures, protocol_sha256=digest(protocol),
                       compiler_source_sha256=_sha(Path(__file__).read_bytes()))
    return protocol, preparation


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", required=True, type=Path)
    parser.add_argument("--selection", required=True, type=Path, help="Model selection, raw plan or public preparation")
    parser.add_argument("--selection-sha256", required=True, help="Canonical digest of the nested model selection")
    parser.add_argument("--cases", required=True, type=Path)
    parser.add_argument("--cases-sha256", required=True, help="SHA-256 of the exact declaration file")
    parser.add_argument("--eos-token-id", required=True, type=int)
    parser.add_argument("--max-new-tokens", required=True, type=int)
    parser.add_argument("--receipt", type=Path, help="Create a new preparation receipt at this path")
    args = parser.parse_args(argv)
    plan, receipt = compile_raw_protocol(args.parent, read_original(args.cases, 2 * 1024**2),
        json.loads(read_original(args.selection, 2 * 1024**2)), selection_sha256=args.selection_sha256,
        declaration_sha256=args.cases_sha256, eos_token_id=args.eos_token_id, max_new_tokens=args.max_new_tokens)
    if args.receipt:
        with args.receipt.open("xb") as stream:
            stream.write(canonical_json(receipt))
    sys.stdout.buffer.write(canonical_json(plan))


if __name__ == "__main__":
    main()
