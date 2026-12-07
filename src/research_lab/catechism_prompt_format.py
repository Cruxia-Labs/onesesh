"""Bind supervised investigator messages to the selected checkpoint's input format."""

import hashlib
from pathlib import Path

from .contracts import digest, require


def implementation(base):
    from .backends import catechism_chat_renderer as chat

    return {**base, "prompt_format_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "chat_renderer_source_sha256": hashlib.sha256(Path(chat.__file__).read_bytes()).hexdigest()}


def select(plan, parent, prompt_format):
    """Keep raw plans byte-compatible. Opt-in plans bind both the encoder and message framing."""
    if prompt_format == "raw":
        return plan
    from .backends import catechism_chat_renderer as chat

    formats = {"smollm2-chatml": chat.RENDERER, "qwen25-chatml": chat.QWEN_RENDERER}
    require(prompt_format in formats, "Unknown local investigator prompt format")
    selection = chat.select_renderer(parent)
    require(selection["schema"] == formats[prompt_format], "Checkpoint differs from requested chat format")
    stop = list(plan["limits"]["stop_token_ids"])
    terminal = selection["end_token_id"]
    if terminal not in stop:
        require(len(stop) < 64, "No space for the selected chat end token in the decoding limits")
        stop.append(terminal)
    plan = {**plan, "schema": plan["schema"].removesuffix("/1") + "/2", "chat_renderer": selection,
            "limits": {**plan["limits"], "stop_token_ids": stop},
            "implementation": implementation(plan["implementation"])}
    validate(plan)
    return plan


def validate(plan):
    from .backends import catechism_chat_renderer as chat

    selected = plan["chat_renderer"]
    chat.validate_selection(selected)
    model = plan["model"]
    terminal = selected["end_token_id"]
    require(selected["tokenizer_sha256"] == model["tokenizer_sha256"]
            and model["terminal_special_tokens"].get(str(terminal)) == chat.END
            and terminal in plan["limits"]["stop_token_ids"],
            "Chat tokenization or termination differs from the selected writable model")


def verify_parent(plan, parent):
    """Check current framing inputs before claiming a new model turn."""
    if "chat_renderer" in plan:
        from .backends import catechism_chat_renderer as chat
        require(chat.select_renderer(parent) == plan["chat_renderer"],
                "Local chat template or tokenizer changed after plan selection")


def render_turn(plan, opening_content, prior, followup=None):
    from .backends import catechism_chat_renderer as chat

    messages = [{"role": "user", "content": opening_content}]
    if prior is not None:
        require(type(followup) is str, "A supervised continuation requires its returned observation")
        messages += [{"role": "assistant", "content": prior["turn"]["protocol_content"]["text"]},
                     {"role": "user", "content": followup}]
    else:
        require(followup is None, "The unaided opening may contain only its original question and sources")
    selected = plan["chat_renderer"]
    prompt = chat.render(selected, messages)
    binding = {"renderer": selected["schema"], "selection_sha256": digest(selected),
               "supplied_messages": [{"role": m["role"], "size_bytes": len(m["content"].encode()),
                                      "sha256": hashlib.sha256(m["content"].encode()).hexdigest()} for m in messages],
               "rendered_sha256": hashlib.sha256(prompt).hexdigest(), "rendered_size_bytes": len(prompt)}
    return prompt, binding


def verify_token_framing(plan, binding, turn):
    """The numerical trace must contain exactly the declared message boundaries and final cue."""
    selected = plan["chat_renderer"]
    start, end = selected["start_token_id"], selected["end_token_id"]
    supplied = binding["supplied_messages"]
    enclosed = len(supplied) + int(supplied[0]["role"] != "system")
    tokens = turn["receipt"]["prompt_token_ids"]
    edges = [token for token in tokens if token in (start, end)]
    require(tokens[0] == start and edges == [start, end] * enclosed + [start],
            "Numerical input token boundaries differ from the recorded chat roles")
