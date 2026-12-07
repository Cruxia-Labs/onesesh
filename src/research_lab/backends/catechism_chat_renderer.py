"""Cold, deterministic rendering for enrolled instruction templates and text-role protocol."""

import hashlib
import json
import os
from pathlib import Path
import stat

from research_lab.contracts import ContractError, require, require_digest


RENDERER = "catechism-smollm2-chatml-renderer/1"
# HuggingFaceTB/SmolLM2-1.7B-Instruct, 31b70e2e869a7173562077fd711b654946d38674.
# The digest covers the UTF-8 bytes of the decoded template string.
TEMPLATE_SHA256 = "872be49dbb638044ad01b60388f48d469ff2980e5f0dccdc22ec907db54d0788"
START = "<|im_start|>"
END = "<|im_end|>"
DEFAULT_SYSTEM = "You are a helpful AI assistant named SmolLM, trained by Hugging Face"
# Qwen/Qwen2.5-3B-Instruct at aa8e72537993ba99e69dfaafa59ed015b17504d1.
# Only the ordinary text-role branch is exposed by the lab.
QWEN_TEMPLATE = "cd8e9439f0570856fd70470bf8889ebd8b5d1107207f67a5efb46e342330527f"
QWEN_RENDERER = "catechism-qwen25-chatml-renderer/1"
RENDERERS = {TEMPLATE_SHA256: RENDERER, QWEN_TEMPLATE: QWEN_RENDERER}
SYSTEM_MESSAGES = {
    RENDERER: DEFAULT_SYSTEM,
    QWEN_RENDERER: "You are Qwen, created by Alibaba Cloud. You are a helpful assistant.",
}
MAX_PROMPT_BYTES = 256 * 1024
_FIELDS = {"schema", "source_file", "source_file_sha256", "template_sha256", "tokenizer_sha256",
           "start_token_id", "end_token_id"}


def _directory(parent):
    """Anchor each local component without traversing symbolic links."""
    path = Path(parent).absolute()
    require(".." not in path.parts, "Select the checkpoint by a direct directory path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags)
    try:
        for component in path.parts[1:]:
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        return directory
    except BaseException:
        os.close(directory)
        raise


def _regular_bytes(directory, filename, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(filename, flags, dir_fd=directory), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and 0 < metadata.st_size <= limit,
                "Renderer input must be a bounded regular file")
        raw = stream.read(limit + 1)
        require(len(raw) == metadata.st_size, "Renderer input size changed during selection")
        return raw


def _distinct(pairs):
    fields = {}
    for key, value in pairs:
        require(key not in fields, "Renderer configuration repeats a JSON key")
        fields[key] = value
    return fields


def select_renderer(parent: Path) -> dict:
    """Pin a supported checkpoint template and its atomic token IDs without running the template."""
    from tokenizers import Tokenizer

    try:
        directory = _directory(parent)
        try:
            # The native tokenizer can consult a directory of named templates as
            # well. This contract selects only a single unambiguous default.
            try:
                os.stat("chat_templates", dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ContractError("Named chat templates are outside the enrolled renderer")
            try:
                filename = "chat_template.jinja"
                raw = _regular_bytes(directory, filename, 64 * 1024)
                template = raw
            except FileNotFoundError:
                filename = "tokenizer_config.json"
                raw = _regular_bytes(directory, filename, 1024 * 1024)
                config = json.loads(raw.decode("utf-8"), object_pairs_hook=_distinct)
                require(type(config) is dict and type(config.get("chat_template")) is str,
                        "Expected one default tokenizer chat template")
                template = config["chat_template"].encode("utf-8")
            template_sha = hashlib.sha256(template).hexdigest()
            require(template_sha in RENDERERS, "Unsupported checkpoint chat template")
            tokenizer_bytes = _regular_bytes(directory, "tokenizer.json", 16 * 1024**2)
        finally:
            os.close(directory)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as err:
        raise ContractError("Cannot read bounded local renderer inputs") from err

    try:
        tokenizer = Tokenizer.from_buffer(tokenizer_bytes)
    except Exception as err:
        raise ContractError("Invalid checkpoint tokenizer for the selected template") from err
    # Match the actual numerical worker. The selection retains the unmodified
    # tokenizer file digest, while both execution paths disable its saved limits.
    tokenizer.no_truncation()
    tokenizer.no_padding()
    added = tokenizer.get_added_tokens_decoder()
    token_ids = []
    for marker in (START, END):
        identifier = tokenizer.token_to_id(marker)
        token = added.get(identifier)
        require(token is not None and token.content == marker and token.special and
                not (token.normalized or token.single_word or token.lstrip or token.rstrip) and
                tokenizer.encode(marker, add_special_tokens=False).ids == [identifier] and
                tokenizer.decode([identifier], skip_special_tokens=False) == marker,
                "Chat framing requires exact atomic special tokens")
        token_ids.append(identifier)
    selected = {"schema": RENDERERS[template_sha], "source_file": filename, "source_file_sha256": hashlib.sha256(raw).hexdigest(),
                "template_sha256": template_sha, "tokenizer_sha256": hashlib.sha256(tokenizer_bytes).hexdigest(),
                "start_token_id": token_ids[0], "end_token_id": token_ids[1]}
    validate_selection(selected)
    return selected


def validate_selection(selection) -> None:
    require(type(selection) is dict and set(selection) == _FIELDS and type(selection["template_sha256"]) is str
            and selection["template_sha256"] in RENDERERS
            and selection["schema"] == RENDERERS[selection["template_sha256"]]
            and selection["source_file"] in ("chat_template.jinja", "tokenizer_config.json"),
            "Unknown local chat renderer selection")
    require_digest(selection["source_file_sha256"])
    require_digest(selection["tokenizer_sha256"])
    require(selection["source_file"] != "chat_template.jinja" or selection["source_file_sha256"] == selection["template_sha256"],
            "Standalone file differs from the selected template")
    ids = [selection["start_token_id"], selection["end_token_id"]]
    require(all(type(i) is int and 0 <= i < 2**32 for i in ids) and ids[0] != ids[1],
            "Chat frame markers must name distinct tokenizer IDs")


def render(selection, messages: list[dict]) -> bytes:
    """Frame admitted textual roles as the selected template would with add_generation_prompt=True."""
    validate_selection(selection)
    require(type(messages) is list and 1 <= len(messages) <= 64, "Expected a bounded list of chat messages")
    has_system = type(messages[0]) is dict and messages[0].get("role") == "system"
    framed = bytearray()
    if not has_system:
        framed.extend(f"{START}system\n{SYSTEM_MESSAGES[selection['schema']]}{END}\n".encode())
    for index, message in enumerate(messages):
        turn = index - int(has_system)
        role = "system" if turn < 0 else ("user" if turn % 2 == 0 else "assistant")
        require(type(message) is dict and set(message) == {"role", "content"} and message["role"] == role,
                "Expected an optional system turn followed by alternating user and assistant turns")
        content = message["content"]
        require(type(content) is str and len(content) <= MAX_PROMPT_BYTES and START not in content and END not in content,
                "A message is unbounded or contains a reserved chat frame delimiter")
        try:
            framed.extend(f"{START}{role}\n{content}{END}\n".encode("utf-8"))
        except UnicodeEncodeError as err:
            raise ContractError("Chat content must be valid UTF-8") from err
        require(len(framed) <= MAX_PROMPT_BYTES, "Complete chat prompt exceeds the local bound")
    require(messages[-1]["role"] == "user", "A new generation requires a final user message")
    framed.extend(f"{START}assistant\n".encode())
    require(len(framed) <= MAX_PROMPT_BYTES, "Complete chat prompt exceeds the local bound")
    return bytes(framed)
