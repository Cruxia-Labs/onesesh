"""Decode one pinned, fully rendered ORDER prompt with a read-only parent in an isolated worker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from ..catechism_volume_guest import check_write_denied
from ..contracts import canonical_json, require, require_digest
from . import catechism_chat_renderer as chat
from . import catechism_kv_turn as numerical
from .catechism_proposal import MAX_PROMPT_BYTES, MAX_RECEIPT_BYTES


REQUEST_LIMIT = 2 * 1024 * 1024
REQUEST_SCHEMA = "catechism-order-numerical-request/1"
RESULT_SCHEMA = "catechism-order-numerical-result/1"


def decode(request, *, expected_request_sha256, parent):
    """The caller supplies the independent request pin and an enrolled isolated compute environment."""
    require_digest(expected_request_sha256)
    require(type(request) is bytes and 0 < len(request) <= REQUEST_LIMIT
            and hashlib.sha256(request).hexdigest() == expected_request_sha256, "Changed numerical request")
    doc = json.loads(request)
    require(type(doc) is dict and set(doc) == {"schema", "operation_sha256", "prompt", "model", "chat_renderer", "limits"}
            and doc["schema"] == REQUEST_SCHEMA and canonical_json(doc) == request, "Unexpected ORDER numerical inputs")
    require_digest(doc["operation_sha256"])
    require(type(doc["prompt"]) is str and type(doc["limits"]) is dict and set(doc["limits"]) == {
        "max_new_tokens", "stop_token_ids", "timeout_seconds", "memory_mib"}, "Unexpected prompt or numerical limits")
    prompt = doc["prompt"].encode()
    require(0 < len(prompt) <= MAX_PROMPT_BYTES, "Complete ORDER prompt exceeds its bound")
    model = doc["model"]
    numerical.verify_selection(model)
    root = Path(parent).resolve(strict=True)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        names = set(model["parent_files"])
        if doc["chat_renderer"] is not None:
            require(chat.select_renderer(root) == doc["chat_renderer"], "Parent chat template differs")
            names.add(doc["chat_renderer"]["source_file"])
        for name in names:
            require(type(name) is str and name not in {"", ".", ".."} and "/" not in name,
                    "Invalid model filename")
            check_write_denied(directory, name)
        require(os.path.samestat(os.fstat(directory), root.stat()), "Parent directory changed")
        turn = numerical.decode(root, model, prompt, **doc["limits"])
        require(os.path.samestat(os.fstat(directory), root.stat()), "Parent directory changed during decoding")
    finally:
        os.close(directory)
    result = canonical_json(dict(schema=RESULT_SCHEMA, request_sha256=expected_request_sha256, turn=turn))
    require(len(result) <= MAX_RECEIPT_BYTES, "Complete ORDER result exceeds its bound")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request-sha256", required=True)
    parser.add_argument("--parent", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(REQUEST_LIMIT + 1)
        sys.stdout.buffer.write(decode(raw, expected_request_sha256=args.request_sha256, parent=args.parent))
    except (ValueError, TypeError, KeyError, OSError) as err:
        parser.exit(1, f"ORDER numerical worker failed: {err}\n")


if __name__ == "__main__":
    main()
