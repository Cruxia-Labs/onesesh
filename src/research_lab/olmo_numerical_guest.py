"""Fixed stdin entry for the supervised pretrained writer and two fresh readers.

The native controller owns the only stdin write after it has observed this
sandbox and task. Secret publication settings never appear in create or logs.
"""
import json
import os
from pathlib import Path
import sys
import tempfile


def execute(args, stream):
    from research_lab.contracts import canonical_json, digest, require, require_digest
    from research_lab.language_publication_release import verify_release
    from research_lab.language_worker_entry import execute_once
    from research_lab.remote_completion_client import _open_workspace, _write_new
    from research_lab.remote_worker_http import _json

    role, execution, attempt, claim, head, numerical_sha, endpoint_sha, parent_sha, runtime_sha = args
    require(role in ("writer", "read_update2", "read_update3"), "Unknown OLMo role")
    for pin in (head, numerical_sha, endpoint_sha, parent_sha, runtime_sha):
        require_digest(pin)
    size = int.from_bytes(stream.read(4), "big")
    require(0 < size <= 6 * 1024**2, "Invalid numerical bootstrap size")
    body = stream.read(size)
    require(len(body) == size and stream.read(1) == b"", "Incomplete or trailing numerical bootstrap")
    packet = _json(body)
    require(set(packet) == {"schema", "input", "publication", "input_sha256", "scope_sha256"}
            and packet["schema"] == "olmo-numerical-bootstrap/1" and canonical_json(packet) == body,
            "Unexpected numerical bootstrap")
    inputs, publication = packet["input"], packet["publication"]
    scope, grant = publication["scope"], inputs["grant"]
    delivery, pins = grant["delivery"], inputs["pins"]
    worker_role = "writer" if role == "writer" else "reader"
    require(digest(inputs) == packet["input_sha256"] and digest(scope) == packet["scope_sha256"]
            and digest(scope["endpoint"]) == endpoint_sha, "Numerical bootstrap pins differ")
    release = "4d5a0b40353128cdee56952b49b18a4228d7ab9c8df08d1aa5ed7c5ecefdb2ef"
    verify_release(inputs["source_release"], release)
    require(scope["publication_release"] == inputs["source_release"] and scope["publication_release_sha256"] == release,
            "Publication source differs")
    request = delivery["request"]
    binding = request["binding"]
    require(binding["execution_id"] == execution and binding["attempt_id"] == attempt
            and binding["claim_id"] == claim and binding["claim_head"] == head
            and request["route"] == "pinned_pretrained" and request["runtime_sha256"] == runtime_sha,
            "Original Rust claim or observed runtime differs")
    require(grant["remote_job_id"] == pins["remote_job_id"] and grant["remote_job_id"].startswith("sb-")
            and grant["remote_invocation_id"] == pins["remote_invocation_id"]
            and grant["remote_invocation_id"].startswith("ta-"), "Native job or task differs")
    if role == "writer":
        require(numerical_sha == "e2d58baaba67abe89f3c73d96a76bc3bbb4abeb8c573e4a5a21b11a9b771492d"
                and digest(delivery["resolved"]["command"]) == numerical_sha, "Original writer request differs")
    else:
        reader = delivery["resolved"]["reader_request"]
        require(digest(reader) == numerical_sha and reader["expected_context"]["parent_sha256"] == parent_sha
                and reader["expected_context"]["runtime_sha256"] == runtime_sha
                and reader["reference"]["completed_updates"] == (2 if role == "read_update2" else 3),
                "Original reader request or parent differs")
    # Never expose the token on a durable mount. Only model checkpoints and the
    # original attempt fence use the explicitly enrolled persistent storage.
    tmp = Path(tempfile.mkdtemp(prefix="olmo-worker-", dir="/tmp"))
    directory = _open_workspace(tmp)
    try:
        _write_new(directory, worker_role+"-input.json", inputs)
        _write_new(directory, "publication-config.json", publication)
    finally:
        os.close(directory)
    return execute_once(str(tmp),role=worker_role,expected_input_sha256=packet["input_sha256"],
                        expected_scope_sha256=packet["scope_sha256"])


if __name__ == "__main__":
    try:
        answer = execute(sys.argv[1:], sys.stdin.buffer)
    except Exception:
        raise SystemExit("Supervised OLMo workload failed") from None
    sys.stdout.buffer.write(answer)
    sys.stdout.buffer.flush()
