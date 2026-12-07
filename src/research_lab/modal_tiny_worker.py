"""Fixed Modal bytes entrypoint and fresh tiny child; never deploys a function.

An installed, reviewed image supplies the enrollment file and one binding-scoped
Secret. Neither is accepted from the scientific dispatch payload. Enrollment is
trusted configuration, not per-call provider/image attestation. The complete
entrypoint source closure is separate from the unchanged eight-source numerical
release required by run_tiny_once. Only v2 completion code may own the workspace.

Deploy with nonserialized code, explicit packaged sources/dependencies, no
snapshot, single-use containers, restricted Modal access, zero configured
retries, CBOR output, and exact CPU/memory hard limits and overall timeout.
Provider crash rescheduling remains possible: the original admission fence,
not these deployment options, prevents a second training start. A subprocess
is a fresh interpreter, not an OS sandbox; the enrolled container is that bound.
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.metadata
import json
import math
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

from .contracts import ContractError, canonical_json, digest, require
from .remote_tiny_client import run_tiny_once, source_fingerprints as numerical_sources
from .remote_tls_transport import FixedTLSWorkerClient, publish_completion_v2_tls_once
from .remote_worker_contracts import validate_release, validate_request

REFUSAL = "Modal tiny worker refused; reconcile original binding, never resend"
ENROLLMENT_PATH = Path("/opt/research-lab/modal-tiny-enrollment.json")
TOKEN_ENV = "RESEARCH_LAB_WORKER_TOKEN"
MAX_PAYLOAD = 1024 * 1024
MAX_ENROLLMENT = 256 * 1024
MAX_CHILD_INPUT = 2 * 1024 * 1024
MAX_RETURN = 4096
SDK_VERSION = "1.4.2"
SOURCES = ("__init__.py", "contracts.py", "modal_tiny_worker.py", "remote_admission.py",
    "remote_admission_http.py", "remote_completion_client.py", "remote_completion_http.py",
    "remote_completion_http_v2.py", "remote_tiny_client.py", "remote_tls_transport.py",
    "remote_worker_contracts.py", "remote_worker_http.py", "backends/__init__.py",
    "backends/tiny_data.py", "backends/tiny_revision.py", "backends/tiny_worker.py")
DEPLOYMENT_FIELDS = {"account_scope_sha256", "deployment_id", "function_id", "image", "worker_release_sha256"}
RETURN_FIELDS = {"schema_version", "binding_id", "request_sha256", "release_sha256",
                 "custody_receipt_sha256", "worker_request_sha256", "manifest_sha256"}


def _fields(value, names):
    require(type(value) is dict and set(value) == set(names), REFUSAL)


def _sha(value):
    require(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value), REFUSAL)


def _json(blob, limit):
    require(type(blob) is bytes and 0 < len(blob) <= limit, REFUSAL)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, REFUSAL)
            result[key] = value
        return result
    def invalid(_):
        raise ContractError(REFUSAL)
    value = json.loads(blob, object_pairs_hook=pairs, parse_constant=invalid)
    require(canonical_json(value) == blob, REFUSAL)
    return value


def _read(path, maximum):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and not before.st_mode & 0o022 and 0 < before.st_size <= maximum, REFUSAL)
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            blob = source.read(maximum + 1)
        after = os.fstat(descriptor)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(blob) == before.st_size and all(getattr(before, key) == getattr(after, key) for key in fields), REFUSAL)
        return blob
    finally:
        os.close(descriptor)


def source_fingerprints():
    """Exact Python composition, read without importing numerical modules."""
    root = Path(__file__).resolve().parent
    return {"research_lab/" + name: hashlib.sha256(_read(root / name, 2 * MAX_PAYLOAD)).hexdigest()
            for name in SOURCES}


def _validate(payload_blob, enrollment_blob, token, call_id, input_id):
    require(sys.version_info[:2] == (3, 12), REFUSAL)
    require(type(token) is str and re.fullmatch(r"[a-f0-9]{64}", token), REFUSAL)
    for value, prefix in ((call_id, "fc"), (input_id, "in")):
        require(type(value) is str and re.fullmatch(prefix + r"-[A-Za-z0-9_-]{1,120}", value), REFUSAL)
    payload = _json(payload_blob, MAX_PAYLOAD)
    _fields(payload, {"submission_id", "request", "release", "deployment_identity"})
    require(type(payload["submission_id"]) is str
            and re.fullmatch(r"rsub_[a-f0-9]{64}", payload["submission_id"]), REFUSAL)
    release = validate_release(payload["release"])
    request = validate_request(payload["request"], release=release)
    deployment = payload["deployment_identity"]
    _fields(deployment, DEPLOYMENT_FIELDS)
    for key in ("account_scope_sha256", "worker_release_sha256"):
        _sha(deployment[key])
    for key in ("deployment_id", "function_id"):
        require(type(deployment[key]) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", deployment[key]), REFUSAL)
    require(deployment["image"] == release["image"] and deployment["worker_release_sha256"] == digest(release), REFUSAL)
    enrollment = _json(enrollment_blob, MAX_ENROLLMENT)
    _fields(enrollment, {"schema_version", "kind", "binding_id", "request_sha256", "release_sha256", "token_sha256",
        "deployment_identity", "runtime_sha256", "source_sha256", "endpoint", "resources"})
    require(type(enrollment["schema_version"]) is int and enrollment["schema_version"] == 1
            and enrollment["kind"] == "modal_tiny_enrollment_v1", REFUSAL)
    for key in ("request_sha256", "release_sha256", "token_sha256", "runtime_sha256"):
        _sha(enrollment[key])
    require(enrollment["binding_id"] == "radm_" + request["request_sha256"]
            and enrollment["request_sha256"] == request["request_sha256"]
            and enrollment["release_sha256"] == digest(release)
            and enrollment["runtime_sha256"] == release["runtime_sha256"]
            and canonical_json(enrollment["deployment_identity"]) == canonical_json(deployment)
            and hmac.compare_digest(enrollment["token_sha256"], hashlib.sha256(token.encode("ascii")).hexdigest()), REFUSAL)
    require(enrollment["source_sha256"] == source_fingerprints()
            and release["source_sha256"] == numerical_sources(), REFUSAL)
    resources = enrollment["resources"]
    _fields(resources, {"cpu", "memory_mib", "timeout_seconds", "max_cost_nano_usd"})
    require(canonical_json(resources) == canonical_json(request["spec"]["resources"])
            and all(type(item) is int and item > 0 for item in resources.values()), REFUSAL)
    endpoint = enrollment["endpoint"]
    _fields(endpoint, {"host", "port", "ca_pem", "ca_sha256", "timeout_seconds"})
    require(type(endpoint["ca_pem"]) is str and len(endpoint["ca_pem"]) <= 64 * 1024, REFUSAL)
    client = FixedTLSWorkerClient(host=endpoint["host"], port=endpoint["port"],
        ca_pem=endpoint["ca_pem"].encode("ascii"), expected_ca_sha256=endpoint["ca_sha256"],
        timeout_seconds=endpoint["timeout_seconds"], binding_id=enrollment["binding_id"], token=token,
        remote_job_id=call_id, remote_invocation_id=input_id)
    return payload, enrollment, client


def _return(blob, payload):
    value = _json(blob, MAX_RETURN)
    _fields(value, RETURN_FIELDS)
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["binding_id"] == "radm_" + payload["request"]["request_sha256"]
            and value["request_sha256"] == payload["request"]["request_sha256"]
            and value["release_sha256"] == digest(payload["release"]), REFUSAL)
    for key in RETURN_FIELDS - {"schema_version", "binding_id"}:
        _sha(value[key])
    return blob


def _modal_ids():
    require(importlib.metadata.version("modal") == SDK_VERSION, REFUSAL)
    from modal import current_function_call_id, current_input_id, is_local
    require(is_local() is False, REFUSAL)
    return current_function_call_id(), current_input_id()


def _environment():
    # Never inherit the Modal client's credentials, arbitrary PYTHONPATH, proxy,
    # CA, preload, home-directory or unrelated Secret environment into the child.
    return {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
            "OMP_NUM_THREADS": "2", "OPENBLAS_NUM_THREADS": "2", "MKL_NUM_THREADS": "2", "CUDA_VISIBLE_DEVICES": ""}


def _kill(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def _run_child(blob, *, timeout):
    require(type(blob) is bytes and 0 < len(blob) <= MAX_CHILD_INPUT, REFUSAL)
    workspace = tempfile.mkdtemp(prefix="research-lab-modal-", dir="/tmp")
    # This directory contains only fresh worker files, never credentials. Keep
    # it on failure for private reconciliation; container lifecycle owns expiry.
    process = subprocess.Popen([sys.executable, "-I", "-B", "-m", "research_lab.modal_tiny_worker", "--child"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=workspace, env=_environment(), start_new_session=True, close_fds=True)
    selector = None
    try:
        selector = selectors.DefaultSelector()
        output, offset = bytearray(), 0
        deadline = time.monotonic() + timeout
        for stream, direction in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, direction)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            require(remaining > 0, REFUSAL)
            for key, _ in selector.select(min(remaining, .1)):
                stream = key.fileobj
                if stream is process.stdin:
                    offset += os.write(stream.fileno(), blob[offset:offset + 65536])
                    if offset == len(blob):
                        selector.unregister(stream); stream.close()
                else:
                    part = os.read(stream.fileno(), MAX_RETURN + 1 - len(output))
                    output.extend(part)
                    require(len(output) <= MAX_RETURN, REFUSAL)
                    if not part:
                        selector.unregister(stream); stream.close()
        require(process.wait(timeout=max(.001, deadline - time.monotonic())) == 0
                and time.monotonic() <= deadline, REFUSAL)
        return bytes(output)
    finally:
        # Also kill a forked descendant which kept neither pipe open, even after
        # an ordinary parent exit. Never leave an escaped process group running.
        try:
            _kill(process)
        finally:
            try:
                if selector is not None:
                    selector.close()
            finally:
                for stream in (process.stdin, process.stdout):
                    if not stream.closed:
                        stream.close()


def modal_worker(payload: bytes) -> bytes:
    """SDK function target; one original projection, one scoped Secret, one child.

    No SDK client, secret discovery, deployment, provider readback or acceptance.
    The returned binding becomes usable only after authenticated coordinator
    output readback joins the provider call/input/task and verified byte custody.
    """
    try:
        token = os.environ.pop(TOKEN_ENV, None)
        enrollment_blob = _read(ENROLLMENT_PATH, MAX_ENROLLMENT)
        call_id, input_id = _modal_ids()
        checked, enrollment, _ = _validate(payload, enrollment_blob, token, call_id, input_id)
        private = canonical_json(dict(payload=payload.decode("utf-8"), enrollment=enrollment,
                                      token=token, call_id=call_id, input_id=input_id))
        result = _run_child(private, timeout=enrollment["resources"]["timeout_seconds"])
        require(enrollment["source_sha256"] == source_fingerprints(), REFUSAL)
        return _return(result, checked)
    except Exception:
        raise ContractError(REFUSAL) from None


def _limits(resources):
    bounds = ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 128),
              (resource.RLIMIT_AS, resources["memory_mib"] * 1024 * 1024),
              (resource.RLIMIT_CPU, math.ceil(resources["cpu"] * resources["timeout_seconds"])))
    for kind, bound in bounds:
        _, old_hard = resource.getrlimit(kind)
        value = bound if old_hard == resource.RLIM_INFINITY else min(bound, old_hard)
        resource.setrlimit(kind, (value, value))


def _child(blob):
    require(not any(name in sys.modules for name in ("numpy", "torch", "modal")), REFUSAL)
    value = _json(blob, MAX_CHILD_INPUT)
    _fields(value, {"payload", "enrollment", "token", "call_id", "input_id"})
    require(type(value["payload"]) is str, REFUSAL)
    payload, enrollment, client = _validate(value["payload"].encode("utf-8"), canonical_json(value["enrollment"]),
                                           value["token"], value["call_id"], value["input_id"])
    _limits(enrollment["resources"])
    workspace = Path.cwd() / "work"
    completed = run_tiny_once(client, expected_release_sha256=enrollment["release_sha256"],
                             image_identity=payload["release"]["image"], workspace=workspace)
    require(completed["completed"] is True and completed["accepted"] is False, REFUSAL)
    answer = publish_completion_v2_tls_once(client, workspace=workspace, expected_release=payload["release"])
    require(answer["evidence_complete"] is True and answer["unresolved_conflict"] is False
            and enrollment["source_sha256"] == source_fingerprints(), REFUSAL)
    returned = dict(schema_version=1, binding_id=enrollment["binding_id"],
        request_sha256=enrollment["request_sha256"], release_sha256=enrollment["release_sha256"],
        **{key: answer[key] for key in ("custody_receipt_sha256", "worker_request_sha256", "manifest_sha256")})
    return _return(canonical_json(returned), payload)


def main():
    try:
        require(sys.argv[1:] == ["--child"], REFUSAL)
        blob = sys.stdin.buffer.read(MAX_CHILD_INPUT + 1)
        answer = _child(blob)
        sys.stdout.buffer.write(answer)
        sys.stdout.buffer.flush()
        return 0
    except BaseException:
        # Do not give SDK exception serialization secret-bearing child frames,
        # paths, arbitrary stdout, or numerical diagnostics.
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
