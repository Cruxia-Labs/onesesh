"""Fixed CLI transport for the byte-scoped local tiny adapter.

This bridge has no database, provider or start/settlement authority. A trusted
Rust launcher supplies one private attempt root and exact input bytes. A durable
local claim prevents a second invocation, but cannot replace the Rust permit.
Missing or malformed results require reconciliation, never automatic replay.
An inherited activity lock remains held by numerical/checker descendants if the
bridge exits first. Execution bindings are attribution, not caller authority.
"""
from __future__ import annotations

import base64
import binascii
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from typing import Any

from .contracts import canonical_json, digest
from . import rust_tiny_local_v1 as local

MAX_DOCUMENT_BYTES = 24 * 1024 * 1024
MAX_DECODED_BYTES = 16 * 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
MAX_OUTPUTS = 16
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,200}\Z")
_BINDING_ID = re.compile(r"[A-Za-z0-9_-]{1,120}\Z")
_BINDING_FIELDS = {"schema_version", "authority_generation", "execution_id", "attempt_id", "worker_id",
                   "consumption_command_id", "consumption_sequence"}
_INPUT_FIELDS = {"schema_version", "release", "request_base64", "expected_request_sha256", "input_blobs", "timeout_seconds",
                 "execution_binding"}
_RELEASE_FIELDS = {"schema_version", "adapter", "executable", "python", "interpreter_sha256", "torch_version",
                   "numpy_version", "source_sha256", "release_sha256"}
_RESULT_FIELDS = {"schema_version", "request_sha256", "release_sha256", "manifest_sha256", "outcome", "diagnostic_code",
                  "child_started", "child_reaped", "checker_started", "checker_reaped", "structural_load_verified",
                  "output_manifest_verified", "model_accepted", "scientific_validity_established", "elapsed_ns",
                  "local_cost_nano_usd", "artifacts", "execution_binding"}


class BridgeRefusal(ValueError):
    """A fixed diagnostic code; never include input content or operating-system text."""


def _need(condition, code):
    if not condition:
        raise BridgeRefusal(code)


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _hash(value):
    _need(type(value) is str and _HASH.fullmatch(value) is not None, "invalid_digest")


def _fields(value, expected, code):
    _need(type(value) is dict and set(value) == expected, code)


def _execution_binding(value):
    """Closed attribution from the launcher, never an execution capability."""
    fields = _BINDING_FIELDS
    if type(value) is dict and "operating_policy_sha256" in value:
        fields = fields | {"operating_policy_sha256"}
    _fields(value, fields, "execution_binding_fields")
    if "operating_policy_sha256" in value:
        digest = value["operating_policy_sha256"]
        _need(type(digest) is str and _HASH.fullmatch(digest) is not None, "execution_binding_policy")
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1, "execution_binding_version")
    for name in _BINDING_FIELDS - {"schema_version", "consumption_sequence"}:
        _need(type(value[name]) is str and _BINDING_ID.fullmatch(value[name]) is not None,
              "execution_binding_identity")
    sequence = value["consumption_sequence"]
    _need(type(sequence) is int and 1 <= sequence <= (1 << 64) - 1, "execution_binding_sequence")
    return dict(value)


def _decode_json(blob):
    _need(type(blob) is bytes and 0 < len(blob) <= MAX_DOCUMENT_BYTES, "input_document_bounds")
    def pairs(items):
        result = {}
        for name, value in items:
            _need(name not in result, "duplicate_json_field")
            result[name] = value
        return result
    def constant(_):
        raise BridgeRefusal("nonfinite_json")
    try:
        return json.loads(blob, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        raise BridgeRefusal("invalid_json") from None


def _decode_base64(value, maximum):
    _need(type(value) is str and len(value) <= ((maximum + 2) // 3) * 4, "base64_bounds")
    try:
        blob = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise BridgeRefusal("invalid_base64") from None
    _need(len(blob) <= maximum and base64.b64encode(blob).decode("ascii") == value, "noncanonical_base64")
    return blob


def parse_release(document: dict[str, Any]) -> local.LocalTinyRelease:
    """Decode one exact release descriptor; this does not grant execution."""
    _fields(document, _RELEASE_FIELDS, "release_fields")
    _need(type(document["schema_version"]) is int and document["schema_version"] == 1
          and document["adapter"] == "rust_tiny_local_v1", "release_version")
    for field, maximum in (("executable", 4096), ("python", 2000), ("torch_version", 200), ("numpy_version", 200)):
        text = document[field]
        _need(type(text) is str and 0 < len(text) <= maximum and "\x00" not in text, "release_metadata")
    executable = Path(document["executable"])
    _need(executable.is_absolute() and ".." not in executable.parts, "release_executable_metadata")
    _hash(document["interpreter_sha256"])
    _hash(document["release_sha256"])
    sources = document["source_sha256"]
    _need(type(sources) is dict and set(sources) == set(local.SOURCE_FILES), "release_source_closure")
    for value in sources.values():
        _hash(value)
    metadata = {key:value for key,value in document.items() if key != "release_sha256"}
    _need(digest(metadata) == document["release_sha256"], "release_identity_mismatch")
    return local.LocalTinyRelease(document["executable"], document["python"], document["interpreter_sha256"],
        document["torch_version"], document["numpy_version"], tuple(sorted(sources.items())), document["release_sha256"])


def release_document(release: local.LocalTinyRelease) -> dict[str, Any]:
    """Return the closed descriptor used by describe and input.json."""
    _need(type(release) is local.LocalTinyRelease, "release_type")
    _need(len(release.source_sha256) == len(dict(release.source_sha256)), "duplicate_release_source")
    document = dict(schema_version=1, adapter="rust_tiny_local_v1", executable=release.executable,
        python=release.python, interpreter_sha256=release.interpreter_sha256,
        torch_version=release.torch_version, numpy_version=release.numpy_version,
        source_sha256=dict(release.source_sha256), release_sha256=release.release_sha256)
    _need(parse_release(document) == release, "release_roundtrip_mismatch")
    return document


def _parse_input(blob):
    document = _decode_json(blob)
    _fields(document, _INPUT_FIELDS, "input_fields")
    _need(type(document["schema_version"]) is int and document["schema_version"] == 1, "input_version")
    binding = _execution_binding(document["execution_binding"])
    release = parse_release(document["release"])
    _hash(document["expected_request_sha256"])
    request = _decode_base64(document["request_base64"], MAX_REQUEST_BYTES)
    _need(request and _sha(request) == document["expected_request_sha256"], "request_identity_mismatch")
    encoded = document["input_blobs"]
    _need(type(encoded) is dict and 1 <= len(encoded) <= 4 and set(encoded) <= local.ROLES, "input_roles")
    inputs, total = {}, len(request)
    for role, value in encoded.items():
        inputs[role] = _decode_base64(value, MAX_DECODED_BYTES)
        _need(inputs[role], "empty_input_artifact")
        total += len(inputs[role])
        _need(total <= MAX_DECODED_BYTES, "decoded_input_total_exceeded")
    timeout = document["timeout_seconds"]
    _need(type(timeout) is int and 1 <= timeout <= 3600, "timeout_bound")
    # No child, numerical import or path resolution occurs in this validation.
    try:
        local._validate_request(request, document["expected_request_sha256"], inputs)
    except (local.LocalTinyRefusal, ValueError, TypeError, KeyError):
        raise BridgeRefusal("local_request_refused") from None
    return release, request, document["expected_request_sha256"], inputs, timeout, binding


def _read_input(directory):
    descriptor = os.open("input.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= MAX_DOCUMENT_BYTES,
              "input_file_not_private_bounded")
        blob = stream.read(MAX_DOCUMENT_BYTES + 1)
        _need(len(blob) <= MAX_DOCUMENT_BYTES, "input_document_bounds")
        return blob


def _activity_lock(directory):
    """Borrow the launcher's empty private lock without creating or repairing it.

    Closing this descriptor releases only this process's reference. Never issue
    LOCK_UN: numerical descendants inherit the same open file description and
    must keep the activity lock held if this bridge exits before they do.
    """
    descriptor = os.open("activity.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(descriptor)
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0,
              "activity_lock_not_private_empty")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BridgeRefusal("attempt_activity_locked") from None
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _claim(directory, request_sha, release_sha, execution_binding):
    blob = canonical_json({"schema_version":1,"request_sha256":request_sha,"release_sha256":release_sha,
                           "execution_binding":_execution_binding(execution_binding)})
    descriptor = os.open("bridge.claim", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(blob)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)


def _publish(directory, blob):
    _need(0 < len(blob) <= MAX_DOCUMENT_BYTES, "result_document_bounds")
    temporary = ".result-" + secrets.token_hex(16)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, "result.json", src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _result_document(result, *, request_sha, release_sha, execution_binding):
    binding = _execution_binding(execution_binding)
    _need(type(result) is local.LocalTinyResult and result.schema_version == 1, "adapter_result_type")
    _need(result.request_sha256 == request_sha and result.release_sha256 == release_sha, "adapter_result_binding")
    _need(result.outcome in {"completed", "failed", "refused", "uncertain"}, "adapter_result_outcome")
    for value in (result.child_started, result.child_reaped, result.checker_started, result.checker_reaped,
                  result.structural_load_verified, result.output_manifest_verified):
        _need(type(value) is bool, "adapter_result_boolean")
    _need(not result.child_reaped or result.child_started, "adapter_child_state")
    _need(not result.checker_reaped or result.checker_started, "adapter_checker_state")
    if result.outcome != "uncertain":
        _need((not result.child_started or result.child_reaped)
              and (not result.checker_started or result.checker_reaped), "adapter_unreaped_terminal")
    _need(result.model_accepted is False and result.scientific_validity_established is False
          and type(result.local_cost_nano_usd) is int and result.local_cost_nano_usd == 0, "adapter_result_authority")
    _need(type(result.elapsed_ns) is int and 0 <= result.elapsed_ns <= (1 << 63) - 1, "adapter_elapsed_bound")
    if result.diagnostic_code is not None:
        _need(type(result.diagnostic_code) is str and _IDENTIFIER.fullmatch(result.diagnostic_code), "adapter_diagnostic_code")
    if result.manifest_sha256 is not None:
        _hash(result.manifest_sha256)
    _need(not result.output_manifest_verified or result.manifest_sha256 is not None, "adapter_manifest_binding")
    if result.outcome == "completed":
        _need(result.child_started and result.child_reaped and result.checker_started and result.checker_reaped
              and result.output_manifest_verified, "adapter_unproved_completion")
    document = dict(schema_version=1, request_sha256=request_sha, release_sha256=release_sha, execution_binding=binding,
        manifest_sha256=result.manifest_sha256, outcome=result.outcome, diagnostic_code=result.diagnostic_code,
        child_started=result.child_started, child_reaped=result.child_reaped,
        checker_started=result.checker_started, checker_reaped=result.checker_reaped,
        structural_load_verified=result.structural_load_verified, output_manifest_verified=result.output_manifest_verified,
        model_accepted=False, scientific_validity_established=False, elapsed_ns=result.elapsed_ns,
        local_cost_nano_usd=0, artifacts=[])
    _need(type(result.artifacts) is tuple, "adapter_artifact_type")
    _need(all(type(item) is local.OwnedArtifact and type(item.content) is bytes for item in result.artifacts),
          "adapter_artifact_type")
    # A bound failure is explicit and leaves all original files in run/. It
    # cannot be disguised by dropping slots from an otherwise completed result.
    if len(result.artifacts) > MAX_OUTPUTS or sum(len(item.content) for item in result.artifacts) > MAX_DECODED_BYTES:
        document.update(outcome="uncertain", diagnostic_code="bridge_output_bound_exceeded",
                        manifest_sha256=None, structural_load_verified=False, output_manifest_verified=False)
        return document
    seen = set()
    for item in result.artifacts:
        _need(type(item) is local.OwnedArtifact and type(item.name) is str
              and _IDENTIFIER.fullmatch(item.name) and item.name not in seen, "adapter_artifact_identity")
        _need(type(item.content) is bytes and len(item.content) <= MAX_DECODED_BYTES, "adapter_artifact_bytes")
        _hash(item.sha256)
        _need(_sha(item.content) == item.sha256, "adapter_artifact_integrity")
        for value in (item.media_type, item.visibility):
            _need(type(value) is str and 0 < len(value) <= 200 and "\x00" not in value, "adapter_artifact_metadata")
        seen.add(item.name)
        document["artifacts"].append(dict(name=item.name, sha256=item.sha256, size_bytes=len(item.content),
            media_type=item.media_type, visibility=item.visibility, content_base64=base64.b64encode(item.content).decode("ascii")))
    if result.output_manifest_verified:
        manifests = [item for item in result.artifacts if item.name == "manifest"]
        _need(len(manifests) == 1 and manifests[0].sha256 == result.manifest_sha256, "adapter_manifest_missing")
    _need(set(document) == _RESULT_FIELDS, "internal_result_fields")
    return document


def run_attempt(root: Path) -> str:
    """Run the fixed adapter at most once in this fresh caller-owned root.

    Returns the published outcome. Errors leave the private root intact and
    never create a substitute successful result or invoke recovery.
    """
    _need(isinstance(root, Path), "attempt_root_type")
    local._private_directory(root, new=False)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    activity = None
    try:
        activity = _activity_lock(directory)
        _need(set(os.listdir(directory)) == {"input.json", "activity.lock"}, "attempt_root_not_fresh")
        release, request, expected_sha, inputs, timeout, binding = _parse_input(_read_input(directory))
        _claim(directory, expected_sha, release.release_sha256, binding)
        result = local.run_local_tiny(request, expected_request_sha256=expected_sha,
            input_blobs=inputs, workspace=root / "run", release=release, timeout_seconds=timeout,
            _activity_lease_fd=activity)
        document = _result_document(result, request_sha=expected_sha, release_sha=release.release_sha256,
                                    execution_binding=binding)
        _publish(directory, canonical_json(document))
        return document["outcome"]
    finally:
        if activity is not None:
            os.close(activity)
        os.close(directory)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args == ["describe"]:
            print(canonical_json(release_document(local.capture_release())).decode("utf-8"))
            return 0
        _need(len(args) == 2 and args[0] == "run", "usage_describe_or_run_attempt_root")
        outcome = run_attempt(Path(args[1]))
        print(canonical_json({"schema_version":1,"status":"result_written","result_file":"result.json","outcome":outcome}).decode())
        return 0
    except (BridgeRefusal, local.LocalTinyRefusal) as exc:
        code = str(exc) if _IDENTIFIER.fullmatch(str(exc)) else "bridge_refused"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        code = "bridge_refused"
    print(canonical_json({"schema_version":1,"status":"refused","diagnostic_code":code}).decode())
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
