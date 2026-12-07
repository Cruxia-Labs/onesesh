"""Fixed Tiny work under the Rust service's one-use remote compute grant.

Readiness is pure; preparation records exposure, raw inputs are prefetched, then
one irreversible start request precedes every numerical import. The fixed local
numerical helper runs the unchanged Tiny worker and separate checker; its local
zero-cost metadata is deliberately not copied into remote provenance.

This module supplies no OS sandbox, provider/image attestation, accepted model,
scientific validity or settlement. Installed source/image, scratch, resources and
the scoped service must be qualified separately. Retained local journals are
reconciliation evidence, never another execution authority.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time

from .rust_remote_worker_tls_v1 import (Endpoint, FixedWorkerClient, IDENTITY_FIELDS, IDENTITY_PROFILE,
    IDENTITY_PROFILE_V2, WorkerRefusal, decode, digest, identifier, identity, identity_fields,
    sandbox_identity, wire_profile, need, record, sha)

MAX_REQUEST = 1024 * 1024
MAX_BYTES = 16 * 1024 * 1024
MAX_OUTPUTS = 16
MAX_REPORT = 128 * 1024
MAX_LEASE_NS = 30_000_000_000
ROLES = frozenset({"training_data", "evaluation_data", "parent_manifest", "parent_checkpoint", "checkpoint"})
NUMERICAL_SOURCES = ("__init__.py", "contracts.py", "rust_tiny_local_v1.py", "rust_tiny_bridge_v1.py",
    "backends/__init__.py", "backends/tiny_worker.py", "backends/tiny_revision.py", "backends/tiny_data.py",
    "backends/tiny_evaluation_check_v1.py")
TRANSPORT_SOURCES = ("rust_remote_tiny_worker_v1.py", "rust_remote_worker_tls_v1.py")
ENROLLMENT_PATH = Path("/opt/research-lab/rust-remote-tiny-enrollment-v1.json")
ENROLLMENT_PATH_V2 = Path("/opt/research-lab/rust-remote-tiny-enrollment-v2.json")
MAX_ENTRY = 256 * 1024
SDK_VERSION = "1.4.2"
_ENTRY_USED = False
_ENTRY_LOCK = threading.Lock()
_GRANT_EXTRA = frozenset({"preparation_id", "start_nonce", "compute_nonce", "request_sha256",
    "tiny_instrument_sha256", "adapter_release_sha256", "lease_duration_ns"})


@dataclass(frozen=True, slots=True)
class RunBinding:
    request_sha256: str
    tiny_instrument_sha256: str
    adapter_release_sha256: str
    worker_release_sha256: str
    image_manifest_sha256: str

    def __post_init__(self):
        need(all(digest(getattr(self, name)) for name in self.__slots__), "worker_launch_binding")


def _fields(value, expected, code):
    need(type(value) is dict and set(value) == set(expected), code)


def _reply(value, expected_identity, profile, extra):
    _fields(value, identity_fields(expected_identity) | set(extra), "worker_reply_fields")
    need(type(value["schema_version"]) is int and value["schema_version"] == expected_identity["schema_version"]
         and value["profile"] == wire_profile(profile, expected_identity), "worker_reply_profile")
    need(all(value[k] == v for k, v in expected_identity.items() if k != "profile"),
         "worker_reply_identity")
    return value


def _read(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid()
             and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size <= maximum,
             "worker_private_file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(maximum + 1)
        after = os.fstat(fd)
        attrs = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size",
                 "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == before.st_size and all(getattr(before, x) == getattr(after, x) for x in attrs),
             "worker_private_file_changed")
        return raw
    finally:
        os.close(fd)


def _directory(path, *, new):
    need(type(path) is Path or isinstance(path, Path), "worker_workspace")
    need(path.is_absolute() and ".." not in path.parts and "." not in path.parts,
         "worker_workspace")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if new and current == path:
            path.mkdir(mode=0o700)  # Never reuse a partial numerical attempt.
        m = current.lstat()
        need(stat.S_ISDIR(m.st_mode) and not stat.S_ISLNK(m.st_mode), "worker_workspace_link")
    m = path.lstat()
    need(m.st_uid == os.geteuid() and stat.S_IMODE(m.st_mode) == 0o700, "worker_workspace_private")


def _write(path, raw):
    need(type(raw) is bytes and len(raw) <= MAX_BYTES, "worker_journal_bounds")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _fresh():
    need(not any(name in sys.modules for name in ("torch", "numpy", "research_lab.backends.tiny_worker",
         "research_lab.backends.tiny_revision", "research_lab.backends.tiny_data")), "worker_not_fresh")


def _source_hashes():
    """Read fixed source bytes only. This is not cached-code/image attestation."""
    root = Path(__file__).resolve().parent
    result = {}
    for name in NUMERICAL_SOURCES + TRANSPORT_SOURCES:
        p = root / name
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            m = os.fstat(fd)
            need(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and not m.st_mode & 0o022
                 and 0 < m.st_size <= MAX_REQUEST, "worker_source_file")
            raw = os.read(fd, MAX_REQUEST + 1)
            need(len(raw) == m.st_size, "worker_source_changed")
            result[name] = sha(raw)
        finally:
            os.close(fd)
    return result


def transport_release_sha256():
    """Installed caller may pin this source capsule; never grants execution."""
    return sha(record({"schema_version": 1, "profile": "rust_remote_tiny_source_v1",
                       "source_sha256": _source_hashes()}))


def _context(raw, preparation, binding):
    need(type(raw) is bytes and len(raw) == preparation["context_size_bytes"]
         and sha(raw) == preparation["context_sha256"], "worker_context_identity")
    c = decode(raw)
    base = {"schema_version", "profile", "request", "tiny_instrument_sha256", "tiny_instrument", "execution_binding"}
    need(base <= set(c) <= base | {"source_model"}, "worker_context_fields")
    need(type(c["schema_version"]) is int and c["schema_version"] == 1
         and c["profile"] == "rust_remote_tiny_context_v1", "worker_context_profile")
    original = c["execution_binding"]
    _fields(original, {"schema_version", "authority_generation", "execution_id", "attempt_id", "worker_id",
                     "consumption_command_id", "consumption_sequence"}, "worker_original_consumption")
    need(type(original["schema_version"]) is int and original["schema_version"] == 1
         and all(identifier(original[k]) for k in ("authority_generation", "execution_id", "attempt_id",
                                                   "worker_id", "consumption_command_id"))
         and type(original["consumption_sequence"]) is int and 0 < original["consumption_sequence"] < 2**63,
         "worker_original_consumption")
    ref = c["request"]
    _fields(ref, {"sha256", "size_bytes"}, "worker_request_reference")
    need(ref["sha256"] == binding.request_sha256 and type(ref["size_bytes"]) is int
         and 0 < ref["size_bytes"] <= MAX_REQUEST, "worker_request_reference")
    instrument = c["tiny_instrument"]
    _fields(instrument, {"schema_version", "profile", "adapter_release_sha256", "timeout_seconds", "inputs", "outputs"},
            "worker_tiny_instrument")
    need(type(instrument["schema_version"]) is int and instrument["schema_version"] == 1
         and instrument["profile"] == "tiny_revision_cpu_v1"
         and instrument["adapter_release_sha256"] == binding.adapter_release_sha256
         and type(instrument["timeout_seconds"]) is int and 1 <= instrument["timeout_seconds"] <= 3600
         and c["tiny_instrument_sha256"] == binding.tiny_instrument_sha256 == sha(record(instrument)),
         "worker_tiny_instrument_identity")
    inputs, total, grants = {}, 0, set()
    need(type(instrument["inputs"]) is list and 1 <= len(instrument["inputs"]) <= 4, "worker_input_count")
    for ref in instrument["inputs"]:
        _fields(ref, {"role", "artifact_sha256", "size_bytes", "grant_id"}, "worker_input_reference")
        need(ref["role"] in ROLES and ref["role"] not in inputs and digest(ref["artifact_sha256"])
             and type(ref["size_bytes"]) is int and 0 < ref["size_bytes"] <= MAX_BYTES
             and identifier(ref["grant_id"]) and ref["grant_id"] not in grants, "worker_input_reference")
        inputs[ref["role"]] = dict(ref)
        grants.add(ref["grant_id"])
        total += ref["size_bytes"]
    need(total <= MAX_BYTES, "worker_input_total")
    slots, total = {}, 0
    need(type(instrument["outputs"]) is list and 1 <= len(instrument["outputs"]) <= MAX_OUTPUTS,
         "worker_output_count")
    for slot in instrument["outputs"]:
        _fields(slot, {"slot", "maximum_bytes", "required_on_success"}, "worker_output_slot")
        need(identifier(slot["slot"]) and slot["slot"] not in slots
             and type(slot["maximum_bytes"]) is int and 0 <= slot["maximum_bytes"] <= MAX_BYTES
             and type(slot["required_on_success"]) is bool, "worker_output_slot")
        slots[slot["slot"]] = dict(slot)
        total += slot["maximum_bytes"]
    need(total <= MAX_BYTES and "adapter_result" in slots
         and slots["adapter_result"]["required_on_success"], "worker_output_total")
    return c, inputs, slots


def _prefetch_fixed(client, preparation, binding, numerical_release):
    """Raw bytes, hashes and pure request/release checks; never tensor decoding."""
    _fresh()
    raw = client.context(preparation["preparation_id"])
    context, refs, slots = _context(raw, preparation, binding)
    need(all(context["execution_binding"][k] == client.identity[k]
             for k in ("authority_generation", "execution_id", "attempt_id", "worker_id")),
         "worker_original_consumption_identity")
    request = client.input(preparation["preparation_id"], "request", context["request"]["size_bytes"])
    need(type(request) is bytes and len(request) == context["request"]["size_bytes"]
         and sha(request) == binding.request_sha256, "worker_request_bytes")
    blobs = {}
    for role, ref in refs.items():
        blob = client.input(preparation["preparation_id"], role, ref["size_bytes"])
        need(type(blob) is bytes and len(blob) == ref["size_bytes"] and sha(blob) == ref["artifact_sha256"],
             "worker_input_bytes")
        blobs[role] = blob
    # These modules contain pure capture/schema code; numerical imports happen
    # only in fresh helper children after the unique compute grant below.
    from . import rust_tiny_local_v1 as local
    from .rust_tiny_bridge_v1 import parse_release
    release = parse_release(numerical_release)
    need(release.release_sha256 == binding.adapter_release_sha256
         and local.capture_release() == release, "worker_numerical_release")
    local._validate_request(request, binding.request_sha256, blobs)
    _fresh()
    return context, request, blobs, release, slots, raw


def _compute_fixed(request, blobs, release, workspace, timeout, deadline):
    from . import rust_tiny_local_v1 as local
    return local.run_local_tiny(request, expected_request_sha256=sha(request), input_blobs=blobs,
        workspace=workspace, release=release, timeout_seconds=timeout,
        _start_deadline_monotonic_ns=deadline, _parent_death_guard=True)


def _grant(raw, began, expected_identity, preparation, binding, start_nonce):
    _reply(raw, expected_identity, "rust_remote_tiny_compute_grant_v1", _GRANT_EXTRA)
    need(raw["preparation_id"] == preparation["preparation_id"] and raw["start_nonce"] == start_nonce
         and digest(raw["compute_nonce"]) and raw["request_sha256"] == binding.request_sha256
         and raw["tiny_instrument_sha256"] == binding.tiny_instrument_sha256
         and raw["adapter_release_sha256"] == binding.adapter_release_sha256,
         "worker_compute_grant_binding")
    lease = raw["lease_duration_ns"]
    need(type(lease) is int and 0 < lease <= MAX_LEASE_NS and type(began) is int and began > 0,
         "worker_compute_lease")
    deadline = began + lease
    need(deadline < 2**63 and time.monotonic_ns() < deadline, "worker_compute_grant_expired")
    return deadline


def _result_bundle(result, expected_identity, preparation, grant, binding, slots, execution_binding):
    need(type(result.schema_version) is int and result.schema_version == 1 and result.request_sha256 == binding.request_sha256
         and result.release_sha256 == binding.adapter_release_sha256
         and result.model_accepted is False and result.scientific_validity_established is False
         and result.outcome in {"completed", "failed", "refused"}, "worker_result_binding")
    need(all(type(getattr(result, k)) is bool for k in ("child_started", "child_reaped", "checker_started",
         "checker_reaped", "structural_load_verified", "output_manifest_verified")), "worker_result_flags")
    need(type(result.elapsed_ns) is int and 0 <= result.elapsed_ns < 2**63, "worker_result_elapsed")
    need(not result.child_started or result.child_reaped, "worker_child_unreaped")
    need(not result.checker_started or result.checker_reaped, "worker_checker_unreaped")
    if result.outcome == "completed":
        need(result.child_started and result.child_reaped and result.checker_started and result.checker_reaped
             and result.output_manifest_verified and digest(result.manifest_sha256), "worker_result_incomplete")
    metadata, refs, blobs, total = [], [], {}, 0
    for item in result.artifacts:
        need(identifier(item.name) and item.name != "adapter_result" and item.name not in blobs
             and item.name in slots and type(item.content) is bytes and sha(item.content) == item.sha256
             and len(item.content) <= slots[item.name]["maximum_bytes"], "worker_result_output")
        total += len(item.content)
        need(total <= MAX_BYTES, "worker_result_total")
        need(type(item.media_type) is str and 0 < len(item.media_type) <= 200
             and type(item.visibility) is str and 0 < len(item.visibility) <= 200,
             "worker_result_classification")
        metadata.append({"name": item.name, "sha256": item.sha256, "size_bytes": len(item.content),
                         "media_type": item.media_type, "visibility": item.visibility})
        refs.append({"slot": item.name, "artifact_sha256": item.sha256, "size_bytes": len(item.content)})
        blobs[item.name] = item.content
    if result.outcome == "completed":
        need(all(not s["required_on_success"] or n == "adapter_result" or n in blobs for n, s in slots.items()),
             "worker_required_output_missing")
        need("manifest" in blobs and sha(blobs["manifest"]) == result.manifest_sha256,
             "worker_manifest_missing")
    need(result.diagnostic_code is None or identifier(result.diagnostic_code), "worker_result_diagnostic")
    numerical = {"schema_version": 1, "profile": "rust_remote_tiny_numerical_report_v1",
        "execution_binding": execution_binding, "request_sha256": binding.request_sha256,
        "release_sha256": binding.adapter_release_sha256, "manifest_sha256": result.manifest_sha256,
        "outcome": result.outcome, "diagnostic_code": result.diagnostic_code,
        **{k: getattr(result, k) for k in ("child_started", "child_reaped", "checker_started", "checker_reaped",
                                          "structural_load_verified", "output_manifest_verified")},
        "model_accepted": False, "scientific_validity_established": False,
        "elapsed_ns": result.elapsed_ns, "external_cost_known": False, "artifacts": metadata}
    numerical_raw = record(numerical)
    need(len(numerical_raw) <= MAX_REPORT, "worker_numerical_report_bounds")
    adapter = {k: v for k, v in numerical.items() if k != "profile"}
    adapter.update(kind="tiny_remote_adapter_result_v1", original_result_sha256=sha(numerical_raw))
    raw = record(adapter)
    need(len(raw) <= slots["adapter_result"]["maximum_bytes"] and total + len(raw) <= MAX_BYTES,
         "worker_result_provenance_bounds")
    blobs["adapter_result"] = raw
    refs.append({"slot": "adapter_result", "artifact_sha256": sha(raw), "size_bytes": len(raw)})
    refs.sort(key=lambda item: item["slot"])
    provenance = {"schema_version": expected_identity["schema_version"],
        "profile": wire_profile("rust_remote_tiny_result_v1", expected_identity), "identity": expected_identity,
        "preparation_id": preparation["preparation_id"], "start_nonce": grant["start_nonce"],
        "compute_nonce": grant["compute_nonce"], "request_sha256": binding.request_sha256,
        "tiny_instrument_sha256": binding.tiny_instrument_sha256,
        "adapter_release_sha256": binding.adapter_release_sha256,
        "outcome": result.outcome, "outputs": refs, "diagnostic_code": result.diagnostic_code,
        "numerical_report": {"sha256": sha(numerical_raw), "size_bytes": len(numerical_raw)}}
    need(len(record(provenance)) <= MAX_REPORT, "worker_result_manifest_bounds")
    return provenance, numerical_raw, blobs


def _custody(reply, expected_identity, preparation_id, compute_nonce, slot, raw):
    _reply(reply, expected_identity, "rust_remote_tiny_custody_v1", {"preparation_id", "compute_nonce",
        "slot", "artifact_sha256", "size_bytes", "stored", "accepted", "settled", "reservation_released"})
    need(reply["preparation_id"] == preparation_id and reply["compute_nonce"] == compute_nonce
         and reply["slot"] == slot and reply["artifact_sha256"] == sha(raw)
         and type(reply["size_bytes"]) is int and reply["size_bytes"] == len(raw)
         and reply["stored"] is True
         and all(reply[k] is False for k in ("accepted", "settled", "reservation_released")),
         "worker_custody_binding")


def _save_bundle(workspace, expected_identity, preparation, grant, provenance, numerical_raw, blobs):
    directory = workspace / "result"
    _directory(directory, new=True)
    references = []
    for slot, raw in sorted(blobs.items()):
        need(identifier(slot), "worker_output_slot")
        _write(directory / (slot + ".artifact"), raw)
        references.append({"slot": slot, "artifact_sha256": sha(raw), "size_bytes": len(raw)})
    document = {"schema_version": expected_identity["schema_version"],
        "profile": wire_profile("rust_remote_tiny_saved_result_v1", expected_identity), "identity": expected_identity,
        "preparation_id": preparation["preparation_id"], "compute_nonce": grant["compute_nonce"],
        "result_sha256": sha(record(provenance)), "numerical_report_sha256": sha(numerical_raw), "outputs": references,
        "outcome": provenance["outcome"], "remote_cost_status": "unknown"}
    _write(workspace / "result-manifest.json", record(provenance))
    _write(workspace / "numerical-report.json", numerical_raw)
    _write(workspace / "saved-result.json", record(document))
    return document


def publish_saved_result(client, *, workspace):
    """Collection-only. Never imports a numerical backend or calls prepare/start.

    A prior uncertain PUT/complete is resolved by scoped GET status only. Unknown
    custody leaves the local intent and server obligation intact; no resend is
    attempted. Local journals supplement, rather than authorize, service custody.
    """
    workspace = Path(workspace)
    _directory(workspace, new=False)
    expected_identity = identity(client.identity)
    saved = decode(_read(workspace / "saved-result.json", MAX_REQUEST))
    _fields(saved, {"schema_version", "profile", "identity", "preparation_id", "compute_nonce",
        "result_sha256", "numerical_report_sha256", "outputs", "outcome", "remote_cost_status"}, "worker_saved_fields")
    need(type(saved["schema_version"]) is int and saved["schema_version"] == expected_identity["schema_version"]
         and saved["profile"] == wire_profile("rust_remote_tiny_saved_result_v1", expected_identity)
         and saved["identity"] == expected_identity and identifier(saved["preparation_id"])
         and digest(saved["compute_nonce"]) and digest(saved["result_sha256"])
         and digest(saved["numerical_report_sha256"])
         and saved["remote_cost_status"] == "unknown", "worker_saved_binding")
    references = saved["outputs"]
    need(type(references) is list and 1 <= len(references) <= MAX_OUTPUTS, "worker_saved_count")
    _directory(workspace / "result", new=False)
    blobs, total = {}, 0
    for ref in references:
        _fields(ref, {"slot", "artifact_sha256", "size_bytes"}, "worker_saved_reference")
        slot = ref["slot"]
        need(identifier(slot) and slot not in blobs and digest(ref["artifact_sha256"])
             and type(ref["size_bytes"]) is int and 0 <= ref["size_bytes"] <= MAX_BYTES,
             "worker_saved_reference")
        raw = _read(workspace / "result" / (slot + ".artifact"), MAX_BYTES)
        need(sha(raw) == ref["artifact_sha256"] and len(raw) == ref["size_bytes"], "worker_saved_integrity")
        total += len(raw)
        need(total <= MAX_BYTES, "worker_saved_total")
        blobs[slot] = raw
    result_raw = _read(workspace / "result-manifest.json", MAX_REPORT)
    numerical_raw = _read(workspace / "numerical-report.json", MAX_REPORT)
    need(sha(result_raw) == saved["result_sha256"] and sha(numerical_raw) == saved["numerical_report_sha256"],
         "worker_saved_report_identity")
    result, numerical = decode(result_raw, MAX_REPORT), decode(numerical_raw, MAX_REPORT)
    need(type(result.get("schema_version")) is int and result["schema_version"] == expected_identity["schema_version"]
         and result.get("profile") == wire_profile("rust_remote_tiny_result_v1", expected_identity)
         and result.get("identity") == expected_identity and result.get("preparation_id") == saved["preparation_id"]
         and result.get("compute_nonce") == saved["compute_nonce"] and result.get("outputs") == references
         and result.get("outcome") == saved["outcome"] in {"completed", "failed", "refused"}
         and result.get("numerical_report") == {"sha256": sha(numerical_raw), "size_bytes": len(numerical_raw)},
         "worker_saved_result_binding")
    need("adapter_result" in blobs, "worker_saved_result_identity")
    adapter = decode(blobs["adapter_result"], MAX_REPORT)
    need(adapter.get("original_result_sha256") == sha(numerical_raw)
         and adapter.get("kind") == "tiny_remote_adapter_result_v1"
         and adapter.get("external_cost_known") is False
         and numerical.get("profile") == "rust_remote_tiny_numerical_report_v1",
         "worker_saved_numerical_binding")
    expected_adapter = {k: v for k, v in numerical.items() if k != "profile"}
    expected_adapter.update(kind="tiny_remote_adapter_result_v1", original_result_sha256=sha(numerical_raw))
    need(record(adapter) == record(expected_adapter), "worker_saved_adapter_report_join")
    completion = {"schema_version": expected_identity["schema_version"],
        "profile": wire_profile("rust_remote_tiny_completion_request_v1", expected_identity),
        "identity": expected_identity, "preparation_id": saved["preparation_id"], "compute_nonce": saved["compute_nonce"],
        "result_manifest_base64": base64.b64encode(result_raw).decode("ascii"),
        "numerical_report_base64": base64.b64encode(numerical_raw).decode("ascii")}
    for slot, raw in sorted(blobs.items()):
        intent, acknowledged = workspace / ("publish-" + slot + ".json"), workspace / ("custody-" + slot + ".json")
        if acknowledged.exists():
            response = decode(_read(acknowledged, MAX_REQUEST))
        elif intent.exists():
            expected = {"slot": slot, "artifact_sha256": sha(raw), "size_bytes": len(raw)}
            need(decode(_read(intent, MAX_REQUEST)) == expected, "worker_publication_intent_changed")
            response = client.output_status(saved["preparation_id"], saved["compute_nonce"], slot)
            _custody(response, expected_identity, saved["preparation_id"], saved["compute_nonce"], slot, raw)
            _write(acknowledged, record(response))
        else:
            _write(intent, record({"slot": slot, "artifact_sha256": sha(raw), "size_bytes": len(raw)}))
            response = client.publish_once(saved["preparation_id"], saved["compute_nonce"], slot, raw)
            _custody(response, expected_identity, saved["preparation_id"], saved["compute_nonce"], slot, raw)
            _write(acknowledged, record(response))
        _custody(response, expected_identity, saved["preparation_id"], saved["compute_nonce"], slot, raw)
    intent, acknowledged = workspace / "complete-intent.json", workspace / "completion.json"
    if acknowledged.exists():
        response = decode(_read(acknowledged, MAX_REQUEST))
    elif intent.exists():
        need(_read(intent, MAX_REQUEST) == record(completion), "worker_completion_intent_changed")
        response = client.completion_status(saved["preparation_id"], saved["compute_nonce"])
    else:
        _write(intent, record(completion))
        response = client.complete_once(saved["preparation_id"], saved["compute_nonce"], completion)
    _reply(response, expected_identity, "rust_remote_tiny_completion_v1", {"preparation_id", "compute_nonce",
        "result_sha256", "evidence_complete", "accepted", "settled", "reservation_released"})
    need(response["preparation_id"] == saved["preparation_id"] and response["compute_nonce"] == saved["compute_nonce"]
         and response["result_sha256"] == saved["result_sha256"] and response["evidence_complete"] is True
         and all(response[k] is False for k in ("accepted", "settled", "reservation_released")),
         "worker_completion_binding")
    if not acknowledged.exists():
        _write(acknowledged, record(response))
    return response


def _run_with_client(client, *, binding, numerical_release, workspace, readiness_timeout_seconds=30):
    """Trusted injection seam for qualification; not selectable through wire JSON."""
    need(type(binding) is RunBinding, "worker_launch_binding")
    need(type(readiness_timeout_seconds) is int and 1 <= readiness_timeout_seconds <= 30,
         "worker_readiness_timeout")
    _fresh()
    expected_identity = identity(client.identity)
    workspace = Path(workspace)
    _directory(workspace, new=True)
    _write(workspace / "identity.json", record(expected_identity))
    until = time.monotonic_ns() + readiness_timeout_seconds * 1_000_000_000
    while True:
        need(time.monotonic_ns() < until, "worker_not_ready")
        ready = _reply(client.ready(deadline_monotonic_ns=until), expected_identity, "rust_remote_tiny_ready_v1", {"state"})
        need(time.monotonic_ns() < until, "worker_not_ready")
        need(ready["state"] in {"pending", "ready", "refused"}, "worker_readiness_state")
        if ready["state"] == "ready":
            break
        need(ready["state"] == "pending", "worker_not_ready")
        time.sleep(min(.1, max(0, (until - time.monotonic_ns()) / 1e9)))
    # The journal is durable before each irreversible request. A subsequent
    # invocation refuses the workspace; recovery is collection-only above.
    _write(workspace / "prepare-intent.json", record(expected_identity))
    prep = _reply(client.prepare_once(), expected_identity, "rust_remote_tiny_preparation_v1",
                  {"preparation_id", "context_sha256", "context_size_bytes"})
    need(identifier(prep["preparation_id"]) and digest(prep["context_sha256"])
         and type(prep["context_size_bytes"]) is int and 0 < prep["context_size_bytes"] <= MAX_REQUEST,
         "worker_preparation_binding")
    _write(workspace / "preparation.json", record(prep))
    context, request, blobs, release, slots, context_raw = _prefetch_fixed(client, prep, binding, numerical_release)
    _write(workspace / "context.json", context_raw)
    _write(workspace / "request.json", request)
    start_nonce = secrets.token_hex(32)
    _write(workspace / "start-intent.json", record({"preparation_id": prep["preparation_id"],
                                                   "start_nonce": start_nonce}))
    grant, began = client.start_once(prep["preparation_id"], start_nonce)
    deadline = _grant(grant, began, expected_identity, prep, binding, start_nonce)
    _write(workspace / "grant.json", record(grant))
    _fresh()
    need(time.monotonic_ns() < deadline, "worker_compute_grant_expired")
    result = _compute_fixed(request, blobs, release, workspace / "numerical", context["tiny_instrument"]["timeout_seconds"], deadline)
    provenance, numerical_raw, result_blobs = _result_bundle(result, expected_identity, prep, grant, binding, slots,
                                                           context["execution_binding"])
    _save_bundle(workspace, expected_identity, prep, grant, provenance, numerical_raw, result_blobs)
    return publish_saved_result(client, workspace=workspace)


def run_fixed_worker(client, *, binding, numerical_release, workspace, readiness_timeout_seconds=30):
    """One installed-client invocation. No callback or endpoint comes from data."""
    need(type(client) is FixedWorkerClient, "worker_requires_fixed_client")
    try:
        return _run_with_client(client, binding=binding, numerical_release=numerical_release,
                                workspace=workspace, readiness_timeout_seconds=readiness_timeout_seconds)
    except Exception:
        raise WorkerRefusal("worker_stopped_reconcile_original_attempt") from None


def _installed_enrollment(version=1):
    """One installed target descriptor, reusable across scoped attempts.

    It has public trust roots and qualified source/runtime identities, not a
    broad credential or a per-attempt deployment. Scientific input cannot name
    this path or replace its contents. Disk hashes alone do not attest an image.
    """
    need(type(version) is int and version in {1, 2}, "worker_enrollment_profile")
    path = ENROLLMENT_PATH if version == 1 else ENROLLMENT_PATH_V2
    current = Path(path.anchor)
    for component in path.parts[1:-1]:
        current /= component
        need(stat.S_ISDIR(current.lstat().st_mode), "worker_enrollment_parent")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        m = os.fstat(fd)
        need(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid in {0, os.geteuid()}
             and not m.st_mode & 0o022 and 0 < m.st_size <= MAX_ENTRY, "worker_enrollment_file")
        raw = os.read(fd, MAX_ENTRY + 1)
        after = os.fstat(fd)
        attrs = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == m.st_size and all(getattr(m, k) == getattr(after, k) for k in attrs),
             "worker_enrollment_changed")
    finally:
        os.close(fd)
    value = decode(raw, MAX_ENTRY)
    _fields(value, {"schema_version", "profile", "endpoint", "numerical_release", "worker_release_sha256",
        "image_manifest_sha256", "maximum_worker_seconds"}, "worker_enrollment_fields")
    need(type(value["schema_version"]) is int and value["schema_version"] == version
         and value["profile"] == f"rust_remote_tiny_enrollment_v{version}"
         and value["worker_release_sha256"] == transport_release_sha256()
         and digest(value["image_manifest_sha256"])
         and type(value["maximum_worker_seconds"]) is int and 1 <= value["maximum_worker_seconds"] <= 3600,
         "worker_enrollment_profile")
    endpoint = value["endpoint"]
    _fields(endpoint, {"host", "port", "server_name", "ca_pem", "ca_sha256", "timeout_seconds"},
            "worker_enrollment_endpoint")
    need(type(endpoint["ca_pem"]) is str, "worker_enrollment_ca")
    selected = Endpoint(endpoint["host"], endpoint["port"], endpoint["ca_pem"].encode("ascii"),
                        endpoint["ca_sha256"], endpoint["server_name"], endpoint["timeout_seconds"])
    return value, selected, sha(raw)


def _launch(value, enrollment):
    fields = {"schema_version", "profile", "authority_generation", "execution_id", "attempt_id", "worker_id",
              "request_sha256", "tiny_instrument_sha256", "adapter_release_sha256", "worker_release_sha256",
              "image_manifest_sha256", "request_nonce", "capability"}
    _fields(value, fields, "worker_launch_fields")
    version = enrollment["schema_version"]
    need(type(version) is int and version in {1, 2}
         and type(value["schema_version"]) is int and value["schema_version"] == version
         and value["profile"] == f"rust_remote_tiny_launch_v{version}"
         and all(identifier(value[k]) for k in ("authority_generation", "execution_id", "attempt_id", "worker_id"))
         and digest(value["capability"]) and digest(value["request_nonce"]), "worker_launch_profile")
    bound = RunBinding(**{name: value[name] for name in RunBinding.__slots__})
    need(bound.worker_release_sha256 == enrollment["worker_release_sha256"]
         and bound.image_manifest_sha256 == enrollment["image_manifest_sha256"]
         and enrollment["numerical_release"]["release_sha256"] == bound.adapter_release_sha256,
         "worker_launch_enrollment")
    return bound


def _modal_ids():
    need(importlib.metadata.version("modal") == SDK_VERSION, "worker_modal_version")
    from modal import current_function_call_id, current_input_id, is_local
    need(is_local() is False, "worker_modal_local_refused")
    call, input_id = current_function_call_id(), current_input_id()
    need(identifier(call) and call.startswith("fc-") and identifier(input_id) and input_id.startswith("in-"),
         "worker_modal_identity")
    return call, input_id


def _kill(child):
    # Only signal while this Popen still owns an unreaped PID. A reaped PID or
    # group number may already belong to a different process family.
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    child.wait(timeout=5)


_BOOTSTRAP = """import ctypes,os,sys
expected_parent=int(sys.argv.pop(1))
if sys.platform!='linux' or expected_parent<=0 or os.getppid()!=expected_parent:
    raise SystemExit(2)
libc=ctypes.CDLL(None,use_errno=True)
prctl=libc.prctl
prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
prctl.restype=ctypes.c_int
if prctl(1,9,0,0,0)!=0 or os.getppid()!=expected_parent:
    raise SystemExit(2)
sys.path[:0]=sys.argv[1:3]
sys.argv=[sys.argv[0],'--child']
from research_lab.rust_remote_tiny_worker_v1 import main
raise SystemExit(main())
"""


def _fresh_child(packet, *, maximum_seconds):
    """A fresh coordinator interpreter; fixed numerical children remain separate."""
    need(type(packet) is bytes and 0 < len(packet) <= MAX_ENTRY
         and type(maximum_seconds) is int and 1 <= maximum_seconds <= 3600, "worker_child_bounds")
    parent = Path(tempfile.mkdtemp(prefix="research-lab-rust-remote-", dir="/tmp"))
    # Source and dependency locations are fixed by the installed runtime, never
    # selected by dispatch JSON. -S avoids site hooks; paths are added explicitly.
    source_root = str(Path(__file__).resolve().parent.parent)
    dependencies = sysconfig.get_path("purelib")
    need(type(dependencies) is str and Path(dependencies).is_absolute(), "worker_dependency_path")
    environment = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1", "OMP_NUM_THREADS": "2", "OPENBLAS_NUM_THREADS": "2",
                   "MKL_NUM_THREADS": "2", "CUDA_VISIBLE_DEVICES": ""}
    child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", _BOOTSTRAP,
        str(os.getpid()), source_root, dependencies],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=parent,
        env=environment, close_fds=True, start_new_session=True)
    selector = None
    output, offset = bytearray(), 0
    deadline = time.monotonic() + maximum_seconds
    try:
        selector = selectors.DefaultSelector()
        for stream, flag in ((child.stdin, selectors.EVENT_WRITE), (child.stdout, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, flag)
        while selector.get_map():
            need(time.monotonic() < deadline, "worker_child_timeout")
            for key, _ in selector.select(min(.1, max(0, deadline - time.monotonic()))):
                stream = key.fileobj
                if stream is child.stdin:
                    offset += os.write(stream.fileno(), packet[offset:offset + 65536])
                    if offset == len(packet):
                        selector.unregister(stream)
                        stream.close()
                else:
                    raw = os.read(stream.fileno(), 4097 - len(output))
                    output.extend(raw)
                    need(len(output) <= 4096, "worker_return_bounds")
                    if not raw:
                        selector.unregister(stream)
                        stream.close()
        need(child.wait(timeout=max(.001, deadline - time.monotonic())) == 0
             and time.monotonic() < deadline, "worker_child_failed")
        return bytes(output)
    finally:
        try:
            _kill(child)  # Fixed descendants have their own parent-death guard.
        finally:
            if selector is not None:
                selector.close()
            for stream in (child.stdin, child.stdout):
                if not stream.closed:
                    stream.close()


def modal_worker(payload: bytes) -> bytes:
    """Fixed bytes entrypoint. It never deploys, resumes or accepts a model.

    The coordinator's private dispatch carries one attempt-scoped capability,
    not provider credentials. Endpoint/trust/source configuration is installed.
    All failure output is bounded and omits exception frames/private context.
    """
    global _ENTRY_USED
    try:
        with _ENTRY_LOCK:
            need(not _ENTRY_USED, "worker_container_already_used")
            _ENTRY_USED = True
        enrollment, _, enrollment_sha = _installed_enrollment()
        launch = decode(payload, MAX_ENTRY)
        _launch(launch, enrollment)
        call, input_id = _modal_ids()
        selected = identity({"schema_version": 1, "profile": IDENTITY_PROFILE,
            **{k: launch[k] for k in ("authority_generation", "execution_id", "attempt_id", "worker_id")},
            "worker_instance_id": "worker-" + secrets.token_hex(16), "call_id": call, "input_id": input_id,
            "request_nonce": launch["request_nonce"]})
        packet = record({"schema_version": 1, "profile": "rust_remote_tiny_child_v1", "launch": launch,
                         "identity": selected, "enrollment_sha256": enrollment_sha})
        returned = _fresh_child(packet, maximum_seconds=enrollment["maximum_worker_seconds"])
        result = decode(returned, 4096)
        need(result.get("profile") == "rust_remote_tiny_completion_v1", "worker_terminal_reply")
        need(all(result.get(k) == v for k, v in selected.items() if k != "profile"), "worker_terminal_identity")
        need(result.get("evidence_complete") is True and all(result.get(k) is False
             for k in ("accepted", "settled", "reservation_released")), "worker_terminal_disposition")
        return returned
    except BaseException:
        return record({"schema_version": 1, "profile": "rust_remote_tiny_terminal_v1", "state": "uncertain",
                       "diagnostic_code": "worker_stopped_reconcile_original_attempt",
                       "accepted": False, "settled": False, "reservation_released": False})


def sandbox_worker(payload: bytes) -> bytes:
    """One creator-owned stdin bootstrap; never discover identity from Modal/env.

    The creator retains authenticated Sandbox/task and stdin acceptance joins.
    This worker validates their exact supplied binding with its installed fixed
    release. Possession of this capsule is not independent provider attestation.
    """
    global _ENTRY_USED
    try:
        with _ENTRY_LOCK:
            need(not _ENTRY_USED, "worker_container_already_used")
            _ENTRY_USED = True
        enrollment, _, enrollment_sha = _installed_enrollment(2)
        bootstrap = decode(payload, MAX_ENTRY)
        _fields(bootstrap, {"schema_version", "profile", "launch", "sandbox"}, "worker_bootstrap_fields")
        need(type(bootstrap["schema_version"]) is int and bootstrap["schema_version"] == 2
             and bootstrap["profile"] == "rust_remote_tiny_sandbox_bootstrap_v2", "worker_bootstrap_profile")
        launch = bootstrap["launch"]
        _launch(launch, enrollment)
        sandbox = sandbox_identity(bootstrap["sandbox"])
        selected = identity({"schema_version": 2, "profile": IDENTITY_PROFILE_V2,
            **{k: launch[k] for k in ("authority_generation", "execution_id", "attempt_id", "worker_id")},
            "worker_instance_id": "worker-" + secrets.token_hex(16), "sandbox": sandbox,
            "request_nonce": launch["request_nonce"]})
        packet = record({"schema_version": 2, "profile": "rust_remote_tiny_child_v2", "launch": launch,
                         "identity": selected, "enrollment_sha256": enrollment_sha})
        returned = _fresh_child(packet, maximum_seconds=enrollment["maximum_worker_seconds"])
        result = decode(returned, 4096)
        _reply(result, selected, "rust_remote_tiny_completion_v1", {"preparation_id", "compute_nonce",
            "result_sha256", "evidence_complete", "accepted", "settled", "reservation_released"})
        need(result["evidence_complete"] is True and all(result[k] is False
             for k in ("accepted", "settled", "reservation_released")), "worker_terminal_disposition")
        return returned
    except BaseException:
        return record({"schema_version": 2, "profile": "rust_remote_tiny_terminal_v2", "state": "uncertain",
                       "diagnostic_code": "worker_stopped_reconcile_original_attempt",
                       "accepted": False, "settled": False, "reservation_released": False})


def main():
    try:
        need(sys.argv[1:] in (["--child"], ["--sandbox"]) and sys.flags.isolated and sys.flags.no_site
             and sys.flags.dont_write_bytecode and not sys.flags.optimize, "worker_child_profile")
        _fresh()
        raw = sys.stdin.buffer.read(MAX_ENTRY + 1)
        if sys.argv[1:] == ["--sandbox"]:
            answer = sandbox_worker(raw)
            sys.stdout.buffer.write(answer)
            sys.stdout.buffer.flush()
            return 0
        packet = decode(raw, MAX_ENTRY)
        _fields(packet, {"schema_version", "profile", "launch", "identity", "enrollment_sha256"},
                "worker_child_fields")
        version = packet["schema_version"]
        need(type(version) is int and version in {1, 2}
             and packet["profile"] == f"rust_remote_tiny_child_v{version}", "worker_child_profile")
        enrollment, endpoint, enrollment_sha = _installed_enrollment() if version == 1 else _installed_enrollment(2)
        need(packet["enrollment_sha256"] == enrollment_sha, "worker_child_enrollment_changed")
        bound = _launch(packet["launch"], enrollment)
        selected = identity(packet["identity"])
        need(selected["schema_version"] == version and all(selected[k] == packet["launch"][k] for k in (
            "authority_generation", "execution_id", "attempt_id", "worker_id", "request_nonce")),
             "worker_child_identity")
        client = FixedWorkerClient(endpoint, selected, packet["launch"]["capability"])
        answer = run_fixed_worker(client, binding=bound, numerical_release=enrollment["numerical_release"],
                                  workspace=Path.cwd() / "work")
        sys.stdout.buffer.write(record(answer))
        sys.stdout.buffer.flush()
        return 0
    except BaseException:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
