"""Fixed, byte-scoped tiny worker adapter for a trusted Rust start callback.

This module owns neither execution authority nor a database.  Its caller must
already hold the consumed-start capability and the permitted input closure.
It copies the qualified source release into a new private workspace and starts
the unchanged tiny worker once.  A second fixed child checks returned checkpoint
structure; it never trains.  No arbitrary executable or environment is accepted.

Private directories and an empty credential environment are misuse boundaries,
not network or OS isolation.  A malicious same-UID process is out of scope.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import sysconfig
import time
from typing import Mapping

from .contracts import canonical_json, digest

SCHEMA_VERSION = 1
BACKEND = "tiny_revision_v1"
MAX_REQUEST_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_OUTPUTS = 20
MAX_LOG_BYTES = 1024 * 1024
SOURCE_FILES = ("__init__.py", "contracts.py", "rust_tiny_local_v1.py", "rust_tiny_bridge_v1.py",
                "backends/__init__.py", "backends/tiny_worker.py",
                "backends/tiny_revision.py", "backends/tiny_data.py",
                "backends/tiny_evaluation_check_v1.py")
ROLES = frozenset({"training_data", "evaluation_data", "parent_manifest", "parent_checkpoint", "checkpoint"})
LIMITATIONS = (
    "Trusted local-process scoping, not a network or operating-system sandbox.",
    "No provider execution, remote billing, authority, settlement, model adoption or scientific acceptance is established.",
    "Structural checkpoint checks do not prove gradient trajectory, restart equivalence or task improvement.",
    "A terminated or failed worker is an operational outcome, not a scientific negative result.",
)
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_BOOTSTRAP = """import resource,sys
sys.path.insert(0,sys.argv.pop(1))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
from research_lab.rust_tiny_local_v1 import _child_main
raise SystemExit(_child_main(sys.argv[1:]))
"""
_PARENT_DEATH_BOOTSTRAP = """import ctypes,os,sys
expected_parent=int(sys.argv.pop(1))
dependencies=sys.argv.pop(1)
if sys.platform!='linux' or expected_parent<=0 or os.getppid()!=expected_parent:
    raise SystemExit(2)
libc=ctypes.CDLL(None,use_errno=True)
prctl=libc.prctl
prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]
prctl.restype=ctypes.c_int
if prctl(1,9,0,0,0)!=0 or os.getppid()!=expected_parent:
    raise SystemExit(2)
sys.path.insert(0,dependencies)
""" + _BOOTSTRAP


class LocalTinyRefusal(ValueError):
    """A bounded diagnostic code only; never private contents or OS text."""


def _need(condition, code):
    if not condition:
        raise LocalTinyRefusal(code)


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _json(blob):
    _need(type(blob) is bytes and len(blob) <= MAX_ARTIFACT_BYTES, "json_bounds")
    def pairs(items):
        out = {}
        for key, value in items:
            _need(key not in out, "duplicate_json_field")
            out[key] = value
        return out
    def constant(_):
        raise LocalTinyRefusal("nonfinite_json")
    try:
        value = json.loads(blob, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise LocalTinyRefusal("invalid_json") from None
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        _need(count <= 100_000 and depth <= 24, "json_structure_bounds")
        if isinstance(item, float):
            _need(math.isfinite(item), "nonfinite_json")
        elif isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return value


def _fields(value, fields, code):
    _need(type(value) is dict and set(value) == set(fields), code)


def _hash(value):
    _need(type(value) is str and _HEX.fullmatch(value) is not None, "invalid_digest")


def _regular(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit,
              "file_not_bounded_regular")
        value = stream.read(limit + 1)
        _need(len(value) <= limit, "file_bounds")
        return value


def _private_directory(path, *, new):
    _need(type(path) is Path or isinstance(path, Path), "workspace_path")
    _need(path.is_absolute() and ".." not in path.parts and "." not in path.parts, "workspace_path")
    current = Path(path.anchor)
    for component in path.parts[1:-1]:
        current /= component
        info = current.lstat()
        _need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode), "workspace_parent_link")
    if new:
        path.mkdir(mode=0o700)
    info = path.lstat()
    _need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
          and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
          "workspace_not_private")


def _write_new(path, blob):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(blob)
        stream.flush()
        os.fsync(stream.fileno())


def _sync(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


@dataclass(frozen=True)
class LocalTinyRelease:
    executable: str
    python: str
    interpreter_sha256: str
    torch_version: str
    numpy_version: str
    source_sha256: tuple[tuple[str, str], ...]
    release_sha256: str


def _capture():
    _need(sys.version_info[:2] == (3, 12), "python_312_required")
    executable = Path(sys.executable).resolve(strict=True)
    interpreter = _regular(executable, 64 * 1024 * 1024)
    package = Path(__file__).resolve().parent
    sources = {}
    for name in SOURCE_FILES:
        source = package / name
        _need(source.resolve(strict=True) == source, "source_path_link")
        sources[name] = _regular(source, MAX_REQUEST_BYTES)
    metadata = dict(schema_version=1, adapter="rust_tiny_local_v1", executable=str(executable),
                    python=sys.version, interpreter_sha256=_sha(interpreter),
                    torch_version=importlib.metadata.version("torch"),
                    numpy_version=importlib.metadata.version("numpy"),
                    source_sha256={name: _sha(blob) for name, blob in sources.items()})
    release = LocalTinyRelease(executable=metadata["executable"], python=metadata["python"],
        interpreter_sha256=metadata["interpreter_sha256"], torch_version=metadata["torch_version"],
        numpy_version=metadata["numpy_version"], source_sha256=tuple(sorted(metadata["source_sha256"].items())),
        release_sha256=digest(metadata))
    return release, sources


def capture_release() -> LocalTinyRelease:
    """Explicit fixed-source/runtime inspection; no numerical import or launch."""
    try:
        return _capture()[0]
    except LocalTinyRefusal:
        raise
    except (OSError, ValueError, importlib.metadata.PackageNotFoundError):
        raise LocalTinyRefusal("release_unavailable") from None


@dataclass(frozen=True)
class OwnedArtifact:
    name: str
    sha256: str
    content: bytes
    media_type: str
    visibility: str


@dataclass(frozen=True)
class LocalTinyResult:
    schema_version: int
    outcome: str
    diagnostic_code: str | None
    request_sha256: str | None
    release_sha256: str | None
    manifest_sha256: str | None
    artifacts: tuple[OwnedArtifact, ...]
    child_started: bool
    child_reaped: bool
    checker_started: bool
    checker_reaped: bool
    structural_load_verified: bool
    elapsed_ns: int
    output_manifest_verified: bool = False
    local_cost_nano_usd: int = 0
    model_accepted: bool = False
    scientific_validity_established: bool = False
    limitations: tuple[str, ...] = LIMITATIONS


def _validate_request(raw, expected_sha, supplied):
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_REQUEST_BYTES, "request_bounds")
    _hash(expected_sha)
    _need(_sha(raw) == expected_sha, "request_identity_mismatch")
    request = _json(raw)
    _fields(request, {"schema_version", "backend", "operation", "files", "parameters"}, "request_fields")
    _need(type(request["schema_version"]) is int and request["schema_version"] == 1
          and request["backend"] == BACKEND, "request_backend_schema")
    operation, parameters = request["operation"], request["parameters"]
    _need(operation in {"initialize", "train", "fork", "evaluate"} and type(parameters) is dict,
          "request_operation")
    _need(type(request["files"]) is list and 1 <= len(request["files"]) <= 4, "request_files")
    refs = {}
    for ref in request["files"]:
        _fields(ref, {"name", "path", "sha"}, "request_file_fields")
        name = ref["name"]
        _need(type(name) is str and name in ROLES and name not in refs
              and ref["path"] == name + ".artifact", "request_file_role_path")
        _hash(ref["sha"])
        refs[name] = ref
    _need(isinstance(supplied, Mapping) and set(supplied) == set(refs), "input_closure_mismatch")
    inputs = {}
    for name in refs:
        blob = supplied[name]
        _need(type(blob) is bytes and 0 < len(blob) <= MAX_ARTIFACT_BYTES, "input_bounds")
        _need(_sha(blob) == refs[name]["sha"], "input_identity_mismatch")
        inputs[name] = blob
    _need(sum(map(len, inputs.values())) <= MAX_TOTAL_BYTES, "input_total_bounds")
    training = {"training_identity", "expected_binding", "updates"}
    if operation == "initialize":
        _need(set(refs) == {"training_data", "parent_manifest", "parent_checkpoint"}, "training_input_roles")
        fields = {"training_identity", "arm", "plan_digest", "intervention_id", "parent_model_id", "updates"}
        _need(parameters.get("arm") in {"residual", "dense"}, "unknown_arm")
    elif operation in {"train", "fork"}:
        _need(set(refs) == {"training_data", "checkpoint"}, "training_input_roles")
        fields = training | ({"plan_digest", "intervention_id", "parent_model_id", "learning_rate"} if operation == "fork" else set())
        _need(type(parameters.get("expected_binding")) is dict, "missing_checkpoint_binding")
    else:
        _need(parameters.get("evaluation_name") == "dev", "development_only_adapter")
        fields = {"evaluation_name", "evaluation_identity"}
        if set(refs) == {"evaluation_data", "training_data", "checkpoint"}:
            fields |= {"training_identity", "expected_binding"}
            _need(type(parameters.get("expected_binding")) is dict, "missing_checkpoint_binding")
        else:
            _need(set(refs) == {"evaluation_data", "parent_manifest", "parent_checkpoint"}, "evaluation_input_roles")
    _fields(parameters, fields, "request_parameter_fields")
    for name in ("training_identity", "evaluation_identity", "plan_digest"):
        if name in parameters:
            _hash(parameters[name])
    for name in ("intervention_id", "parent_model_id"):
        if name in parameters:
            _need(type(parameters[name]) is str and 0 < len(parameters[name]) <= 200, "request_lineage")
    if "updates" in parameters:
        _need(type(parameters["updates"]) is int
              and (1 if operation == "train" else 0) <= parameters["updates"] <= (8 if operation == "fork" else 4096),
              "request_update_bound")
    if operation == "fork":
        _need(type(parameters["learning_rate"]) in {int, float}
              and parameters["learning_rate"] in {0.001, 0.0005}, "request_learning_rate")
    return request, inputs


def _slot(request, name):
    if request["operation"] == "evaluate":
        _need(name in {"predictions", "evaluation"}, "unknown_output_slot")
        return (("predictions.npz", "application/x-npz", "development") if name == "predictions"
                else ("evaluation.json", "application/json", "development"))
    match = re.fullmatch(r"(checkpoint|load_receipt)_(0|[1-9][0-9]{0,3})", name)
    if match:
        boundary = int(match[2])
        _need(boundary <= 4096, "checkpoint_boundary")
        return ((f"checkpoint-{boundary:06d}.pt", "application/x-pytorch", "model") if match[1] == "checkpoint"
                else (f"load-receipt-{boundary:06d}.json", "application/json", "evidence"))
    _need(name in {"binding", "training"}, "unknown_output_slot")
    return (name + ".json", "application/json", "model" if name == "binding" else "evidence")


def _collect(request, raw, release, directory):
    _private_directory(directory, new=False)
    manifest_blob = _regular(directory / "manifest.json", MAX_REQUEST_BYTES)
    manifest_sha = _sha(manifest_blob)
    _need(_regular(directory / "manifest.sha256", 65) == (manifest_sha + "\n").encode(), "manifest_digest")
    manifest = _json(manifest_blob)
    _fields(manifest, {"schema_version", "backend", "operation", "complete", "request_sha256", "outputs",
                      "summary", "error", "worker_source_sha256", "isolation"}, "manifest_fields")
    _need(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
          and manifest["backend"] == BACKEND and manifest["operation"] == request["operation"]
          and type(manifest["complete"]) is bool and manifest["request_sha256"] == _sha(raw)
          and manifest["worker_source_sha256"] == dict(release.source_sha256)["backends/tiny_worker.py"],
          "manifest_binding")
    _need(type(manifest["outputs"]) is list and len(manifest["outputs"]) <= MAX_OUTPUTS, "output_count")
    artifacts, names, paths = [], set(), {"manifest.json", "manifest.sha256"}
    for row in manifest["outputs"]:
        _fields(row, {"name", "path", "sha256", "size_bytes", "media_type", "visibility"}, "output_fields")
        name = row["name"]
        _need(type(name) is str and name not in names, "duplicate_output_slot")
        path, media, visibility = _slot(request, name)
        _need(row["path"] == path and row["media_type"] == media and row["visibility"] == visibility
              and path not in paths, "output_classification")
        _hash(row["sha256"])
        _need(type(row["size_bytes"]) is int and 0 < row["size_bytes"] <= MAX_ARTIFACT_BYTES, "output_bounds")
        blob = _regular(directory / path, MAX_ARTIFACT_BYTES)
        _need(_sha(blob) == row["sha256"] and len(blob) == row["size_bytes"], "output_integrity")
        artifacts.append(OwnedArtifact(name, _sha(blob), blob, media, visibility))
        names.add(name); paths.add(path)
    _need(set(os.listdir(directory)) == paths, "unlisted_output_file")
    _need(sum(len(item.content) for item in artifacts) + len(manifest_blob) <= MAX_TOTAL_BYTES, "output_total_bounds")
    if manifest["complete"]:
        _need(manifest["error"] is None and type(manifest["summary"]) is dict, "successful_manifest_fields")
        if request["operation"] == "evaluate":
            _need(names == {"predictions", "evaluation"}, "evaluation_output_set")
        else:
            _need({"binding", "training"} <= names, "training_output_set")
    else:
        _need(type(manifest["error"]) is dict and type(manifest["error"].get("type")) is str, "failure_manifest_fields")
    artifacts.append(OwnedArtifact("manifest", manifest_sha, manifest_blob, "application/json", "evidence"))
    return manifest, tuple(artifacts)


def _environment(workspace, executable):
    return {"PATH": str(Path(executable).parent) + ":/usr/bin:/bin", "HOME": str(workspace / "home"),
            "TMPDIR": str(workspace / "tmp"), "LANG": "C", "LC_ALL": "C",
            "OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2", "OPENBLAS_NUM_THREADS": "2",
            "VECLIB_MAXIMUM_THREADS": "2", "NUMEXPR_NUM_THREADS": "2"}


@dataclass(frozen=True)
class _Child:
    started: bool
    reaped: bool
    timed_out: bool
    returncode: int | None


def _activity_descriptors(descriptor):
    """Validate a borrowed private descriptor; the trusted caller owns its lock.

    This does not acquire, release or assert ownership of the advisory lock.
    The bridge acquires it before calling this adapter and keeps it open. Only
    its fixed worker/checker children inherit it; no descriptor is JSON input.
    """
    if descriptor is None:
        return ()
    _need(type(descriptor) is int and descriptor >= 0, "activity_lease_descriptor")
    info = os.fstat(descriptor)
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
          and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0, "activity_lease_not_private_empty")
    return (descriptor,)


def _check_start_deadline(deadline):
    """Trusted same-host start boundary; no receipt-time lease renewal."""
    if deadline is None:
        return
    _need(type(deadline) is int and 0 < deadline < 2**63, "start_deadline_invalid")
    _need(time.monotonic_ns() < deadline, "start_deadline_expired")


def _launch(release, workspace, mode, timeout, *, _activity_lease_fd=None,
            _start_deadline_monotonic_ns=None, _parent_death_guard=False):
    _need(type(_parent_death_guard) is bool, "parent_death_guard_invalid")
    _need(not _parent_death_guard or sys.platform == "linux", "parent_death_guard_requires_linux")
    _need(_start_deadline_monotonic_ns is None or mode == "worker", "checker_start_deadline")
    _check_start_deadline(_start_deadline_monotonic_ns)
    inherited = _activity_descriptors(_activity_lease_fd)
    argv = [release.executable, "-I", "-B", "-c", _BOOTSTRAP, str(workspace / "source"),
            mode, str(workspace / "inputs" / "request.json"), str(workspace / "output")]
    if _parent_death_guard:
        dependencies = sysconfig.get_path("purelib")
        _need(type(dependencies) is str and Path(dependencies).is_absolute(), "parent_death_dependency_path")
        argv = [release.executable, "-I", "-S", "-B", "-c", _PARENT_DEATH_BOOTSTRAP,
                str(os.getpid()), dependencies, str(workspace / "source"), mode,
                str(workspace / "inputs" / "request.json"), str(workspace / "output")]
    if _start_deadline_monotonic_ns is not None:
        argv.append(str(_start_deadline_monotonic_ns))
    stdout_path, stderr_path = workspace / (mode + ".stdout"), workspace / (mode + ".stderr")
    stdout_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    stderr_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(stdout_fd, "wb") as stdout, os.fdopen(stderr_fd, "wb") as stderr:
        environment = _environment(workspace, release.executable)
        _check_start_deadline(_start_deadline_monotonic_ns)
        try:
            child = subprocess.Popen(argv, cwd=workspace / "source", env=environment,
                                     stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     close_fds=True, pass_fds=inherited, start_new_session=True)
        except OSError:
            return _Child(False, False, False, None)
        try:
            child.wait(timeout=max(0.001, timeout))
            return _Child(True, True, False, child.returncode)
        except OSError:
            return _Child(True, False, False, None)
        except subprocess.TimeoutExpired:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(child.pid, sig)
                except ProcessLookupError:
                    pass
                except OSError:
                    return _Child(True, False, True, None)
                try:
                    child.wait(timeout=2)
                    return _Child(True, True, True, child.returncode)
                except subprocess.TimeoutExpired:
                    pass
                except OSError:
                    return _Child(True, False, True, None)
            return _Child(True, False, True, None)


def _partial_diagnostics(workspace, request):
    """Retain bounded known partial files as private diagnostics, never models.

    This is not a completion manifest or a full-output acceptance claim. Unknown,
    unfinished, linked or oversized files stay in the attempt workspace.
    """
    candidates = [("worker.stdout", "worker_stdout"), ("worker.stderr", "worker_stderr")]
    output = workspace / "output"
    if output.exists() and not output.is_symlink():
        _private_directory(output, new=False)
        for path in sorted(os.listdir(output)):
            if path in {"binding.json", "training.json", "evaluation.json", "predictions.npz"}:
                name = path.split(".", 1)[0]
            else:
                match = re.fullmatch(r"(checkpoint|load-receipt)-([0-9]{6})\.(pt|json)", path)
                if match is None:
                    continue
                prefix = "checkpoint" if match[1] == "checkpoint" else "load_receipt"
                name = f"{prefix}_{int(match[2])}"
            try:
                expected, _, _ = _slot(request, name)
                if expected == path:
                    candidates.append(("output/" + path, name))
            except LocalTinyRefusal:
                continue
    _need(len(candidates) <= MAX_OUTPUTS + 2, "partial_output_count_exceeded")
    retained, total = [], 0
    for relative, name in candidates:
        try:
            blob = _regular(workspace / relative, MAX_LOG_BYTES if relative.startswith("worker.") else MAX_ARTIFACT_BYTES)
        except (OSError, LocalTinyRefusal):
            continue
        _need(total + len(blob) <= MAX_TOTAL_BYTES, "partial_output_total_exceeded")
        total += len(blob)
        retained.append(OwnedArtifact("diagnostic_" + name, _sha(blob), blob,
                                      "application/octet-stream", "private_continuation"))
    return tuple(retained)


def _checker_receipt(request, *, request_sha256, manifest_sha256, input_sha256, output_sha256):
    """Exact expected receipt shape, not a standalone verification capability.

    The fixed child emits this only after _numerical_check returns. Development
    metric verification is a new explicit profile; historical structural-profile
    evaluation receipts are never reinterpreted or upgraded by this helper.
    """
    evaluation = request["operation"] == "evaluate"
    receipt = {
        "schema_version": 2 if evaluation else 1,
        "kind": "tiny_local_development_metrics_v2" if evaluation else "tiny_local_structure_v1",
        "request_sha256": request_sha256, "manifest_sha256": manifest_sha256,
        "input_sha256": dict(input_sha256), "output_sha256": dict(output_sha256),
        "structural_load_verified": not evaluation, "evaluation_binding_verified": evaluation,
        "model_accepted": False, "scientific_validity_established": False,
    }
    if evaluation:
        receipt["metrics_consistency_verified"] = True
    return receipt


def _verify_checker_receipt(checked, expected):
    # Python equality equates True and 1. Receipts have no scientific floats;
    # exact canonical JSON also preserves boolean/integer/schema distinctions.
    _need(type(checked) is dict and canonical_json(checked) == canonical_json(expected),
          "checker_binding_mismatch")


def run_local_tiny(request_bytes: bytes, *, expected_request_sha256: str,
                   input_blobs: Mapping[str, bytes], workspace: Path,
                   release: LocalTinyRelease, timeout_seconds: int = 60,
                   _activity_lease_fd: int | None = None,
                   _start_deadline_monotonic_ns: int | None = None,
                   _parent_death_guard: bool = False) -> LocalTinyResult:
    """One fixed local worker attempt.  Call only inside the Rust start permit.

    Reusing any workspace refuses; no cleanup, recovery or implicit retry occurs.
    The output remains a candidate bundle for Rust custody and collection.
    A trusted caller may lend its already locked activity descriptor. This
    adapter never unlocks or closes it; both fixed children inherit a reference.
    A remote trusted caller may supply its already-anchored, same-host monotonic
    start deadline. Only the producer receives it; preparation never renews it.
    The remote fixed process family may require Linux parent-death termination
    for its producer/checker. This opt-in does not alter legacy local survival.
    """
    started = time.monotonic_ns()
    request_sha = _sha(request_bytes) if type(request_bytes) is bytes else None
    release_sha = release.release_sha256 if type(release) is LocalTinyRelease else None
    producer = checker = _Child(False, False, False, None)
    owned = ()
    manifest_sha = None
    def result(outcome, code=None, structural=False):
        return LocalTinyResult(1, outcome, code, request_sha, release_sha, manifest_sha, owned,
            producer.started, producer.reaped, checker.started, checker.reaped, structural,
            time.monotonic_ns() - started, output_manifest_verified=manifest_sha is not None)
    try:
        _need(type(_parent_death_guard) is bool, "parent_death_guard_invalid")
        _need(not _parent_death_guard or sys.platform == "linux", "parent_death_guard_requires_linux")
        _check_start_deadline(_start_deadline_monotonic_ns)
        _need(type(timeout_seconds) is int and 1 <= timeout_seconds <= 3600, "timeout_bound")
        _need(type(release) is LocalTinyRelease, "release_type")
        _activity_descriptors(_activity_lease_fd)
        request, inputs = _validate_request(request_bytes, expected_request_sha256, input_blobs)
        current, sources = _capture()
        _need(current == release, "release_changed")
        _private_directory(workspace, new=True)
        for name in ("home", "tmp", "inputs", "source"):
            _private_directory(workspace / name, new=True)
        _private_directory(workspace / "source" / "research_lab", new=True)
        _private_directory(workspace / "source" / "research_lab" / "backends", new=True)
        for name, blob in sources.items():
            _write_new(workspace / "source" / "research_lab" / name, blob)
        _write_new(workspace / "inputs" / "request.json", request_bytes)
        for name, blob in inputs.items():
            _write_new(workspace / "inputs" / (name + ".artifact"), blob)
        _sync(workspace / "inputs"); _sync(workspace); _sync(workspace.parent)
        deadline = time.monotonic() + timeout_seconds
        start_options = ({"_start_deadline_monotonic_ns": _start_deadline_monotonic_ns}
                         if _start_deadline_monotonic_ns is not None else {})
        if _parent_death_guard:
            start_options["_parent_death_guard"] = True
        producer = _launch(release, workspace, "worker", timeout_seconds,
                           _activity_lease_fd=_activity_lease_fd, **start_options)
        if not producer.started:
            return result("refused", "worker_not_started")
        if not producer.reaped:
            return result("uncertain", "worker_not_reaped")
        if producer.timed_out:
            owned = _partial_diagnostics(workspace, request)
            return result("failed", "worker_timeout_reaped")
        _regular(workspace / "worker.stdout", MAX_LOG_BYTES)
        _regular(workspace / "worker.stderr", MAX_LOG_BYTES)
        if not (workspace / "output" / "manifest.json").exists():
            owned = _partial_diagnostics(workspace, request)
            return result("failed", "worker_terminal_without_manifest")
        manifest, owned = _collect(request, request_bytes, release, workspace / "output")
        manifest_sha = owned[-1].sha256
        if not manifest["complete"]:
            return result("failed", "worker_reported_failure")
        _need(producer.returncode == 0, "worker_exit_manifest_disagree")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return result("failed", "checker_time_budget_exhausted")
        checker_options = {"_parent_death_guard": True} if _parent_death_guard else {}
        checker = _launch(release, workspace, "check", remaining,
                          _activity_lease_fd=_activity_lease_fd, **checker_options)
        if not checker.started:
            return result("failed", "checker_not_started")
        if not checker.reaped:
            return result("uncertain", "checker_not_reaped")
        if checker.timed_out:
            return result("failed", "checker_timeout_reaped")
        check_raw = _regular(workspace / "check.stdout", MAX_LOG_BYTES)
        _regular(workspace / "check.stderr", MAX_LOG_BYTES)
        _need(checker.returncode == 0, "checker_rejected_output")
        checked = _json(check_raw)
        expected = _checker_receipt(request, request_sha256=request_sha, manifest_sha256=manifest_sha,
            input_sha256={key:_sha(blob) for key,blob in sorted(inputs.items())},
            output_sha256={item.name:item.sha256 for item in owned if item.name != "manifest"})
        _verify_checker_receipt(checked, expected)
        owned += (OwnedArtifact("local_checker", _sha(check_raw), check_raw, "application/json", "evidence"),)
        return result("completed", structural=checked["structural_load_verified"])
    except LocalTinyRefusal as exc:
        return result("failed" if producer.reaped else "uncertain" if producer.started else "refused", str(exc))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, importlib.metadata.PackageNotFoundError):
        return result("failed" if producer.reaped else "uncertain" if producer.started else "refused", "local_adapter_refused")


def _numerical_check(request, inputs, manifest, outputs):
    """Fixed checker child only; actual tensor restore, never an optimizer step."""
    import torch
    from .backends import tiny_revision as tiny, tiny_worker as worker
    from .backends.tiny_data import decode_split
    torch.set_num_threads(tiny.THREADS)
    torch.use_deterministic_algorithms(False)
    parameters = request["parameters"]
    training = (decode_split(inputs["training_data"], name="train", expected_identity=parameters["training_identity"])
                if "training_data" in inputs else None)
    source = (tiny.restore(inputs["checkpoint"], expected_sha256=_sha(inputs["checkpoint"]),
                           expected_binding=parameters["expected_binding"], training_split=training)
              if "checkpoint" in inputs else worker._parent(inputs))
    if request["operation"] == "evaluate":
        from .backends.tiny_evaluation_check_v1 import verify_development_evaluation
        evaluation = _json(outputs["evaluation"])
        summary = manifest["summary"]
        model_digest = tiny.tensor_identity(source.model.state_dict()) if hasattr(source, "model") else source.tensor_digest
        verify_development_evaluation(
            request, evaluation, summary, inputs["evaluation_data"], outputs["predictions"],
            model_tensor_digest=model_digest,
        )
        return
    binding, report, summary = _json(outputs["binding"]), _json(outputs["training"]), manifest["summary"]
    operation = request["operation"]
    source_state = source.model.state_dict() if hasattr(source, "model") else source.state_dict
    parent_tensor = tiny.tensor_identity(source_state)
    if operation == "train":
        _need(binding == source.binding == parameters["expected_binding"], "continuation_binding")
        start, cursor = source.completed_updates, source.sampler_cursor
    elif operation == "fork":
        _need(source.completed_updates == 2048 and source.binding["optimizer_policy"] == "continue", "fork_boundary")
        _need(all(parameters[key] != source.binding[key] for key in ("plan_digest", "intervention_id", "parent_model_id")), "fork_lineage")
        expected = {**source.binding, "plan_digest":parameters["plan_digest"], "intervention_id":parameters["intervention_id"],
                    "parent_model_id":parameters["parent_model_id"], "parent_checkpoint_sha256":_sha(inputs["checkpoint"]),
                    "parent_tensor_digest":parent_tensor,"optimizer_policy":"reset_for_new_intervention",
                    "learning_rate":parameters["learning_rate"],"max_updates":8,
                    "sampler_start_cursor":source.sampler_cursor,"parent_completed_updates":2048}
        _need(binding == expected, "fork_binding")
        start, cursor = 0, source.sampler_cursor
    else:
        expected = {"backend":BACKEND,"schema_version":1,"arm":parameters["arm"],"plan_digest":parameters["plan_digest"],
                    "intervention_id":parameters["intervention_id"],"parent_model_id":parameters["parent_model_id"],
                    "training_data_digest":parameters["training_identity"],"parent_checkpoint_sha256":_sha(inputs["parent_checkpoint"]),
                    "parent_manifest_sha256":_sha(inputs["parent_manifest"]),"parent_tensor_digest":parent_tensor,
                    "optimizer_policy":"continue","learning_rate":.001,"max_updates":4096,"sampler_start_cursor":0}
        _need(all(binding.get(key) == value for key,value in expected.items()), "initialization_binding")
        start = cursor = 0
    final = start + parameters["updates"]
    _need(final <= binding["max_updates"] and summary["completed_updates"] == report["completed_updates"] == final
          and summary["updates_in_request"] == report["updates_in_request"] == parameters["updates"]
          and summary["sampler_cursor"] == report["sampler_cursor"] == cursor + parameters["updates"] * 64,
          "training_boundary")
    _need(type(report["losses"]) is list and len(report["losses"]) == parameters["updates"], "training_loss_count")
    _need(summary["binding_digest"] == digest(binding) and summary["runtime_digest"] == binding["runtime_digest"]
          and summary["optimizer_policy"] == binding["optimizer_policy"]
          and summary["checkpoint_name"] == f"checkpoint_{final}", "training_summary_binding")
    boundaries = {final} | ({0} if operation in {"initialize", "fork"} else set())
    if binding["optimizer_policy"] == "continue":
        boundaries |= {boundary for boundary in (2048, 4096) if start < boundary <= final}
    expected_slots = {"binding", "training"} | {f"{prefix}_{boundary}" for prefix in ("checkpoint", "load_receipt") for boundary in boundaries}
    _need(set(outputs) == expected_slots, "checkpoint_output_closure")
    for boundary in sorted(boundaries):
        blob = outputs[f"checkpoint_{boundary}"]
        worker._check_archive(blob)
        restored = tiny.restore(blob, expected_sha256=_sha(blob), expected_binding=binding, training_split=training)
        _need(restored.completed_updates == boundary and restored.sampler_cursor == binding["sampler_start_cursor"] + boundary * 64,
              "checkpoint_boundary")
        for name, value in source_state.items():
            if name.startswith(("encoder.", "reader.")):
                _need(torch.equal(value, restored.model.state_dict()[name]), "frozen_tensors_changed")
        receipt = _json(outputs[f"load_receipt_{boundary}"])
        expected = {"schema_version":1,"verified":True,"backend":BACKEND,
                    "tensor_digest":tiny.tensor_identity(restored.model.state_dict()),
                    "runtime_digest":binding["runtime_digest"],"payload_sha256":_sha(blob)}
        _need(receipt == expected, "checkpoint_receipt")
        if boundary == final:
            _need(receipt["tensor_digest"] == summary["model_tensor_digest"]
                  and restored.batch_chain_digest == report["batch_chain_digest"], "final_checkpoint_binding")
        if boundary == 0 and operation == "fork":
            _need(tiny.tensor_identity(restored.model.state_dict()) == parent_tensor
                  and torch.equal(restored.sampler.get_state(), source.sampler.get_state())
                  and restored.batch_chain_digest == source.batch_chain_digest, "fork_initial_state")


def _child_main(argv):
    if len(argv) not in {3, 4} or argv[0] not in {"worker", "check"}:
        return 2
    mode, request_path, output_path = argv[0], Path(argv[1]), Path(argv[2])
    start_deadline = None
    if len(argv) == 4:
        try:
            _need(mode == "worker", "checker_start_deadline")
            start_deadline = int(argv[3])
            _need(str(start_deadline) == argv[3], "start_deadline_invalid")
            _check_start_deadline(start_deadline)
        except (LocalTinyRefusal, TypeError, ValueError, OverflowError):
            return 2
    from .backends import tiny_worker as worker
    if mode == "worker":
        try:
            _check_start_deadline(start_deadline)
        except LocalTinyRefusal:
            return 2
        return worker.main(["--request", str(request_path), "--output", str(output_path)])
    try:
        raw = _regular(request_path, MAX_REQUEST_BYTES)
        request = _json(raw)
        refs = worker._validate_envelope(request)
        inputs = worker._load_inputs(request_path.parent, refs)
        # Capture the current child release, with the immutable copied source
        # capsule. Parent binds this check to its retained source hashes.
        child_release, _ = _capture()
        manifest, artifacts = _collect(request, raw, child_release, output_path)
        _need(manifest["complete"], "checker_requires_complete_manifest")
        outputs = {item.name:item.content for item in artifacts if item.name != "manifest"}
        _numerical_check(request, inputs, manifest, outputs)
        report = _checker_receipt(request, request_sha256=_sha(raw), manifest_sha256=_sha(artifacts[-1].content),
            input_sha256={key:_sha(blob) for key,blob in sorted(inputs.items())},
            output_sha256={item.name:item.sha256 for item in artifacts if item.name != "manifest"})
        print(canonical_json(report).decode())
        return 0
    except Exception:
        print('{"schema_version":1,"diagnostic_code":"local_checker_refused"}')
        return 1
