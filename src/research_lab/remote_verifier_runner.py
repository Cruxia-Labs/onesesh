"""Fixed host-side container runner for private structural verification.

No constructor starts a process. A trusted operator installs the immutable
profile; it is not evidence of an available image or qualified OS confinement.
This component requires a privileged Linux host and a local Docker socket. It
must NOT be enabled by mounting that socket into the public coordinator. The
authenticated coordinator/broker handoff is a separate deployment obligation.
Containers and private invocation evidence are retained, including failures.
There is no pull, build, automatic retry, removal, scientific or send authority.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import time
import uuid

from .contracts import ContractError, canonical_json, digest
from .learning_catalog import TinyRevisionPolicy
from .remote_completion_v2 import _json, _output_json, validate_sidecars
from .remote_tiny_verification import RemoteTinyVerifier, _snapshot, FALSE_FLAGS

REFUSAL = "Remote verifier runner refused; inspect private invocation evidence; no automatic retry"
DOCKER = "/usr/bin/docker"
SOCKET = "/run/docker.sock"
PYTHON = "/opt/venv/bin/python"
WORKER = "research_lab.backends.remote_verify_worker"
NEW_SOURCES = ("remote_verifier_runner.py", "backends/remote_verify_worker.py", "remote_constrained_runner.py")
STDOUT_LIMIT = 1024 * 1024
STDERR_LIMIT = 64 * 1024
MAX_CAPSULE = 260 * 1024 * 1024
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
CHILD_ENV = {"OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2", "OPENBLAS_NUM_THREADS": "2",
             "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "TMPDIR": "/tmp"}
IMAGE_ENV = {"PATH", "LANG", "GPG_KEY", "PYTHON_VERSION", "PYTHON_SHA256", "PYTHON_PIP_VERSION",
             "PYTHON_SETUPTOOLS_VERSION", "PYTHON_GET_PIP_URL", "PYTHON_GET_PIP_SHA256",
             "PIP_DISABLE_PIP_VERSION_CHECK", "AWS_EC2_METADATA_DISABLED", *CHILD_ENV}
LIMITATIONS = ["Caller-supplied effect and parent authority must be independently guarded by the catalog.",
    "Structural loading does not verify actual gradient steps, loss history, initialization trajectory or sampler replay.",
    "Producer runtime is preserved; inspection does not authorize continuation or cross-runtime equivalence.",
    "No evaluation, scientific improvement, OS isolation, billing or settlement is established."]


def _need(value):
    if not value:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _hex(value):
    _need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _keys(value, keys):
    _need(type(value) is dict and set(value) == set(keys))


def _path(value):
    _need(type(value) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{1,500}", value) is not None)
    path = Path(value)
    _need(str(path) == value and not {".", ".."}.intersection(path.parts))
    return path


def _profile(value):
    # Canonical strict bounded copy, including duplicate/nonfinite/Unicode checks.
    value = _json(canonical_json(value))
    _keys(value, {"schema_version", "kind", "policy", "source_sha256", "verifier_environment",
                 "expected_verifier_runtime_digest", "image_id", "docker_cli_sha256", "capsule_root", "limits"})
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["kind"] == "remote-verifier-runner/v1")
    _need(type(value["image_id"]) is str and re.fullmatch("sha256:[0-9a-f]{64}", value["image_id"]) is not None)
    for name in ("docker_cli_sha256", "expected_verifier_runtime_digest"):
        _hex(value[name])
    _path(value["capsule_root"])
    _keys(value["limits"], {"memory_bytes", "wall_seconds"})
    for name, low, high in (("memory_bytes", 512 * 1024**2, 4 * 1024**3), ("wall_seconds", 1, 1800)):
        _need(type(value["limits"][name]) is int and low <= value["limits"][name] <= high)
    _keys(value["policy"], {"worker_source_sha256", "source_sha256", "runtime_environment", "expected_runtime_digest"})
    policy = TinyRevisionPolicy(**value["policy"])
    sources = value["source_sha256"]
    _need(type(sources) is dict and set(NEW_SOURCES) <= set(sources) and len(sources) <= 100)
    for name, sha in sources.items():
        _need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_/]+\.py", name) is not None and ".." not in name)
        _hex(sha)
    RemoteTinyVerifier(policy=policy, source_sha256={k: v for k, v in sources.items() if k not in NEW_SOURCES},
        verifier_environment=value["verifier_environment"], expected_verifier_runtime_digest=value["expected_verifier_runtime_digest"])
    return value


def _parents(path):
    for item in (path, *path.parents):
        _need(not stat.S_ISLNK(item.lstat().st_mode))


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(path, maximum, *, uid=None, mode=None):
    _parents(path)
    before = path.lstat()
    _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum)
    if uid is not None:
        _need(before.st_uid == uid and before.st_gid == uid)
    if mode is not None:
        _need(stat.S_IMODE(before.st_mode) == mode)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        _need(_signature(before) == _signature(os.fstat(stream.fileno())))
        data = stream.read(maximum + 1)
        _need(len(data) == before.st_size and _signature(before) == _signature(os.fstat(stream.fileno())))
    _need(_signature(before) == _signature(path.lstat()))
    return data


def _write(path, blob, *, child=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(blob)
        stream.flush()
        os.fsync(stream.fileno())
        if child:
            os.fchown(stream.fileno(), 10001, 10001)
            os.fchmod(stream.fileno(), 0o400)


def _capsule(path, profile, snapshot, snapshot_sha, checkpoint):
    """Only this new directory is exposed. Parent evidence/CLI config are not."""
    path.mkdir(mode=0o700)
    metadata = {k: v for k, v in snapshot.items() if k not in {"request_blob", "manifest_blob", "input_blobs", "output_blobs"}}
    files, total = {}, 0
    blobs = {"request_blob": snapshot["request_blob"], "manifest_blob": snapshot["manifest_blob"]}
    for group in ("input_blobs", "output_blobs"):
        for name, blob in snapshot[group].items():
            blobs[group + "/" + name] = blob
    for index, (name, blob) in enumerate(sorted(blobs.items())):
        filename = f"blob-{index:02d}"
        total += len(blob)
        _need(total <= MAX_CAPSULE)
        _write(path / filename, blob, child=True)
        files[name] = dict(path=filename, sha256=_sha(blob), size_bytes=len(blob))
    document = dict(schema_version=1, kind="remote-verifier-capsule/v1", profile=profile, snapshot=metadata,
                    snapshot_sha256=snapshot_sha, checkpoint_name=checkpoint, files=files)
    raw = canonical_json(document)
    _json(raw)
    _write(path / "capsule.json", raw, child=True)
    os.chown(path, 10001, 10001)
    os.chmod(path, 0o500)
    return _sha(raw)


def _load_capsule(path):
    _parents(path)
    info = path.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 10001 and stat.S_IMODE(info.st_mode) == 0o500)
    raw = _read(path / "capsule.json", STDOUT_LIMIT, uid=10001, mode=0o400)
    doc = _json(raw)
    _keys(doc, {"schema_version", "kind", "profile", "snapshot", "snapshot_sha256", "checkpoint_name", "files"})
    _need(type(doc["schema_version"]) is int and doc["schema_version"] == 1 and doc["kind"] == "remote-verifier-capsule/v1")
    profile = _profile(doc["profile"])
    _need(profile["source_sha256"] == RemoteVerifierRunner.source_fingerprints())
    _hex(doc["snapshot_sha256"])
    _checkpoint(doc["checkpoint_name"])
    files = doc["files"]
    _need(type(files) is dict and 4 <= len(files) <= 26)
    names, total, blobs = {"capsule.json"}, 0, {}
    for index, (name, row) in enumerate(sorted(files.items())):
        _keys(row, {"path", "sha256", "size_bytes"})
        filename = f"blob-{index:02d}"
        _need(row["path"] == filename and type(row["size_bytes"]) is int and 0 < row["size_bytes"] <= 32 * 1024**2)
        _hex(row["sha256"])
        _need(name in {"request_blob", "manifest_blob"} or re.fullmatch(r"(input_blobs|output_blobs)/[A-Za-z0-9_]{1,100}", name) is not None)
        total += row["size_bytes"]
        _need(total <= MAX_CAPSULE)
        blob = _read(path / filename, row["size_bytes"], uid=10001, mode=0o400)
        _need(_sha(blob) == row["sha256"])
        blobs[name] = blob
        names.add(filename)
    _need(set(os.listdir(path)) == names)
    snapshot = dict(doc["snapshot"], input_blobs={}, output_blobs={})
    for name, blob in blobs.items():
        if "/" in name:
            group, key = name.split("/")
            snapshot[group][key] = blob
        else:
            snapshot[name] = blob
    copied, actual = _snapshot(snapshot)
    _need(actual == doc["snapshot_sha256"] and _read(path / "capsule.json", STDOUT_LIMIT, uid=10001, mode=0o400) == raw)
    return profile, copied, actual, doc["checkpoint_name"]


def _checkpoint(name):
    _need(type(name) is str and re.fullmatch(r"checkpoint_(0|[1-9][0-9]{0,3})", name) is not None)


def _report(blob, profile, snapshot, snapshot_sha, selected):
    report = _json(blob)
    fields = {"schema_version", "kind", "structural_load_verified", "snapshot_sha256", "effect", "parent_model_id",
              "parent_payload_sha256", "parent_tensor_digest", "selected_checkpoint", "checkpoints", "producer_runtime_digest",
              "verifier_runtime_digest", "verifier_runtime", "source_sha256", "policy_sha256", "same_runtime_observed",
              "limitations", "verification_id", *FALSE_FLAGS}
    _keys(report, fields)
    _need(type(report["schema_version"]) is int and report["schema_version"] == 1
          and report["kind"] == "structural_load_v1" and report["structural_load_verified"] is True)
    _need(all(report[k] is False for k in FALSE_FLAGS) and report["limitations"] == LIMITATIONS)
    _need(report["verification_id"] == "rtv_" + digest({k: v for k, v in report.items() if k != "verification_id"}))
    _need(report["snapshot_sha256"] == snapshot_sha and report["effect"] == snapshot["effect"]
          and report["selected_checkpoint"] == selected and report["parent_model_id"] == snapshot["parent_model"]["id"]
          and report["parent_payload_sha256"] == snapshot["parent_model"]["payload"]["sha256"]
          and report["parent_tensor_digest"] == snapshot["parent_model"]["tensor_digest"])
    _need(report["source_sha256"] == {k: v for k, v in profile["source_sha256"].items() if k not in NEW_SOURCES}
          and report["policy_sha256"] == digest(profile["policy"])
          and report["verifier_runtime_digest"] == profile["expected_verifier_runtime_digest"] == digest(report["verifier_runtime"]))
    binding = _output_json(snapshot["output_blobs"]["binding"])
    _need(report["producer_runtime_digest"] == binding["runtime_digest"]
          and report["same_runtime_observed"] is (binding["runtime_digest"] == profile["expected_verifier_runtime_digest"]))
    parsed = validate_sidecars(request=snapshot["remote_request"], release=snapshot["release"], receipt=snapshot["receipt"],
        output_blobs=snapshot["output_blobs"], request_blob=snapshot["request_blob"], manifest_blob=snapshot["manifest_blob"])
    boundaries = TinyRevisionPolicy(**profile["policy"]).validate(parsed["worker_request"], binding,
        snapshot["parent_model"], snapshot["parent_binding"], parsed["manifest"])
    _keys(report["checkpoints"], {f"checkpoint_{point}" for point in boundaries})
    _need(selected in report["checkpoints"])
    facts_fields = {"payload_sha256", "tensor_digest", "binding_digest", "completed_updates", "sampler_cursor",
        "layout_digest", "frozen_representation_digest", "batch_chain_digest", "initialization_rng_sha256", "sampler_rng_sha256",
        "optimizer_structure_verified", "rng_schema_verified", "sampler_metadata_verified", "selected_parent_frozen_tensors_equal"}
    for name, facts in report["checkpoints"].items():
        _keys(facts, facts_fields)
        for key in facts_fields - {"completed_updates", "sampler_cursor"} - {k for k in facts_fields if k.endswith("verified") or k.endswith("equal")}:
            _hex(facts[key])
        _need(type(facts["completed_updates"]) is int and facts["completed_updates"] == int(name.split("_")[1])
              and type(facts["sampler_cursor"]) is int and facts["sampler_cursor"] == binding["sampler_start_cursor"] + facts["completed_updates"] * 64)
        _need(facts["payload_sha256"] == _sha(snapshot["output_blobs"][name]) and facts["binding_digest"] == digest(binding)
              and facts["layout_digest"] == binding["layout_digest"]
              and facts["frozen_representation_digest"] == binding["frozen_representation_digest"]
              and facts["tensor_digest"] == _output_json(snapshot["output_blobs"]["load_receipt_" + name.split("_")[1]])["tensor_digest"])
        _need(all(facts[k] is True for k in facts_fields if k.endswith("verified") or k.endswith("equal")))
    return report


def _execute(argv, *, timeout):
    """Bounded streaming pipes, never a shell; no inherited credentials or stdin."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=ENVIRONMENT, close_fds=True, start_new_session=True)
    output = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for key in output:
                pipe = getattr(process, key)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, key)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                _need(remaining > 0)
                for selected, _ in selector.select(min(remaining, .1)):
                    blob = os.read(selected.fd, 65536)
                    if not blob:
                        selector.unregister(selected.fileobj)
                        continue
                    key = selected.data
                    output[key].extend(blob)
                    _need(len(output[key]) <= (STDOUT_LIMIT if key == "stdout" else STDERR_LIMIT))
            code = process.wait(timeout=max(.01, deadline - time.monotonic()))
            return code, bytes(output["stdout"]), bytes(output["stderr"])
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


def _docker(config, args, *, timeout=15):
    return _execute([DOCKER, "--host", "unix://" + SOCKET, "--config", str(config), *args], timeout=timeout)


def _inspect(config, kind, identifier):
    code, blob, _ = _docker(config, [kind, "inspect", identifier])
    _need(code == 0 and len(blob) <= STDOUT_LIMIT)
    # Docker output is not canonical. Still reject duplicate/nonfinite JSON.
    def pairs(rows):
        value = {}
        for key, item in rows:
            _need(key not in value)
            value[key] = item
        return value
    rows = json.loads(blob, object_pairs_hook=pairs, parse_constant=lambda _: _need(False))
    _need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict)
    return rows[0]


def _env(rows):
    _need(type(rows) is list and len(rows) <= 24)
    result = {}
    for row in rows:
        _need(type(row) is str and "=" in row and len(row) <= 2000 and not any(ord(c) < 32 for c in row))
        key, value = row.split("=", 1)
        _need(key in IMAGE_ENV and key not in result)
        result[key] = value
    return result


def _image(row, profile):
    _need(row["Id"] == profile["image_id"] and row["Os"] == "linux" and row["Architecture"] == "amd64")
    config = row["Config"]
    _need(not config.get("Volumes") and not config.get("OnBuild") and not config.get("Healthcheck"))
    _env(config.get("Env", []))


def _created(row, profile, capsule, name, nonce, image_env):
    from .remote_constrained_runner import created
    return created("structural_v1", row, profile, capsule, name, nonce, image_env)

def _host(profile):
    _need(os.geteuid() == 0 and os.uname().sysname == "Linux")
    root = _path(profile["capsule_root"])
    _parents(root)
    info = root.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
    binary = Path(DOCKER)
    _need(_sha(_read(binary, 128 * 1024**2, uid=0)) == profile["docker_cli_sha256"])
    _need(binary.stat().st_mode & 0o022 == 0 and binary.stat().st_mode & 0o111)
    _parents(Path(SOCKET))
    info = Path(SOCKET).lstat()
    _need(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o002 == 0)
    return root


def _private_directory(path):
    _parents(path)
    info = path.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
    return _signature(info)


def _retained_success(attempt, profile, snapshot, identity, selected, invocation_key):
    from .remote_constrained_runner import retained_success
    return retained_success("structural_v1", attempt, profile, snapshot, identity, selected, invocation_key)


class RemoteVerifierRunner:
    """Closed trusted host adapter, not a caller-provided numerical capability."""
    __slots__ = ("_profile_blob",)

    def __setattr__(self, name, value):
        raise AttributeError("Remote verifier runner is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote verifier runner is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote verifier runner cannot be subclassed")

    @_safe
    def __init__(self, *, profile):
        _need(type(self) is RemoteVerifierRunner)
        object.__setattr__(self, "_profile_blob", canonical_json(_profile(profile)))

    @_safe
    def profile(self):
        _need(type(self) is RemoteVerifierRunner)
        return _profile(_json(self._profile_blob))

    @staticmethod
    @_safe
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return dict(sorted({**RemoteTinyVerifier.source_fingerprints(),
                            **{name: _sha(_read(root / name, 1024 * 1024)) for name in NEW_SOURCES}}.items()))

    @_safe
    def verify_checkpoint(self, snapshot, *, expected_snapshot_sha256, checkpoint_name):
        from .remote_constrained_runner import run
        return run("structural_v1", self, snapshot, expected_snapshot_sha256=expected_snapshot_sha256,
                   checkpoint_name=checkpoint_name)
