"""Fixed private evaluation child on the shared constrained host lifecycle.

Construction and profile validation are inert. Only verify can start a child.
Reports remain private and do not confer effect/model/data authority, evaluation
transport access, confirmation release or settlement. A trusted host installation
and broker are required; this module is not deployment qualification.
"""
from __future__ import annotations

from functools import wraps
import json
import math
import os
from pathlib import Path
import re
import stat

from .contracts import ContractError, canonical_json, digest
from .remote_evaluation_verification import (BLOB_FIELDS, FALSE_FLAGS, MAX_ARRAY_BYTES,
    MAX_JSON_BYTES, RemoteEvaluationVerifier, SOURCE_FILES, SPLITS, _json, _sidecars, _snapshot)
from . import remote_verifier_runner as infrastructure

REFUSAL = "Remote evaluation runner refused; inspect private invocation evidence; no automatic retry"
WORKER = "research_lab.backends.remote_evaluation_worker"
NEW_SOURCES = ("remote_evaluation_runner.py", "backends/remote_evaluation_worker.py")
MAX_CAPSULE = 2 * MAX_ARRAY_BYTES + 3 * MAX_JSON_BYTES
DOCKER, SOCKET, PYTHON = infrastructure.DOCKER, infrastructure.SOCKET, infrastructure.PYTHON
STDOUT_LIMIT, STDERR_LIMIT = infrastructure.STDOUT_LIMIT, infrastructure.STDERR_LIMIT
CHILD_ENV = infrastructure.CHILD_ENV
_sha, _hex, _keys, _path = infrastructure._sha, infrastructure._hex, infrastructure._keys, infrastructure._path
_parents, _signature, _read, _write = infrastructure._parents, infrastructure._signature, infrastructure._read, infrastructure._write
_execute, _env, _image = infrastructure._execute, infrastructure._env, infrastructure._image
_host, _private_directory = infrastructure._host, infrastructure._private_directory
LIMITATIONS = [
    "Caller must authenticate and currently guard the model, effect and data provenance.",
    "Checks bound predictions against exact-array labels; does not rerun or verify actual model inference.",
    "Source/environment pins are not provider, OS confinement or transport authority.",
    "Confirmation metrics remain private; no visibility release or scientific advantage is established.",
]


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _profile(value):
    value = _json(canonical_json(value))
    _keys(value, {"schema_version", "kind", "policy", "source_sha256", "image_id", "docker_cli_sha256", "capsule_root", "limits"})
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["kind"] == "remote-evaluation-runner/v1")
    RemoteEvaluationVerifier(policy=value["policy"])
    _need(type(value["image_id"]) is str and re.fullmatch("sha256:[0-9a-f]{64}", value["image_id"]) is not None)
    _hex(value["docker_cli_sha256"]); _path(value["capsule_root"])
    _keys(value["limits"], {"memory_bytes", "wall_seconds"})
    for name, low, high in (("memory_bytes", 512 * 1024**2, 4 * 1024**3), ("wall_seconds", 1, 1800)):
        _need(type(value["limits"][name]) is int and low <= value["limits"][name] <= high)
    sources = value["source_sha256"]
    _need(type(sources) is dict and set(NEW_SOURCES) | {"remote_constrained_runner.py", "remote_verifier_runner.py"} <= set(sources)
          and len(sources) <= 100)
    for name, sha in sources.items():
        _need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_/]+\.py", name) is not None and ".." not in name)
        _hex(sha)
    _need(all(sources.get(name) == sha for name, sha in value["policy"]["source_sha256"].items()))
    return value


def _docker(config, args, *, timeout=15):
    return _execute([DOCKER, "--host", "unix://" + SOCKET, "--config", str(config), *args], timeout=timeout)


def _inspect(config, kind, identifier):
    code, blob, _ = _docker(config, [kind, "inspect", identifier])
    _need(code == 0 and len(blob) <= STDOUT_LIMIT)
    def pairs(rows):
        value = {}
        for key, item in rows:
            _need(key not in value)
            value[key] = item
        return value
    rows = json.loads(blob, object_pairs_hook=pairs, parse_constant=lambda _: _need(False))
    _need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict)
    return rows[0]


def _created(row, profile, capsule, name, nonce, image_env):
    from .remote_constrained_runner import created
    return created("evaluation_v1", row, profile, capsule, name, nonce, image_env)


def _capsule(path, profile, snapshot, snapshot_sha, selected=None):
    _need(selected is None)
    snapshot, actual = _snapshot(snapshot)
    _need(actual == snapshot_sha)
    path.mkdir(mode=0o700)
    files, total = {}, 0
    for index, name in enumerate(sorted(BLOB_FIELDS)):
        blob = snapshot[name]
        total += len(blob); _need(total <= MAX_CAPSULE)
        filename = f"blob-{index:02d}"
        _write(path / filename, blob, child=True)
        files[name] = dict(path=filename, sha256=_sha(blob), size_bytes=len(blob))
    document = dict(schema_version=1, kind="remote-evaluation-capsule/v1", profile=profile,
        snapshot={k: v for k, v in snapshot.items() if k not in BLOB_FIELDS}, snapshot_sha256=snapshot_sha, files=files)
    raw = canonical_json(document); _json(raw)
    _write(path / "capsule.json", raw, child=True)
    os.chown(path, 10001, 10001); os.chmod(path, 0o500)
    return _sha(raw)


def _load_capsule(path):
    _parents(path)
    info = path.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 10001 and stat.S_IMODE(info.st_mode) == 0o500)
    raw = _read(path / "capsule.json", STDOUT_LIMIT, uid=10001, mode=0o400)
    document = _json(raw)
    _keys(document, {"schema_version", "kind", "profile", "snapshot", "snapshot_sha256", "files"})
    _need(type(document["schema_version"]) is int and document["schema_version"] == 1
          and document["kind"] == "remote-evaluation-capsule/v1")
    profile = _profile(document["profile"])
    _need(profile["source_sha256"] == RemoteEvaluationRunner.source_fingerprints())
    _hex(document["snapshot_sha256"])
    files = document["files"]; _keys(files, BLOB_FIELDS)
    _keys(document["snapshot"], {"schema_version", "model", "evaluation", "producer"})
    snapshot, names, total = dict(document["snapshot"]), {"capsule.json"}, 0
    for index, (name, row) in enumerate(sorted(files.items())):
        _keys(row, {"path", "sha256", "size_bytes"})
        filename = f"blob-{index:02d}"
        maximum = MAX_JSON_BYTES if name in BLOB_FIELDS[:3] else MAX_ARRAY_BYTES
        _need(row["path"] == filename and type(row["size_bytes"]) is int and 0 < row["size_bytes"] <= maximum)
        _hex(row["sha256"])
        total += row["size_bytes"]; _need(total <= MAX_CAPSULE)
        blob = _read(path / filename, row["size_bytes"], uid=10001, mode=0o400)
        _need(len(blob) == row["size_bytes"] and _sha(blob) == row["sha256"])
        snapshot[name] = blob; names.add(filename)
    _need(set(os.listdir(path)) == names)
    snapshot, identity = _snapshot(snapshot)
    _need(identity == document["snapshot_sha256"]
          and _read(path / "capsule.json", STDOUT_LIMIT, uid=10001, mode=0o400) == raw)
    return profile, snapshot, identity, None


@_safe
def validate_report(snapshot, *, expected_snapshot_sha256, report, profile):
    """Nonnumerical report consistency only; not execution or data authority."""
    profile = _profile(profile)
    snapshot, identity = _snapshot(snapshot)
    _need(identity == expected_snapshot_sha256)
    worker_report = _sidecars(snapshot)
    report = _json(canonical_json(report))
    fields = {"schema_version", "kind", "metrics_recomputed", "result_visibility", "evaluation_visibility",
        "snapshot_sha256", "model", "evaluation", "producer_runtime_digest", "producer_worker_source_sha256",
        "checker_environment", "checker_runtime_digest", "checker_id", "checker_source_sha256", "worker_request_sha256",
        "worker_manifest_sha256", "worker_report_sha256", "predictions_sha256", "metrics", "world_count",
        "valid_post_edit_scalars", "limitations", "verification_id", *FALSE_FLAGS}
    _keys(report, fields)
    _need(type(report["schema_version"]) is int and report["schema_version"] == 1
          and report["kind"] == "fp64_evaluation_verification_v1" and report["metrics_recomputed"] is True
          and report["result_visibility"] == "private_continuation"
          and all(report[key] is False for key in FALSE_FLAGS) and report["limitations"] == LIMITATIONS)
    _need(report["verification_id"] == "rev_" + digest({k: v for k, v in report.items() if k != "verification_id"}))
    _need(report["snapshot_sha256"] == identity and report["model"] == snapshot["model"]
          and report["evaluation"] == snapshot["evaluation"]
          and report["evaluation_visibility"] == snapshot["evaluation"]["visibility"]
          and report["producer_runtime_digest"] == snapshot["producer"]["runtime_digest"]
          and report["producer_worker_source_sha256"] == snapshot["producer"]["worker_source_sha256"])
    policy = profile["policy"]
    _need(report["checker_id"] == "tiny_remote_fp64_metrics_v1"
          and report["checker_source_sha256"] == policy["source_sha256"]
          and report["checker_environment"] == policy["checker_environment"]
          and report["checker_runtime_digest"] == policy["expected_checker_runtime_digest"] == digest(report["checker_environment"]))
    for field, blob in (("worker_request_sha256", "request_blob"), ("worker_manifest_sha256", "manifest_blob"),
                        ("worker_report_sha256", "report_blob"), ("predictions_sha256", "predictions_blob")):
        _need(report[field] == _sha(snapshot[blob]))
    count = SPLITS[snapshot["evaluation"]["name"]][0]
    _need(type(report["world_count"]) is int and report["world_count"] == count
          and type(report["valid_post_edit_scalars"]) is int
          and report["valid_post_edit_scalars"] == worker_report["valid_post_edit_scalars"])
    metric_names = {"post_edit_mse", "addressed_mse", "unrelated_mse", "overall_mse"}
    if snapshot["evaluation"]["name"] == "composition":
        metric_names |= {name + "_post_edit_mse" for name in
            ("descending_pair", "repeated_source", "permutation8", "restoration", "random32")}
    _keys(report["metrics"], metric_names)
    _keys(worker_report["metrics"], metric_names)
    for name, value in report["metrics"].items():
        claimed = worker_report["metrics"][name]
        _need(type(value) in {float, int} and math.isfinite(value) and value >= 0
              and type(claimed) in {float, int} and math.isfinite(claimed) and claimed >= 0
              and math.isclose(value, claimed, rel_tol=1e-12, abs_tol=1e-15))
    return report


def _report(blob, profile, snapshot, snapshot_sha, selected=None):
    _need(selected is None)
    return validate_report(snapshot, expected_snapshot_sha256=snapshot_sha, report=_json(blob), profile=profile)


class RemoteEvaluationRunner:
    """Closed trusted host adapter returning private metrics, never authority."""
    __slots__ = ("_profile_blob",)

    def __setattr__(self, name, value):
        raise AttributeError("Remote evaluation runner is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote evaluation runner is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote evaluation runner cannot be subclassed")

    @_safe
    def __init__(self, *, profile):
        _need(type(self) is RemoteEvaluationRunner)
        object.__setattr__(self, "_profile_blob", canonical_json(_profile(profile)))

    @_safe
    def profile(self):
        _need(type(self) is RemoteEvaluationRunner)
        return _profile(_json(self._profile_blob))

    @staticmethod
    @_safe
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        # The host utilities remain in the structural facade. Pin their complete
        # imported source closure as well as this independent numerical checker.
        return dict(sorted({**infrastructure.RemoteVerifierRunner.source_fingerprints(),
            **RemoteEvaluationVerifier.source_fingerprints(),
            **{name: _sha(_read(root / name, MAX_JSON_BYTES)) for name in NEW_SOURCES}}.items()))

    @_safe
    def verify(self, snapshot, *, expected_snapshot_sha256):
        from .remote_constrained_runner import run
        return run("evaluation_v1", self, snapshot, expected_snapshot_sha256=expected_snapshot_sha256)
