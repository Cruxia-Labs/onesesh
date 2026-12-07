"""Private, bounded FP64 checks of tiny evaluation arrays; never an authority.

Call verify once in a fresh, caller-owned, OS-constrained process. This module
does not supply that process or an OS sandbox. It does not deserialize a model,
rerun inference, authenticate a provider, accept an effect, publish evidence,
release confirmation results, settle money or authorize transport. In particular,
numeric support for confirmation does NOT expand the existing dev-only remote
transport. A trusted catalog must guard the model/effect and handle visibility.

Imports and construction are inert. Explicit environment/source inventory reads
installed files. Only verify imports NumPy and the pinned pure array oracle.
Input hashes and source pins establish consistency, not external provenance.
The caller must trust the interpreter, import machinery and immutable installed
dependencies; a fresh-process rule is not protection from arbitrary Python code.
"""
from __future__ import annotations

import ast
from functools import wraps
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import math
from pathlib import Path
import re
import sys
import threading
from types import MappingProxyType
import zipfile

from .contracts import ContractError, canonical_json, digest

REFUSAL = "Private remote evaluation verification refused; no result or authority released"
SOURCE_FILES = ("__init__.py", "contracts.py", "remote_evaluation_verification.py",
                "backends/__init__.py", "backends/tiny_data.py")
BLOB_FIELDS = ("request_blob", "manifest_blob", "report_blob", "data_blob", "predictions_blob")
MAX_ARRAY_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_EXPANDED_BYTES = 64 * 1024 * 1024
SPLITS = {"dev": (256, 2, "development"), "confirmation_short": (256, 2, "confirmation"),
          "composition": (640, 32, "confirmation")}
ISOLATION = "Python path checks only; OS isolation and credential stripping are coordinator responsibilities."
BINDING_FIELDS = {"schema_version", "backend", "arm", "plan_digest", "intervention_id", "parent_model_id",
                  "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256", "training_data_digest",
                  "frozen_representation_digest", "layout_digest", "runtime_digest", "head_seed", "sampler_seed",
                  "batch_size", "objective", "optimizer_policy", "learning_rate", "max_updates", "sampler_start_cursor",
                  "optimizer"}
FALSE_FLAGS = {"provider_authenticated": False, "effect_authority_verified": False,
               "model_authority_verified": False, "model_inference_verified": False,
               "accepted": False, "artifacts_published": False, "confirmation_released": False,
               "transport_authorized": False, "settlement_authorized": False,
               "reservation_released": False, "scientific_advantage_established": False,
               "os_isolation_verified": False}
_NUMERICAL_ONCE = threading.Lock()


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


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _digest(value):
    _need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _fields(value, names):
    _need(type(value) is dict and set(value) == set(names))


def _plain(value, depth=0):
    _need(depth <= 12)
    if type(value) is dict:
        _need(len(value) <= 128 and all(type(k) is str and 0 < len(k) <= 200 for k in value))
        return {k: _plain(v, depth + 1) for k, v in value.items()}
    if type(value) is list:
        _need(len(value) <= 256)
        return [_plain(v, depth + 1) for v in value]
    _need(value is None or type(value) in {str, int, float, bool})
    if type(value) is str:
        _need(len(value) <= 8192 and "\x00" not in value)
    if type(value) is int:
        _need(abs(value) <= 2**63 - 1)
    if type(value) is float:
        _need(math.isfinite(value))
    return value


def _json(blob):
    _need(type(blob) is bytes and 0 < len(blob) <= MAX_JSON_BYTES)
    def pairs(rows):
        answer = {}
        for key, value in rows:
            _need(key not in answer)
            answer[key] = value
        return answer
    def constant(_):
        raise ContractError(REFUSAL)
    value = _plain(json.loads(blob, object_pairs_hook=pairs, parse_constant=constant))
    _need(canonical_json(value) == blob)
    return value


def _snapshot(snapshot):
    _fields(snapshot, {"schema_version", "model", "evaluation", "producer", *BLOB_FIELDS})
    _need(type(snapshot["schema_version"]) is int and snapshot["schema_version"] == 1)
    value = _plain({k: v for k, v in snapshot.items() if k not in BLOB_FIELDS})
    model, evaluation, producer = value["model"], value["evaluation"], value["producer"]
    _fields(model, {"id", "backend", "payload_sha256", "tensor_digest", "runtime_digest", "input_kind",
                    "binding_sha256", "parent_manifest_sha256"})
    _need(type(model["id"]) is str and re.fullmatch("[A-Za-z0-9_.-]{1,120}", model["id"]) is not None
          and model["backend"] == "tiny_revision_v1" and model["input_kind"] in {"checkpoint", "parent_checkpoint"})
    for name in ("payload_sha256", "tensor_digest", "runtime_digest"):
        _digest(model[name])
    selected, absent = (("binding_sha256", "parent_manifest_sha256") if model["input_kind"] == "checkpoint"
                        else ("parent_manifest_sha256", "binding_sha256"))
    _digest(model[selected]); _need(model[absent] is None)
    _fields(evaluation, {"name", "identity", "sha256", "size_bytes", "visibility"})
    _need(type(evaluation["name"]) is str and evaluation["name"] in SPLITS
          and evaluation["visibility"] == SPLITS[evaluation["name"]][2]
          and type(evaluation["size_bytes"]) is int and 0 < evaluation["size_bytes"] <= MAX_ARRAY_BYTES)
    _digest(evaluation["identity"]); _digest(evaluation["sha256"])
    _fields(producer, {"runtime_digest", "worker_source_sha256"})
    _digest(producer["runtime_digest"]); _digest(producer["worker_source_sha256"])
    identity = dict(value)
    for name in BLOB_FIELDS:
        blob = snapshot[name]
        maximum = MAX_JSON_BYTES if name in BLOB_FIELDS[:3] else MAX_ARRAY_BYTES
        _need(type(blob) is bytes and 0 < len(blob) <= maximum)
        if name in BLOB_FIELDS[:3]:
            _json(blob)
        value[name] = blob
        identity[name] = dict(sha256=_sha(blob), size_bytes=len(blob))
    _need(identity["data_blob"] == {"sha256": evaluation["sha256"], "size_bytes": evaluation["size_bytes"]})
    return value, digest(identity)


@_safe
def snapshot_sha256(snapshot):
    """Consistency identity only. No numerical import, loading or authority."""
    return _snapshot(snapshot)[1]


def _path(value):
    _need(type(value) is str and 0 < len(value) <= 240 and "\\" not in value and "\x00" not in value
          and not value.startswith("/") and all(p not in {"", ".", ".."} for p in value.split("/")))


def _sidecars(data):
    request, manifest, report = (_json(data[name]) for name in BLOB_FIELDS[:3])
    model, evaluation, producer = data["model"], data["evaluation"], data["producer"]
    _fields(request, {"schema_version", "backend", "operation", "files", "parameters"})
    _need(type(request["schema_version"]) is int and request["schema_version"] == 1
          and request["backend"] == model["backend"] and request["operation"] == "evaluate"
          and type(request["files"]) is list and len(request["files"]) == 3)
    files, paths = {}, set()
    for item in request["files"]:
        _fields(item, {"name", "path", "sha"})
        _need(type(item["name"]) is str and item["name"] not in files)
        _path(item["path"]); _digest(item["sha"])
        _need(item["path"] not in paths)
        paths.add(item["path"]); files[item["name"]] = item
    checkpoint = model["input_kind"] == "checkpoint"
    _need(set(files) == ({"evaluation_data", "training_data", "checkpoint"} if checkpoint
                         else {"evaluation_data", "parent_checkpoint", "parent_manifest"}))
    params = request["parameters"]
    _fields(params, {"evaluation_name", "evaluation_identity", *({"training_identity", "expected_binding"} if checkpoint else set())})
    _need(params["evaluation_name"] == evaluation["name"] and params["evaluation_identity"] == evaluation["identity"]
          and files["evaluation_data"]["sha"] == evaluation["sha256"]
          and files[model["input_kind"]]["sha"] == model["payload_sha256"])
    if checkpoint:
        binding = params["expected_binding"]
        _need(type(binding) is dict)
        reset = binding.get("optimizer_policy") == "reset_for_new_intervention"
        _fields(binding, BINDING_FIELDS | ({"parent_completed_updates"} if reset else set()))
        _need(type(binding["schema_version"]) is int and binding["schema_version"] == 1
              and binding["backend"] == model["backend"] and digest(binding) == model["binding_sha256"]
              and binding["runtime_digest"] == model["runtime_digest"] == producer["runtime_digest"]
              and binding["training_data_digest"] == params["training_identity"])
        _digest(params["training_identity"])
        for key in ("plan_digest", "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256",
                    "training_data_digest", "frozen_representation_digest", "layout_digest", "runtime_digest"):
            _digest(binding[key])
        for key in ("max_updates", "sampler_start_cursor", "head_seed", "sampler_seed", "batch_size"):
            _need(type(binding[key]) is int and binding[key] >= 0)
        for key in ("parent_model_id", "intervention_id"):
            _need(type(binding[key]) is str and bool(binding[key]))
        _need(binding["arm"] in {"dense", "residual"}
              and binding["optimizer_policy"] in {"continue", "reset_for_new_intervention"}
              and type(binding["learning_rate"]) is float and binding["learning_rate"] > 0
              and canonical_json(binding["objective"]) == canonical_json(
                  {"addressed_mse": .5, "unrelated_mse": .5, "detached_encoder_teacher_mse": 1.})
              and canonical_json(binding["optimizer"]) == canonical_json(
                  dict(type="Adam", betas=[.9, .999], eps=1e-8, weight_decay=0., amsgrad=False, foreach=False, fused=False)))
        if reset:
            _need(type(binding["parent_completed_updates"]) is int and binding["parent_completed_updates"] == 2048
                  and binding["batch_size"] == 64 and binding["sampler_start_cursor"] == 2048 * 64
                  and binding["max_updates"] == 8 and binding["learning_rate"] in {.001, .0005})
    else:
        _need(files["parent_manifest"]["sha"] == model["parent_manifest_sha256"])
    _fields(manifest, {"schema_version", "backend", "operation", "complete", "request_sha256", "outputs", "summary",
                       "error", "worker_source_sha256", "isolation"})
    _need(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
          and manifest["backend"] == model["backend"] and manifest["operation"] == "evaluate"
          and manifest["complete"] is True and manifest["error"] is None
          and manifest["request_sha256"] == _sha(data["request_blob"])
          and manifest["worker_source_sha256"] == producer["worker_source_sha256"] and manifest["isolation"] == ISOLATION
          and type(manifest["outputs"]) is list and len(manifest["outputs"]) == 2)
    outputs = {}
    for item in manifest["outputs"]:
        _fields(item, {"name", "path", "sha256", "size_bytes", "media_type", "visibility"})
        name = item["name"]
        _need(type(name) is str and name in {"evaluation", "predictions"} and name not in outputs)
        blob = data["report_blob" if name == "evaluation" else "predictions_blob"]
        _need(item["path"] == ("evaluation.json" if name == "evaluation" else "predictions.npz")
              and item["media_type"] == ("application/json" if name == "evaluation" else "application/x-npz")
              and item["visibility"] == evaluation["visibility"] and item["sha256"] == _sha(blob)
              and type(item["size_bytes"]) is int and item["size_bytes"] == len(blob))
        outputs[name] = item
    summary = manifest["summary"]
    _fields(summary, {"model_tensor_digest", "data_digest", "split", "dtype", "metrics"})
    _fields(report, {*summary, "backend", "world_count", "valid_post_edit_scalars", "limitations"})
    _need(report["backend"] == model["backend"] and canonical_json(summary) == canonical_json({k: report[k] for k in summary})
          and report["model_tensor_digest"] == model["tensor_digest"] and report["data_digest"] == evaluation["identity"]
          and report["split"] == evaluation["name"] and report["dtype"] == "float64"
          and type(report["world_count"]) is int and report["world_count"] == SPLITS[evaluation["name"]][0]
          and type(report["valid_post_edit_scalars"]) is int and report["valid_post_edit_scalars"] > 0
          and type(report["limitations"]) is list and 0 < len(report["limitations"]) <= 16
          and all(type(v) is str and 0 < len(v) <= 2000 for v in report["limitations"]))
    return report


def _arrays(blob, expected):
    """Bound and fully validate ZIP and NPY headers before numerical allocation."""
    _need(type(blob) is bytes and 0 < len(blob) <= MAX_ARRAY_BYTES and blob.startswith(b"PK\x03\x04")
          and len(blob) >= 22 and blob[-22:-18] == b"PK\x05\x06" and blob[-2:] == b"\0\0")
    arrays = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        rows = archive.infolist()
        _need(len(rows) == len(expected) and sum(r.file_size for r in rows) <= MAX_EXPANDED_BYTES)
        for row in rows:
            _need(row.filename.endswith(".npy") and row.filename[:-4] in expected
                  and row.filename[:-4] not in arrays and not row.is_dir() and not row.flag_bits & 1
                  and row.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                  and (row.external_attr >> 16) & 0o170000 in {0, 0o100000})
            name = row.filename[:-4]
            descriptor, shape = expected[name]
            size = math.prod(shape) * ({"<f8": 8, "<i8": 8, "|b1": 1}[descriptor])
            _need(size <= row.file_size <= size + 8192 + 12)
            payload = archive.read(row)  # CRC/local-name/overlap checks, bounded above.
            _need(payload[:6] == b"\x93NUMPY" and payload[6:8] in {b"\x01\x00", b"\x02\x00"})
            width = 2 if payload[6] == 1 else 4
            length = int.from_bytes(payload[8:8 + width], "little")
            _need(0 < length <= 8192)
            offset = 8 + width + length
            _need(offset <= len(payload) and len(payload) - offset == size)
            header = payload[8 + width:offset]
            _need(header.endswith(b"\n"))
            tree = ast.parse(header.decode("ascii").strip(), mode="eval")
            _need(type(tree.body) is ast.Dict and len(tree.body.keys) == 3
                  and all(type(k) is ast.Constant and type(k.value) is str for k in tree.body.keys)
                  and len({k.value for k in tree.body.keys}) == 3)
            metadata = ast.literal_eval(tree)
            _fields(metadata, {"descr", "fortran_order", "shape"})
            _need(metadata["descr"] == descriptor and metadata["fortran_order"] is False
                  and type(metadata["shape"]) is tuple and all(type(v) is int for v in metadata["shape"])
                  and metadata["shape"] == shape)
            arrays[name] = payload
    return arrays


def _numpy_distribution():
    distribution = importlib.metadata.distribution("numpy")
    entries = distribution.files
    _need(entries is not None)
    rows, total = {}, 0
    for entry in entries:
        name = str(entry)
        if not (name.startswith("numpy/") or name.startswith("numpy.libs/")) or name.endswith(".pyc"):
            continue
        _path(name)
        location = Path(distribution.locate_file(entry))
        _need(location.is_file() and not location.is_symlink())
        total += location.stat().st_size
        _need(len(rows) < 4096 and total <= 256 * 1024 * 1024)
        rows[name] = _sha(location.read_bytes())
    _need("numpy/__init__.py" in rows and bool(rows))
    return distribution, digest(rows)


class RemoteEvaluationVerifier:
    """No public result/status endpoint; returned metrics are private checker data."""
    __slots__ = ("sources", "environment", "runtime_digest")

    def __setattr__(self, name, value):
        raise AttributeError("Remote evaluation verifier is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote evaluation verifier is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote evaluation verifier does not support subclasses")

    @_safe
    def __init__(self, *, policy):
        _need(type(self) is RemoteEvaluationVerifier)
        policy = _plain(policy)
        _fields(policy, {"schema_version", "kind", "source_sha256", "checker_environment", "expected_checker_runtime_digest"})
        _need(type(policy["schema_version"]) is int and policy["schema_version"] == 1
              and policy["kind"] == "remote-evaluation-verifier/v1")
        sources, environment = policy["source_sha256"], policy["checker_environment"]
        _fields(sources, SOURCE_FILES)
        for value in sources.values():
            _digest(value)
        _fields(environment, {"python", "interpreter_sha256", "numpy", "numpy_distribution_sha256"})
        for key in ("interpreter_sha256", "numpy_distribution_sha256"):
            _digest(environment[key])
        _need(all(type(environment[k]) is str and 0 < len(environment[k]) <= 1000 for k in ("python", "numpy")))
        _digest(policy["expected_checker_runtime_digest"])
        _need(policy["expected_checker_runtime_digest"] == digest(environment))
        object.__setattr__(self, "sources", MappingProxyType(sources))
        object.__setattr__(self, "environment", MappingProxyType(environment))
        object.__setattr__(self, "runtime_digest", policy["expected_checker_runtime_digest"])

    @staticmethod
    @_safe
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {name: _sha((root / name).read_bytes()) for name in SOURCE_FILES}

    @staticmethod
    @_safe
    def checker_environment():
        """Explicit installed-runtime inventory; does not import NumPy."""
        distribution, sha = _numpy_distribution()
        return dict(python=sys.version, interpreter_sha256=_sha(Path(sys.executable).resolve().read_bytes()),
                    numpy=distribution.version, numpy_distribution_sha256=sha)

    def _numerical(self):
        _need(type(self) is RemoteEvaluationVerifier)
        prefixes = ("numpy", "research_lab.backends.tiny_data")
        _need(not any(n == p or n.startswith(p + ".") for n in sys.modules for p in prefixes))
        _need(_NUMERICAL_ONCE.acquire(blocking=False))
        _need(dict(self.sources) == RemoteEvaluationVerifier.source_fingerprints()
              and dict(self.environment) == RemoteEvaluationVerifier.checker_environment())
        distribution = importlib.metadata.distribution("numpy")
        spec = importlib.util.find_spec("numpy")
        _need(spec is not None and spec.origin is not None
              and Path(spec.origin).resolve() == Path(distribution.locate_file("numpy/__init__.py")).resolve())
        import numpy as np
        from .backends import tiny_data
        _need(np.__version__ == self.environment["numpy"]
              and Path(tiny_data.__file__).resolve() == Path(__file__).resolve().parent / "backends/tiny_data.py")
        return np, tiny_data

    @_safe
    def verify(self, snapshot, *, expected_snapshot_sha256):
        """Return private recomputed metrics, not accepted scientific evidence."""
        _need(type(self) is RemoteEvaluationVerifier)
        _digest(expected_snapshot_sha256)
        data, identity = _snapshot(snapshot)
        _need(identity == expected_snapshot_sha256)
        report = _sidecars(data)
        evaluation = data["evaluation"]
        count, horizon, visibility = SPLITS[evaluation["name"]]
        fields = {"snapshots": ("<f8", (count, 8, 2)), "ids": ("<i8", (count, horizon)),
                  "values": ("<f8", (count, horizon, 2)), "valid": ("|b1", (count, horizon + 1)),
                  "gold": ("<f8", (count, horizon + 1, 8, 2))}
        if evaluation["name"] == "composition":
            fields |= {"groups": ("<i8", (count,)), "lengths": ("<i8", (count,))}
        _arrays(data["data_blob"], fields)
        _arrays(data["predictions_blob"], {"raw_predictions": ("<f8", (count, horizon + 1, 16))})
        np, tiny_data = RemoteEvaluationVerifier._numerical(self)
        split = tiny_data.decode_split(data["data_blob"], name=evaluation["name"], expected_identity=evaluation["identity"])
        _need(type(split) is tiny_data.EvaluationSplit)
        arrays = split.arrays
        with np.load(io.BytesIO(data["predictions_blob"]), allow_pickle=False, max_header_size=8192) as archive:
            predictions = archive["raw_predictions"]
        _need(predictions.dtype == np.float64 and np.isfinite(predictions).all())
        valid = arrays["valid"][:, 1:]
        _need(report["valid_post_edit_scalars"] == int(valid.sum()) * 16)
        if evaluation["name"] == "composition":
            _need(np.array_equal(arrays["lengths"], valid.sum(axis=1)))
        errors = predictions.reshape(count, horizon + 1, 8, 2) - arrays["gold"]
        post = errors[:, 1:]
        same = np.arange(8)[None, None, :] == arrays["ids"][:, :, None]
        with np.errstate(over="ignore", invalid="ignore"):
            metrics = {"post_edit_mse": float(np.mean(np.square(post[valid]))),
                       "addressed_mse": float(np.mean(np.square(post[same & valid[:, :, None]]))),
                       "unrelated_mse": float(np.mean(np.square(post[(~same) & valid[:, :, None]]))),
                       "overall_mse": float(np.mean(np.square(errors[arrays["valid"]])))}
            if split.name == "composition":
                for index, name in enumerate(tiny_data.GROUPS):
                    metrics[name + "_post_edit_mse"] = float(np.mean(np.square(post[valid & (arrays["groups"][:, None] == index)])))
        _fields(report["metrics"], metrics)
        for key, value in metrics.items():
            claimed = report["metrics"][key]
            _need(type(claimed) in {int, float} and math.isfinite(claimed) and claimed >= 0
                  and math.isfinite(value) and math.isclose(claimed, value, rel_tol=1e-12, abs_tol=1e-15))
        _need(dict(self.sources) == RemoteEvaluationVerifier.source_fingerprints()
              and dict(self.environment) == RemoteEvaluationVerifier.checker_environment())
        result = dict(schema_version=1, kind="fp64_evaluation_verification_v1", metrics_recomputed=True,
            result_visibility="private_continuation", evaluation_visibility=visibility, snapshot_sha256=identity,
            model=data["model"], evaluation=evaluation, producer_runtime_digest=data["producer"]["runtime_digest"],
            producer_worker_source_sha256=data["producer"]["worker_source_sha256"],
            checker_environment=dict(self.environment), checker_runtime_digest=self.runtime_digest,
            checker_id="tiny_remote_fp64_metrics_v1", checker_source_sha256=dict(self.sources),
            worker_request_sha256=_sha(data["request_blob"]), worker_manifest_sha256=_sha(data["manifest_blob"]),
            worker_report_sha256=_sha(data["report_blob"]), predictions_sha256=_sha(data["predictions_blob"]),
            metrics=metrics, world_count=count, valid_post_edit_scalars=report["valid_post_edit_scalars"],
            limitations=["Caller must authenticate and currently guard the model, effect and data provenance.",
                "Checks bound predictions against exact-array labels; does not rerun or verify actual model inference.",
                "Source/environment pins are not provider, OS confinement or transport authority.",
                "Confirmation metrics remain private; no visibility release or scientific advantage is established."], **FALSE_FLAGS)
        return dict(result, verification_id="rev_" + digest(result))
