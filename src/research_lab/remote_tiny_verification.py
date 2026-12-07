"""Private structural loading of exact tiny remote-custody snapshots.

This module has no Runtime, network, dispatch, artifact or catalog writer. A
trusted future catalog must assemble/recheck the snapshot and establish effect
and parent authority itself. Input hashes are consistency, not authentication.
Optional numerical imports occur only in verify_checkpoint. No training,
restore, exact-restart or gradient-trajectory claim is made. Run untrusted
deserialization in a separately constrained private process: byte/object bounds
and weights_only are not an OS memory/CPU sandbox. This pure API neither changes
process resource limits nor provides that deployment boundary.
One numerical verification is allowed per fresh caller-owned process. Cached
numerical modules are refused rather than treating disk hashes as loaded-code
attestation. The trusted process/immutable installation is not a Python sandbox.
"""
from __future__ import annotations

from collections import OrderedDict
from functools import wraps
import hashlib
import importlib.metadata
import importlib.util
import io
from pathlib import Path
import re
import sys
import threading
from types import MappingProxyType
import zipfile

from .contracts import ContractError, canonical_json, digest
from .learning_catalog import TinyRevisionPolicy, _json as _catalog_json
from .remote_completion_v2 import RemoteCompletionV2, _json, _output_json, validate_sidecars
from .remote_worker_contracts import _plain, verify_inputs
from .source_phase import source_map

REFUSAL = "Remote tiny structural verification refused; no authority or continuation established"
KIND = "structural_load_v1"
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_EXPANDED_BYTES = 64 * 1024 * 1024
SOURCE_FILES = ("__init__.py", "remote_tiny_verification.py", "learning_catalog.py", "local_execution.py",
                "backends/__init__.py", "backends/tiny_revision.py", "backends/tiny_data.py",
                "backends/tiny_worker.py")
SNAPSHOT_FIELDS = {"schema_version", "effect", "remote_request", "release", "receipt", "parent_model",
                   "parent_binding", "request_blob", "manifest_blob", "input_blobs", "output_blobs"}
PAYLOAD_FIELDS = {"binding", "binding_digest", "model_state", "optimizer_state", "initialization_rng_state",
                  "sampler_rng_state", "sampler_cursor", "completed_updates", "frozen_digest", "batch_chain_digest",
                  "last_batch", "model_tensor_digest", "used_rngs", "unused_rngs"}
BINDING_FIELDS = {"schema_version", "backend", "arm", "plan_digest", "intervention_id", "parent_model_id",
                  "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256", "training_data_digest",
                  "frozen_representation_digest", "layout_digest", "runtime_digest", "head_seed", "sampler_seed",
                  "batch_size", "objective", "optimizer_policy", "learning_rate", "max_updates", "sampler_start_cursor",
                  "optimizer"}
FALSE_FLAGS = {"effect_authority_verified": False, "parent_authority_verified": False,
               "provider_authenticated": False, "accepted": False, "artifacts_published": False,
               "settlement_authorized": False, "reservation_released": False, "dispatch_authorized": False,
               "continuation_verified": False, "trajectory_verified": False, "gradient_steps_verified": False}
_NUMERICAL_ONCE = threading.Lock()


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


def _digest(value):
    _need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _fields(value, fields):
    _need(type(value) is dict and set(value) == set(fields))


def _integer(value, low, high):
    _need(type(value) is int and low <= value <= high)


def _snapshot(snapshot):
    _fields(snapshot, SNAPSHOT_FIELDS)
    _need(type(snapshot["schema_version"]) is int and snapshot["schema_version"] == 1)
    metadata = _plain({key: value for key, value in snapshot.items()
                       if key not in {"request_blob", "manifest_blob", "input_blobs", "output_blobs"}})
    effect = metadata["effect"]
    _fields(effect, {"acceptance_id", "outcome_id", "completion_id", "accepted_effect_sha256"})
    for name, prefix in (("acceptance_id", "racc_"), ("completion_id", "rcomp_")):
        _need(type(effect[name]) is str and re.fullmatch(prefix + "[0-9a-f]{64}", effect[name]) is not None)
    _need(type(effect["outcome_id"]) is str and re.fullmatch("[A-Za-z0-9_.-]{1,120}", effect["outcome_id"]) is not None)
    _digest(effect["accepted_effect_sha256"])
    copied = dict(metadata)
    identity = dict(metadata)
    for name in ("request_blob", "manifest_blob"):
        blob = snapshot[name]
        _json(blob)
        copied[name] = blob
        identity[name] = dict(sha256=_sha(blob), size_bytes=len(blob))
    for field, maximum in (("input_blobs", 4), ("output_blobs", 20)):
        blobs = snapshot[field]
        _need(type(blobs) is dict and 0 < len(blobs) <= maximum)
        _need(all(type(name) is str and re.fullmatch("[A-Za-z0-9_]{1,100}", name) is not None
                  and type(blob) is bytes and 0 < len(blob) <= MAX_FILE_BYTES for name, blob in blobs.items()))
        _need(sum(map(len, blobs.values())) <= 128 * 1024 * 1024)
        copied[field] = dict(blobs)
        identity[field] = {name: dict(sha256=_sha(blob), size_bytes=len(blob)) for name, blob in sorted(blobs.items())}
    return copied, digest(identity)


@_safe
def snapshot_sha256(snapshot):
    """Pure bounded consistency identity; caller-supplied IDs are not attested."""
    return _snapshot(snapshot)[1]


def _archive(blob, *, members=256):
    _need(type(blob) is bytes and 0 < len(blob) <= MAX_FILE_BYTES)
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        rows = archive.infolist()
        _need(0 < len(rows) <= members and sum(row.file_size for row in rows) <= MAX_EXPANDED_BYTES)
        names = set()
        for row in rows:
            name = row.filename
            _need(type(name) is str and name not in names and not row.is_dir() and 0 < len(name) <= 300
                  and not name.startswith("/") and "\\" not in name and "\x00" not in name
                  and all(part not in {"", ".", ".."} for part in name.split("/"))
                  and not row.flag_bits & 1 and row.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
            mode = row.external_attr >> 16
            _need(mode & 0o170000 in {0, 0o100000})
            names.add(name)


def _raw_tree(value, torch):
    """Bound the decoded plain object/tensor graph; reject alias/cycle tricks."""
    pending, containers, storages, count, total = [(value, 0)], set(), set(), 0, 0
    while pending:
        item, depth = pending.pop()
        count += 1
        _need(count <= 4096 and depth <= 12)
        if type(item) is torch.Tensor:
            _need(item.device.type == "cpu" and item.layout == torch.strided and item.is_contiguous()
                  and item.storage_offset() == 0 and not item.requires_grad and 0 < item.numel() <= 2**20)
            size = item.untyped_storage().nbytes()
            _need(size == item.numel() * item.element_size())
            address = item.untyped_storage().data_ptr()
            _need(address not in storages)
            storages.add(address)
            total += size
            _need(total <= MAX_EXPANDED_BYTES)
        elif type(item) in {dict, OrderedDict, list, tuple}:
            _need(id(item) not in containers and len(item) <= 200)
            containers.add(id(item))
            if type(item) in {dict, OrderedDict}:
                for key, child in item.items():
                    _need(type(key) is int or type(key) is str and len(key) <= 200)
                    pending.append((child, depth + 1))
            else:
                pending.extend((child, depth + 1) for child in item)
        else:
            _need(item is None or type(item) in {bool, int, float, str})
            _plain(item)


def _load(blob, torch):
    _archive(blob)
    value = torch.load(io.BytesIO(blob), weights_only=True, map_location="cpu")
    _need(type(value) is dict)
    _raw_tree(value, torch)
    return value


def _typed_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) in {dict, OrderedDict}:
        return set(left) == set(right) and all(_typed_equal(left[key], right[key]) for key in left)
    if type(left) in {list, tuple}:
        return len(left) == len(right) and all(_typed_equal(a, b) for a, b in zip(left, right))
    return left == right


def _model(state, arm, tiny, torch):
    model, _ = tiny._construct(arm)
    expected = model.state_dict()
    _need(type(state) in {dict, OrderedDict} and set(state) == set(expected))
    for name, value in state.items():
        _need(type(value) is torch.Tensor and value.dtype == torch.float32 and value.device.type == "cpu"
              and value.shape == expected[name].shape and bool(torch.isfinite(value).all()))
    actual_digest = tiny.tensor_identity(state)
    model.load_state_dict(state, strict=True)
    _need(tiny.tensor_identity(model.state_dict()) == actual_digest)
    return model, actual_digest


def _rng(value, torch):
    _need(type(value) is torch.Tensor and value.dtype == torch.uint8 and value.ndim == 1
          and 0 < value.numel() <= 16384)
    # Set only a fresh dedicated generator. This checks the supported raw state
    # format; it does not replay the producer's RNG trajectory or change ours.
    torch.Generator(device="cpu").set_state(value)


def _checkpoint(blob, binding, tiny, torch):
    _fields(binding, BINDING_FIELDS | ({"parent_completed_updates"} if binding.get("optimizer_policy") == "reset_for_new_intervention" else set()))
    _need(type(binding["schema_version"]) is int and binding["schema_version"] == 1 and binding["backend"] == tiny.BACKEND
          and binding["arm"] in {"dense", "residual"} and _typed_equal(binding["objective"], tiny.OBJECTIVE)
          and _typed_equal(binding["optimizer"], dict(type="Adam", betas=[.9, .999], eps=1e-8, weight_decay=0.,
              amsgrad=False, foreach=False, fused=False)) and type(binding["learning_rate"]) is float)
    for key in ("max_updates", "sampler_start_cursor", "head_seed", "sampler_seed", "batch_size"):
        _need(type(binding[key]) is int)
    for key in ("plan_digest", "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256",
                "training_data_digest", "frozen_representation_digest", "layout_digest", "runtime_digest"):
        _digest(binding[key])
    payload = _load(blob, torch)
    _fields(payload, PAYLOAD_FIELDS)
    _need(type(payload["binding"]) is dict and canonical_json(payload["binding"]) == canonical_json(binding)
          and payload["binding_digest"] == digest(binding))
    _need(payload["used_rngs"] == ["torch_cpu_head_initialization", "torch_cpu_dedicated_sampler"]
          and payload["unused_rngs"] == ["python_random", "numpy_training", "cuda"])
    completed, cursor = payload["completed_updates"], payload["sampler_cursor"]
    _integer(completed, 0, binding["max_updates"])
    _integer(cursor, 0, 8192 * 64)
    _need(cursor == binding["sampler_start_cursor"] + completed * 64)
    _digest(payload["batch_chain_digest"])
    last = payload["last_batch"]
    _need(type(last) is list and len(last) == (64 if completed else 0))
    for index in last:
        _integer(index, 0, 4095)
    _rng(payload["initialization_rng_state"], torch)
    _rng(payload["sampler_rng_state"], torch)
    model, tensor_digest = _model(payload["model_state"], binding["arm"], tiny, torch)
    _need(tensor_digest == payload["model_tensor_digest"] and binding["layout_digest"] == tiny.layout_identity(model)
          and payload["frozen_digest"] == binding["frozen_representation_digest"] == tiny.frozen_identity(model))
    optimizer = payload["optimizer_state"]
    _fields(optimizer, {"state", "param_groups"})
    expected = tiny._optimizer(model, binding["learning_rate"]).state_dict()
    _need(_typed_equal(optimizer["param_groups"], expected["param_groups"]))
    states = optimizer["state"]
    _need(type(states) is dict)
    indices = expected["param_groups"][0]["params"]
    _need(set(states) == (set(indices) if completed else set())
          and all(type(index) is int for index in states))
    for index, parameter in zip(indices, model.updater.parameters(), strict=True):
        if not completed:
            continue
        state = states[index]
        _fields(state, {"step", "exp_avg", "exp_avg_sq"})
        for key, value in state.items():
            _need(type(value) is torch.Tensor and value.dtype == torch.float32 and value.device.type == "cpu"
                  and bool(torch.isfinite(value).all()))
            _need(value.shape == (() if key == "step" else parameter.shape))
        _need(state["step"].item() == completed and bool((state["exp_avg_sq"] >= 0).all()))
    return payload, model, dict(payload_sha256=_sha(blob), tensor_digest=tensor_digest,
        binding_digest=digest(binding), completed_updates=completed, sampler_cursor=cursor,
        layout_digest=tiny.layout_identity(model), frozen_representation_digest=tiny.frozen_identity(model),
        batch_chain_digest=payload["batch_chain_digest"],
        initialization_rng_sha256=_sha(payload["initialization_rng_state"].numpy().tobytes()),
        sampler_rng_sha256=_sha(payload["sampler_rng_state"].numpy().tobytes()),
        optimizer_structure_verified=True, rng_schema_verified=True, sampler_metadata_verified=True)


def _parent_model(value):
    _fields(value, {"id", "backend", "parents", "tensor_digest", "runtime_digest", "trainable_scope", "payload",
                    "backend_reference", "provenance", "verified_load_receipt", "schema_version"})
    _need(value["id"] == "model_" + digest({key: item for key, item in value.items() if key != "id"})
          and type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["backend"] == "tiny_revision_v1" and value["backend_reference"] is None)
    for name in ("tensor_digest", "runtime_digest"):
        _digest(value[name])
    _need(type(value["parents"]) is list and type(value["provenance"]) is list
          and all(type(item) is str for item in value["parents"] + value["provenance"]))
    _need(type(value["payload"]) is dict and value["payload"].get("visibility") == "model")


def _fresh_numerical_process():
    prefixes = ("torch", "numpy", "research_lab.backends.tiny_revision", "research_lab.backends.tiny_data",
                "research_lab.backends.tiny_worker")
    _need(not any(name == prefix or name.startswith(prefix + ".")
                  for name in sys.modules for prefix in prefixes))
    package = sys.modules.get("research_lab.backends")
    _need(package is None or not any(name in vars(package) for name in ("tiny_revision", "tiny_data", "tiny_worker")))


def _claim_numerical_process():
    # Deliberately never released, even on refusal. No cached-module race or
    # retry can repeat numerical setup/deserialization in this process.
    _need(_NUMERICAL_ONCE.acquire(blocking=False))
    _fresh_numerical_process()


class RemoteTinyVerifier:
    """Pure private verifier. Trusted inputs still require a current effect guard.

    No installed-package/sandbox claim follows from source hashes alone. The
    caller must independently trust this interpreter, reviewed source pins and
    numerical distributions, and constrain this process before private loading.
    """
    __slots__ = ("policy", "sources", "environment", "runtime_digest")

    def __setattr__(self, name, value):
        raise AttributeError("Remote tiny verifier is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote tiny verifier is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote tiny verifier does not support subclasses")

    @_safe
    def __init__(self, *, policy, source_sha256, verifier_environment, expected_verifier_runtime_digest):
        _need(type(self) is RemoteTinyVerifier)
        _need(type(policy) is TinyRevisionPolicy)
        sources, environment = _plain(source_sha256), _plain(verifier_environment)
        _need(type(sources) is dict and bool(sources))
        for name, value in sources.items():
            _need(re.fullmatch("[A-Za-z0-9_/]+\\.py", name) is not None and ".." not in name)
            _digest(value)
        _fields(environment, {"python", "interpreter_sha256", "torch", "numpy"})
        _digest(environment["interpreter_sha256"])
        _need(all(type(environment[key]) is str and 0 < len(environment[key]) <= 1000
                  for key in ("python", "torch", "numpy")))
        _digest(expected_verifier_runtime_digest)
        object.__setattr__(self, "policy", policy)
        object.__setattr__(self, "sources", MappingProxyType(sources))
        object.__setattr__(self, "environment", MappingProxyType(environment))
        object.__setattr__(self, "runtime_digest", expected_verifier_runtime_digest)

    @staticmethod
    @_safe
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return dict(sorted({**RemoteCompletionV2.source_fingerprints(),
                            **source_map(root, SOURCE_FILES)}.items()))

    def _numerical(self):
        _need(type(self) is RemoteTinyVerifier)
        _claim_numerical_process()
        _need(dict(self.sources) == RemoteTinyVerifier.source_fingerprints())
        root = Path(__file__).resolve().parent
        for name, sha in self.policy.source_sha256.items():
            _need(self.sources.get(name) == sha)
        _need(sys.version == self.environment["python"]
              and _sha(Path(sys.executable).resolve().read_bytes()) == self.environment["interpreter_sha256"])
        for name in ("torch", "numpy"):
            distribution = importlib.metadata.distribution(name)
            _need(distribution.version == self.environment[name])
            spec = importlib.util.find_spec(name)
            package = Path(distribution.locate_file(name))
            _need(spec is not None and spec.origin is not None and Path(spec.origin).resolve() == (package / "__init__.py").resolve())
            loaded = sys.modules.get(name)
            _need(loaded is None or Path(loaded.__file__).resolve() == Path(spec.origin).resolve())
        import torch
        import numpy as np
        from .backends import tiny_revision as tiny
        from .backends import tiny_data
        for module, name in ((tiny, "backends/tiny_revision.py"), (tiny_data, "backends/tiny_data.py")):
            _need(Path(module.__file__).resolve() == root / name and module.__spec__ is not None
                  and Path(module.__spec__.origin).resolve() == root / name)
        _need(str(torch.__version__) == self.environment["torch"] and np.__version__ == self.environment["numpy"])
        # Explicit process-local initialization, not editing a reported digest.
        torch.set_num_threads(2)
        torch.use_deterministic_algorithms(False)
        identity = tiny.runtime_identity()
        _need(digest(identity) == self.runtime_digest and dict(self.sources) == RemoteTinyVerifier.source_fingerprints())
        return tiny, tiny_data, torch, identity

    @_safe
    def verify_checkpoint(self, snapshot, *, expected_snapshot_sha256, checkpoint_name):
        """Load all required checkpoint bytes; return no tensors or authority.

        Does not authenticate effect/model IDs, deserialize worker-chosen code,
        train, restore a session, publish a model, or alter original bindings.
        """
        _need(type(self) is RemoteTinyVerifier)
        _digest(expected_snapshot_sha256)
        data, snapshot_sha = _snapshot(snapshot)
        _need(snapshot_sha == expected_snapshot_sha256)
        _need(type(checkpoint_name) is str and re.fullmatch("checkpoint_(0|[1-9][0-9]{0,3})", checkpoint_name) is not None)
        parsed = validate_sidecars(request=data["remote_request"], release=data["release"], receipt=data["receipt"],
            output_blobs=data["output_blobs"], request_blob=data["request_blob"], manifest_blob=data["manifest_blob"])
        request, manifest = parsed["worker_request"], parsed["manifest"]
        _need(request["operation"] in {"initialize", "train", "fork"})
        verify_inputs(data["remote_request"], blobs=data["input_blobs"], release=data["release"])
        _need(data["release"]["runtime_sha256"] == self.policy.expected_runtime_digest)
        for name, sha in self.policy.source_sha256.items():
            _need(data["release"]["source_sha256"].get("research_lab/" + name) == sha)
        binding = _output_json(data["output_blobs"]["binding"])
        parent, source_binding = data["parent_model"], data["parent_binding"]
        _parent_model(parent)
        source_name = "parent_checkpoint" if request["operation"] == "initialize" else "checkpoint"
        parent_blob = data["input_blobs"][source_name]
        _need(parent["payload"].get("sha256") == _sha(parent_blob)
              and type(parent["payload"].get("size_bytes")) is int and parent["payload"]["size_bytes"] == len(parent_blob))
        boundaries = self.policy.validate(request, binding, parent, source_binding, manifest)
        _need(checkpoint_name in {f"checkpoint_{point}" for point in boundaries})
        tiny, tiny_data, torch, verifier_runtime = RemoteTinyVerifier._numerical(self)
        training_blob = data["input_blobs"]["training_data"]
        _archive(training_blob, members=32)
        split = tiny_data.decode_split(training_blob, name="train", expected_identity=request["parameters"]["training_identity"])
        _need(type(split) is tiny_data.TrainingSplit)
        if request["operation"] == "initialize":
            _need(source_binding is None and _sha(parent_blob) == tiny.PARENT_CHECKPOINT_SHA
                  and _sha(data["input_blobs"]["parent_manifest"]) == tiny.PARENT_MANIFEST_SHA)
            _need(len(data["input_blobs"]["parent_manifest"]) <= 1024 * 1024)
            parent_manifest = _plain(_catalog_json(data["input_blobs"]["parent_manifest"]))
            records = [row for row in parent_manifest["models"] if row.get("seed") == tiny.PARENT_SEED]
            _need(len(records) == 1 and records[0]["checkpoint"] == f"seed-{tiny.PARENT_SEED}-checkpoint.pt"
                  and records[0]["checkpoint_sha256"] == tiny.PARENT_CHECKPOINT_SHA)
            stored = _load(parent_blob, torch)
            _need(type(stored.get("seed")) is int and stored["seed"] == tiny.PARENT_SEED
                  and type(stored.get("updates_completed")) is int and stored["updates_completed"] == 2000)
            parent_numeric, parent_digest = _model(stored["state_dict"], "dense", tiny, torch)
            parent_payload = None
        else:
            _need(type(source_binding) is dict and source_binding == request["parameters"]["expected_binding"])
            parent_payload, parent_numeric, facts = _checkpoint(parent_blob, source_binding, tiny, torch)
            parent_digest = facts["tensor_digest"]
            _need(parent["runtime_digest"] == source_binding["runtime_digest"] and parent["trainable_scope"] == ["updater."])
            values = [value[len("completed_updates:"):] for value in parent["provenance"] if value.startswith("completed_updates:")]
            _need(values == [str(facts["completed_updates"])])
        _need(parent_digest == parent["tensor_digest"])
        verified = {}
        for boundary in sorted(boundaries):
            name = f"checkpoint_{boundary}"
            payload, model, facts = _checkpoint(data["output_blobs"][name], binding, tiny, torch)
            _need(facts["completed_updates"] == boundary
                  and tiny.frozen_identity(parent_numeric) == tiny.frozen_identity(model))
            for key, value in parent_numeric.state_dict().items():
                if key.startswith(("encoder.", "reader.")):
                    _need(torch.equal(value, model.state_dict()[key]))
            receipt = _output_json(data["output_blobs"][f"load_receipt_{boundary}"])
            _need(receipt["tensor_digest"] == facts["tensor_digest"])
            if boundary == 0:
                _need(not payload["optimizer_state"]["state"])
                if request["operation"] == "fork":
                    _need(parent_payload["completed_updates"] == 2048 and facts["tensor_digest"] == parent_digest
                          and torch.equal(payload["sampler_rng_state"], parent_payload["sampler_rng_state"])
                          and torch.equal(payload["initialization_rng_state"], parent_payload["initialization_rng_state"])
                          and payload["batch_chain_digest"] == parent_payload["batch_chain_digest"])
                else:
                    _need(facts["sampler_cursor"] == 0 and payload["batch_chain_digest"] == "0" * 64)
            if name == manifest["summary"]["checkpoint_name"]:
                training = _output_json(data["output_blobs"]["training"])
                _need(payload["batch_chain_digest"] == training["batch_chain_digest"])
            facts["selected_parent_frozen_tensors_equal"] = True
            verified[name] = facts
        _need(RemoteTinyVerifier.source_fingerprints() == dict(self.sources) and digest(tiny.runtime_identity()) == self.runtime_digest)
        report = dict(schema_version=1, kind=KIND, structural_load_verified=True, snapshot_sha256=snapshot_sha,
            effect=data["effect"], parent_model_id=parent["id"], parent_payload_sha256=_sha(parent_blob),
            parent_tensor_digest=parent_digest, selected_checkpoint=checkpoint_name, checkpoints=verified,
            producer_runtime_digest=binding["runtime_digest"], verifier_runtime_digest=digest(verifier_runtime),
            verifier_runtime=verifier_runtime, source_sha256=dict(self.sources),
            policy_sha256=digest(dict(worker_source_sha256=self.policy.worker_source_sha256,
                source_sha256=dict(self.policy.source_sha256), runtime_environment=dict(self.policy.runtime_environment),
                expected_runtime_digest=self.policy.expected_runtime_digest)),
            same_runtime_observed=binding["runtime_digest"] == self.runtime_digest,
            limitations=["Caller-supplied effect and parent authority must be independently guarded by the catalog.",
                "Structural loading does not verify actual gradient steps, loss history, initialization trajectory or sampler replay.",
                "Producer runtime is preserved; inspection does not authorize continuation or cross-runtime equivalence.",
                "No evaluation, scientific improvement, OS isolation, billing or settlement is established."], **FALSE_FLAGS)
        return dict(report, verification_id="rtv_" + digest(report))
