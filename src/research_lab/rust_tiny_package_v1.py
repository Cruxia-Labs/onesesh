"""Pure packages for the qualified tiny numerical lifecycle.

The builder hashes explicit bytes and checks declared model/binding consistency.
It neither loads checkpoint tensors nor grants authority. The Rust service must
still verify custody, accepted-model identity, current grants, scope and funds.
Requests and scientific specifications contain no grant, scope or execution IDs;
grant names occur only in the separate instrument's exact input closure.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re
from types import MappingProxyType
from typing import Mapping

from .contracts import ContractError, canonical_json, require, require_digest
from .backends import tiny_revision as tiny
from .backends.tiny_data import SPLITS, decode_split, encode_split, generate_split
from .backends.tiny_evaluation_check_v1 import _bounded_npz

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
MAX_INSTRUMENT_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_SLOT_BYTES = 8 * 1024 * 1024
DEFAULT_SLOT_BYTES = 1024 * 1024
_ID = re.compile(r"[A-Za-z0-9_-]{1,120}\Z")
_BINDING_FIELDS = frozenset({
    "backend", "schema_version", "arm", "plan_digest", "intervention_id", "parent_model_id",
    "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256", "training_data_digest",
    "frozen_representation_digest", "layout_digest", "runtime_digest", "head_seed", "sampler_seed",
    "batch_size", "objective", "optimizer_policy", "learning_rate", "max_updates", "sampler_start_cursor", "optimizer",
})
_OPTIMIZER = {"type": "Adam", "betas": [.9, .999], "eps": 1e-8, "weight_decay": 0.,
              "amsgrad": False, "foreach": False, "fused": False}


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


@dataclass(frozen=True)
class Package:
    request: bytes
    specification: bytes
    instrument: bytes
    input_blobs: Mapping[str, bytes]
    source_model_id: str | None

    @property
    def request_sha256(self):
        return _sha(self.request)

    @property
    def specification_sha256(self):
        return _sha(self.specification)

    @property
    def instrument_sha256(self):
        return _sha(self.instrument)


def _blob(blob, label):
    require(type(blob) is bytes and 0 < len(blob) <= MAX_INPUT_BYTES,
            f"Invalid bounded {label} bytes")
    return blob


def _integer(value, minimum, maximum, label):
    require(type(value) is int and minimum <= value <= maximum, f"Invalid {label}")
    return value


def _label(value, name):
    require(type(value) is str and 0 < len(value) <= 200, f"Invalid {name}")
    return value


def _json_object(raw):
    _blob(raw, "binding")
    require(len(raw) <= MAX_REQUEST_BYTES, "Binding exceeds request bound")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate binding field")
            result[key] = value
        return result
    def constant(_):
        raise ContractError("Nonfinite binding value")
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ContractError("Invalid binding JSON") from None
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        require(count <= 100_000 and depth <= 24, "Binding structure exceeds bound")
        if type(item) is float:
            require(math.isfinite(item), "Nonfinite binding value")
        elif type(item) is dict:
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
    require(type(value) is dict, "Binding must be an object")
    return value


def _identity(blob, record, label):
    _blob(blob, label)
    require(type(record) is dict and set(record) == {"sha256", "size_bytes"},
            f"Invalid accepted {label} identity")
    require_digest(record["sha256"])
    require(type(record["size_bytes"]) is int and record["size_bytes"] == len(blob)
            and record["sha256"] == _sha(blob), f"Accepted {label} bytes differ")


def _parent(parent_checkpoint, parent_manifest):
    _blob(parent_checkpoint, "parent checkpoint")
    _blob(parent_manifest, "parent manifest")
    require(_sha(parent_checkpoint) == tiny.PARENT_CHECKPOINT_SHA
            and _sha(parent_manifest) == tiny.PARENT_MANIFEST_SHA,
            "Parent bytes differ from the qualified immutable source")


def _training(training_data, training_identity):
    _blob(training_data, "training data")
    require_digest(training_identity)
    # Data interpretation is independent of checkpoint deserialization. This
    # validates the exact training partition and its ordinary-array oracle.
    _split(training_data, "train", training_identity)


def _split(blob, name, identity):
    count = SPLITS[name][1]
    # Reuse the qualified bounded header check; a small ZIP can otherwise claim
    # an enormous NPY shape before decode_split checks partition semantics.
    _bounded_npz(blob, {
        "snapshots": ((count, 8, 2), "float64"), "ids": ((count, 2), "int64"),
        "values": ((count, 2, 2), "float64"), "valid": ((count, 3), "bool"),
        "gold": ((count, 3, 8, 2), "float64"),
    })
    return decode_split(blob, name=name, expected_identity=identity)


def _development(evaluation_data, evaluation_identity):
    require((evaluation_data is None) == (evaluation_identity is None),
            "Supply both development bytes and identity, or neither")
    if evaluation_data is None:
        split = generate_split("dev")
        return encode_split(split), split.identity
    _blob(evaluation_data, "development data")
    require_digest(evaluation_identity)
    _split(evaluation_data, "dev", evaluation_identity)
    return evaluation_data, evaluation_identity


def _source(source_model, checkpoint, binding_bytes, training_data):
    require(isinstance(source_model, Mapping), "Accepted source model data required")
    model = dict(source_model)
    schema = model.get("schema_version")
    profile = model.get("acceptance_profile")
    require(type(schema) is int and ((schema == 1 and profile == "tiny_structural_load_v1")
            or (schema == 2 and profile == "tiny_structural_lineage_v2"))
            and model.get("backend") == tiny.BACKEND
            and model.get("structural_checker_profile") == "tiny_local_structure_v1"
            and model.get("scientific_claim") is False
            and model.get("restart_equivalence_established") is False,
            "Source is outside the accepted tiny structural profile")
    model_id = model.get("model_id")
    require(type(model_id) is str and _ID.fullmatch(model_id), "Invalid accepted source model ID")
    _identity(checkpoint, model.get("checkpoint"), "checkpoint")
    _identity(binding_bytes, model.get("binding"), "binding")
    _identity(training_data, model.get("training_data"), "training data")
    binding = _json_object(binding_bytes)
    reset = binding.get("optimizer_policy") == "reset_for_new_intervention"
    require(set(binding) == _BINDING_FIELDS | ({"parent_completed_updates"} if reset else set()),
            "Source binding field set differs from the qualified numerical profile")
    matches = {
        "backend": "backend", "arm": "arm", "plan_digest": "numerical_plan_digest",
        "intervention_id": "intervention_id", "parent_model_id": "parent_model_label",
        "training_data_digest": "training_data_digest", "layout_digest": "layout_digest",
        "frozen_representation_digest": "frozen_representation_digest", "runtime_digest": "runtime_digest",
        "optimizer_policy": "optimizer_policy", "sampler_start_cursor": "sampler_start_cursor",
        "parent_checkpoint_sha256": "ancestor_checkpoint_sha256", "parent_manifest_sha256": "ancestor_manifest_sha256",
        "parent_tensor_digest": "parent_tensor_digest",
    }
    require(all(binding[name] == model.get(field) for name, field in matches.items()),
            "Accepted model metadata differs from its exact binding")
    for name in ("plan_digest", "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256",
                 "training_data_digest", "frozen_representation_digest", "layout_digest", "runtime_digest"):
        require_digest(binding[name])
    require_digest(model.get("tensor_digest"))
    _label(binding["intervention_id"], "intervention label")
    _label(binding["parent_model_id"], "parent label")
    require(type(binding["schema_version"]) is int and binding["schema_version"] == 1
            and binding["backend"] == tiny.BACKEND and binding["arm"] in {"residual", "dense"}
            and type(binding["batch_size"]) is int and binding["batch_size"] == tiny.BATCH_SIZE
            and binding["head_seed"] == tiny.HEAD_SEED and binding["sampler_seed"] == tiny.SAMPLER_SEED
            and binding["objective"] == tiny.OBJECTIVE and binding["optimizer"] == _OPTIMIZER
            and model.get("batch_size") == tiny.BATCH_SIZE and model.get("optimizer_algorithm") == "Adam",
            "Source numerical objective, initialization or optimizer differs")
    if reset:
        require(type(binding["parent_completed_updates"]) is int and binding["parent_completed_updates"] == 2048
                and binding["learning_rate"] in {0.001, 0.0005}
                and binding["max_updates"] == 8 and binding["sampler_start_cursor"] == 2048 * tiny.BATCH_SIZE,
                "Reset source boundary differs")
    else:
        require(binding["optimizer_policy"] == "continue" and binding["learning_rate"] == 0.001
                and binding["max_updates"] == tiny.MAX_UPDATES and binding["sampler_start_cursor"] == 0,
                "Continuation source policy differs")
    maximum = _integer(binding["max_updates"], 1, tiny.MAX_UPDATES, "source maximum updates")
    boundary = _integer(model.get("completed_updates"), 0, maximum, "source completed updates")
    cursor = _integer(model.get("sampler_cursor"), 0, tiny.MAX_UPDATES * tiny.BATCH_SIZE + 512, "source cursor")
    require(model.get("checkpoint_slot") == f"checkpoint_{boundary}"
            and cursor == binding["sampler_start_cursor"] + boundary * tiny.BATCH_SIZE,
            "Accepted source checkpoint boundary or cursor differs")
    _training(training_data, binding["training_data_digest"])
    return model, binding


def _slots(operation, *, start=0, updates=0, optimizer_policy="continue"):
    if operation == "evaluate":
        return ["predictions", "evaluation", "manifest", "local_checker", "adapter_result"]
    final = start + updates
    boundaries = {final} | ({0} if operation in {"initialize", "fork"} else set())
    if optimizer_policy == "continue":
        boundaries.update(boundary for boundary in tiny.CHECKPOINT_BOUNDARIES if start < boundary <= final)
    return ([f"{prefix}_{boundary}" for boundary in sorted(boundaries) for prefix in ("checkpoint", "load_receipt")]
            + ["binding", "training", "manifest", "local_checker", "adapter_result"])


def _package(operation, inputs, parameters, *, adapter_release_sha256, grant_ids, timeout_seconds,
             source_model=None, start=0, optimizer_policy="continue", output_maximum_bytes=None):
    require_digest(adapter_release_sha256)
    _integer(timeout_seconds, 1, 3600, "timeout seconds")
    require(isinstance(grant_ids, Mapping) and set(grant_ids) == set(inputs), "Grant names must exactly cover input roles")
    names = list(grant_ids.values())
    require(all(type(name) is str and _ID.fullmatch(name) for name in names)
            and len(names) == len(set(names)), "Input grants must have unique valid names")
    owned = {role: _blob(blob, role) for role, blob in sorted(inputs.items())}
    refs = [{"name": role, "path": role + ".artifact", "sha": _sha(blob)} for role, blob in owned.items()]
    request = canonical_json({"schema_version": 1, "backend": tiny.BACKEND, "operation": operation,
                              "files": refs, "parameters": parameters})
    require(len(request) <= MAX_REQUEST_BYTES and sum(map(len, owned.values())) + len(request) <= MAX_INPUT_BYTES,
            "Request and input bytes exceed the fixed bridge bound")
    slots = _slots(operation, start=start, updates=parameters.get("updates", 0), optimizer_policy=optimizer_policy)
    limits = dict(output_maximum_bytes or {})
    require(set(limits) <= set(slots), "Output limits name an unproduced slot")
    outputs = [{"slot": slot, "maximum_bytes": _integer(limits.get(slot, DEFAULT_SLOT_BYTES), 1, MAX_SLOT_BYTES, "output slot bound"),
                "required_on_success": True} for slot in slots]
    require(len(outputs) <= 16 and sum(row["maximum_bytes"] for row in outputs) <= MAX_OUTPUT_BYTES,
            "Complete output contract exceeds the fixed bound")
    instrument = canonical_json({"schema_version": 1, "profile": "tiny_revision_cpu_v1",
        "adapter_release_sha256": adapter_release_sha256, "timeout_seconds": timeout_seconds,
        "inputs": [{"role": role, "artifact_sha256": _sha(blob), "size_bytes": len(blob), "grant_id": grant_ids[role]}
                   for role, blob in owned.items()], "outputs": outputs})
    require(len(instrument) <= MAX_INSTRUMENT_BYTES, "Instrument exceeds the fixed byte bound")
    source = None if source_model is None else {
        "checkpoint_sha256": source_model["checkpoint"]["sha256"],
        "binding_sha256": source_model["binding"]["sha256"],
        "tensor_digest": source_model["tensor_digest"], "completed_updates": source_model["completed_updates"],
        "sampler_cursor": source_model["sampler_cursor"],
    }
    specification = canonical_json({"schema_version": 1, "kind": "tiny_revision_numerical_v1",
        "backend": tiny.BACKEND, "operation": operation, "request_sha256": _sha(request),
        "adapter_release_sha256": adapter_release_sha256, "source_model_content": source})
    return Package(request, specification, instrument, MappingProxyType(owned),
                   None if source_model is None else source_model["model_id"])


def initialize(*, parent_checkpoint, parent_manifest, training_data, training_identity, arm,
               plan_digest, intervention_id, parent_model_id, adapter_release_sha256, grant_ids,
               updates=4096, timeout_seconds=3600, output_maximum_bytes=None):
    _parent(parent_checkpoint, parent_manifest)
    _training(training_data, training_identity)
    require(arm in {"residual", "dense"}, "Unknown tiny arm")
    require_digest(plan_digest)
    _label(intervention_id, "intervention label")
    _label(parent_model_id, "parent label")
    _integer(updates, 0, tiny.MAX_UPDATES, "initialization updates")
    return _package("initialize", {"parent_checkpoint": parent_checkpoint, "parent_manifest": parent_manifest, "training_data": training_data},
        {"training_identity": training_identity, "arm": arm, "plan_digest": plan_digest,
         "intervention_id": intervention_id, "parent_model_id": parent_model_id, "updates": updates},
        adapter_release_sha256=adapter_release_sha256, grant_ids=grant_ids, timeout_seconds=timeout_seconds,
        output_maximum_bytes=output_maximum_bytes)


def train(*, source_model, checkpoint, binding_bytes, training_data, adapter_release_sha256,
          grant_ids, updates=None, timeout_seconds=3600, output_maximum_bytes=None):
    model, binding = _source(source_model, checkpoint, binding_bytes, training_data)
    remaining = binding["max_updates"] - model["completed_updates"]
    updates = remaining if updates is None else updates
    _integer(updates, 1, remaining, "continuation updates")
    return _package("train", {"checkpoint": checkpoint, "training_data": training_data},
        {"training_identity": binding["training_data_digest"], "expected_binding": binding, "updates": updates},
        adapter_release_sha256=adapter_release_sha256, grant_ids=grant_ids, timeout_seconds=timeout_seconds,
        source_model=model, start=model["completed_updates"], optimizer_policy=binding["optimizer_policy"],
        output_maximum_bytes=output_maximum_bytes)


def fork_reset(*, source_model, checkpoint, binding_bytes, training_data, plan_digest, intervention_id,
               parent_model_id, learning_rate, adapter_release_sha256, grant_ids,
               updates=8, timeout_seconds=3600, output_maximum_bytes=None):
    model, binding = _source(source_model, checkpoint, binding_bytes, training_data)
    require(model["completed_updates"] == 2048 and binding["optimizer_policy"] == "continue",
            "Reset fork requires the original update-2048 boundary")
    require_digest(plan_digest)
    _label(intervention_id, "new intervention label")
    _label(parent_model_id, "new parent label")
    require(all(value != binding[name] for name, value in (("plan_digest", plan_digest),
            ("intervention_id", intervention_id), ("parent_model_id", parent_model_id))),
            "Reset fork requires distinct plan, intervention and parent labels")
    require(type(learning_rate) in {int, float} and learning_rate in {0.001, 0.0005}, "Unsupported reset learning rate")
    _integer(updates, 0, 8, "reset updates")
    return _package("fork", {"checkpoint": checkpoint, "training_data": training_data},
        {"training_identity": binding["training_data_digest"], "expected_binding": binding, "updates": updates,
         "plan_digest": plan_digest, "intervention_id": intervention_id, "parent_model_id": parent_model_id,
         "learning_rate": learning_rate}, adapter_release_sha256=adapter_release_sha256,
        grant_ids=grant_ids, timeout_seconds=timeout_seconds, source_model=model,
        optimizer_policy="reset_for_new_intervention", output_maximum_bytes=output_maximum_bytes)


def evaluate_development(*, source_model, checkpoint, binding_bytes, training_data,
                         adapter_release_sha256, grant_ids, evaluation_data=None, evaluation_identity=None,
                         timeout_seconds=3600, output_maximum_bytes=None):
    model, binding = _source(source_model, checkpoint, binding_bytes, training_data)
    data, identity = _development(evaluation_data, evaluation_identity)
    return _package("evaluate", {"checkpoint": checkpoint, "training_data": training_data, "evaluation_data": data},
        {"training_identity": binding["training_data_digest"], "expected_binding": binding,
         "evaluation_name": "dev", "evaluation_identity": identity}, adapter_release_sha256=adapter_release_sha256,
        grant_ids=grant_ids, timeout_seconds=timeout_seconds, source_model=model, output_maximum_bytes=output_maximum_bytes)


def evaluate_parent_development(*, parent_checkpoint, parent_manifest, adapter_release_sha256, grant_ids,
                                evaluation_data=None, evaluation_identity=None, timeout_seconds=3600,
                                output_maximum_bytes=None):
    _parent(parent_checkpoint, parent_manifest)
    data, identity = _development(evaluation_data, evaluation_identity)
    return _package("evaluate", {"parent_checkpoint": parent_checkpoint, "parent_manifest": parent_manifest, "evaluation_data": data},
        {"evaluation_name": "dev", "evaluation_identity": identity}, adapter_release_sha256=adapter_release_sha256,
        grant_ids=grant_ids, timeout_seconds=timeout_seconds, output_maximum_bytes=output_maximum_bytes)
