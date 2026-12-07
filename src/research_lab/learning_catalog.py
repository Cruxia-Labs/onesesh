"""Coordinator-owned model adoption from accepted trusted instrument results.

No schema, dispatch, provider, cloud or campaign logic lives here. Constructors
and imports are inert. All writes use Runtime's existing mutation API.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
import re
from types import MappingProxyType
from typing import ClassVar, Mapping, Protocol

from .contracts import (ArtifactRef, Conflict, ContractError, ModelArtifact,
                        Visibility, canonical_json, digest, require, require_digest)
from .runtime import Runtime


def _json(blob):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    def invalid(_):
        raise ContractError("Nonfinite JSON value")
    try:
        return json.loads(blob, object_pairs_hook=pairs, parse_constant=invalid)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ContractError("Invalid catalog JSON") from exc


def _provenance_value(model, prefix):
    values = [value[len(prefix):] for value in model["provenance"] if value.startswith(prefix)]
    require(len(values) == 1, "Model lacks an unambiguous catalog lineage binding")
    return values[0]


class CheckpointPolicy(Protocol):
    """Trusted installed adapter, supplied by coordinator setup, never requests.

    Future backends may implement this same output protocol and provide their
    own binding validation. A policy is code authority, not investigator data.
    """
    backend: str
    worker_module: str
    worker_source_sha256: str
    source_sha256: Mapping[str, str]
    runtime_environment: Mapping
    expected_runtime_digest: str
    execution_boundary: str
    trainable_scope: tuple[str, ...]

    def validate(self, request, binding, parent, source_binding, manifest) -> set[int]: ...


@dataclass(frozen=True)
class TinyRevisionPolicy:
    """Allowlist one explicitly reviewed fixed worker source revision."""
    worker_source_sha256: str
    source_sha256: Mapping[str, str]
    runtime_environment: Mapping
    expected_runtime_digest: str
    backend: ClassVar[str] = "tiny_revision_v1"
    worker_module: ClassVar[str] = "research_lab.backends.tiny_worker"
    execution_boundary: ClassVar[str] = "local_development"
    trainable_scope: ClassVar[tuple[str, ...]] = ("updater.",)

    def __post_init__(self):
        require_digest(self.worker_source_sha256)
        require_digest(self.expected_runtime_digest)
        required = {"__init__.py", "contracts.py", "backends/__init__.py", "backends/tiny_worker.py",
                    "backends/tiny_revision.py", "backends/tiny_data.py"}
        require(set(self.source_sha256) == required, "Trusted source capsule must bind every imported instrument module")
        for value in self.source_sha256.values():
            require_digest(value)
        require(self.source_sha256["backends/tiny_worker.py"] == self.worker_source_sha256, "Worker/source capsule pins disagree")
        require(set(self.runtime_environment) == {"python", "interpreter_sha256", "torch", "numpy"}, "Incomplete runtime environment pin")
        require_digest(self.runtime_environment["interpreter_sha256"])
        object.__setattr__(self, "source_sha256", MappingProxyType(dict(self.source_sha256)))
        object.__setattr__(self, "runtime_environment", MappingProxyType(dict(self.runtime_environment)))

    def validate(self, request, binding, parent, source_binding, manifest):
        from .local_execution import _validate_request
        files = _validate_request(request)
        params, operation = request["parameters"], request["operation"]
        require(operation in {"initialize", "train", "fork"}, "Evaluation results cannot become learned checkpoints")
        require(binding.get("backend") == self.backend and binding.get("schema_version") == 1,
                "Checkpoint binding backend/schema mismatch")
        require(binding.get("training_data_digest") == params["training_identity"], "Training data identity mismatch")
        for field in ("runtime_digest", "layout_digest", "frozen_representation_digest", "parent_tensor_digest",
                      "parent_checkpoint_sha256", "parent_manifest_sha256", "plan_digest"):
            require_digest(binding.get(field))
        require(isinstance(binding.get("intervention_id"), str) and bool(binding["intervention_id"]),
                "Missing intervention lineage")
        require(parent["backend"] == self.backend, "Parent backend mismatch")
        source_role = "parent_checkpoint" if operation == "initialize" else "checkpoint"
        require(parent["payload"] is not None and parent["payload"]["sha256"] == files[source_role]["sha"],
                "Selected model is not the actual request source")
        require(binding.get("objective") == {"addressed_mse": .5, "unrelated_mse": .5, "detached_encoder_teacher_mse": 1.},
                "Tiny objective changed")
        require(binding.get("head_seed") == 26100811 and binding.get("sampler_seed") == 26100812
                and binding.get("batch_size") == 64, "Tiny randomization changed")
        require(binding.get("optimizer") == {"type": "Adam", "betas": [.9, .999], "eps": 1e-8,
                                             "weight_decay": 0., "amsgrad": False, "foreach": False, "fused": False},
                "Tiny optimizer changed")
        if operation in {"initialize", "fork"}:
            for key in ("plan_digest", "intervention_id", "parent_model_id"):
                require(binding.get(key) == params[key], "Request and checkpoint intervention lineage differ")
            require(params["parent_model_id"] == parent["id"], "Request names a different parent model")
            require(binding["parent_tensor_digest"] == parent["tensor_digest"]
                    and binding["parent_checkpoint_sha256"] == files[source_role]["sha"], "Parent tensor/payload binding differs")
            start = 0
            if operation == "initialize":
                require("catalog:tiny-parent-import-v1" in parent["provenance"], "Initialization requires the verified pinned parent import")
                require(binding["parent_manifest_sha256"] == files["parent_manifest"]["sha"]
                        and _provenance_value(parent, "parent_manifest:") == files["parent_manifest"]["sha"],
                        "Parent manifest binding differs")
                require(binding["frozen_representation_digest"] == _provenance_value(parent, "frozen_representation:"),
                        "Frozen representation differs from the imported parent")
                require(binding.get("arm") == params["arm"] and binding.get("optimizer_policy") == "continue"
                        and binding.get("learning_rate") == .001 and binding.get("max_updates") == 4096
                        and binding.get("sampler_start_cursor") == 0, "Initialization policy mismatch")
            else:
                require(source_binding is not None and source_binding.get("optimizer_policy") == "continue"
                        and _provenance_value(parent, "completed_updates:") == "2048", "Fork parent is not the adopted 2048 checkpoint")
                require(params["plan_digest"] != source_binding["plan_digest"]
                        and params["intervention_id"] != source_binding["intervention_id"], "Fork must be a new intervention")
                expected = {**source_binding, "plan_digest": params["plan_digest"], "intervention_id": params["intervention_id"],
                            "parent_model_id": parent["id"], "parent_checkpoint_sha256": files["checkpoint"]["sha"],
                            "parent_tensor_digest": parent["tensor_digest"], "optimizer_policy": "reset_for_new_intervention",
                            "learning_rate": params["learning_rate"], "max_updates": 8,
                            "sampler_start_cursor": 2048 * 64, "parent_completed_updates": 2048}
                require(params["expected_binding"] == source_binding and binding == expected, "Reset binding differs from its actual source")
        else:
            require(source_binding is not None and binding == source_binding == params["expected_binding"],
                    "Continuation must retain the actual source binding")
            start = int(_provenance_value(parent, "completed_updates:"))
        final = start + params["updates"]
        maximum = binding.get("max_updates")
        require(type(maximum) is int and 0 <= start <= final <= maximum, "Update boundary exceeds the intervention")
        require(manifest["summary"].get("completed_updates") == final
                and manifest["summary"].get("updates_in_request") == params["updates"]
                and manifest["summary"].get("sampler_cursor") == binding["sampler_start_cursor"] + final * 64,
                "Worker update/sampler boundary differs from the request")
        checkpoints = {final}
        if operation in {"initialize", "fork"}:
            checkpoints.add(0)
        if binding.get("optimizer_policy") == "continue":
            checkpoints |= {point for point in (2048, 4096) if start < point < final}
        return checkpoints


class LearningCatalog:
    def __init__(self, runtime: Runtime, *, policies: tuple[CheckpointPolicy, ...] = ()):
        self.runtime = runtime
        self.policies = {(policy.backend, policy.worker_source_sha256): policy for policy in policies}
        require(len(self.policies) == len(policies), "Duplicate trusted worker policy")
        for policy in policies:
            require_digest(policy.worker_source_sha256)

    def _artifact(self, connection, sha256, *, purposes, visibility=None):
        require_digest(sha256)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
        require(row is not None and row["purpose"] in purposes, "Artifact has no authorized producer purpose")
        require(visibility is None or row["visibility"] == visibility, "Artifact visibility mismatch")
        blob = self.runtime.artifacts.read(sha256)
        require(len(blob) == row["size_bytes"], "Artifact size mismatch")
        return ArtifactRef(sha256, row["size_bytes"], row["media_type"], Visibility(row["visibility"])), blob

    def _parent(self, connection, parent_model_id):
        row = self.runtime._row(connection, "models", parent_model_id)
        parent = {"id": row["id"], **_json(row["body"])}
        require(parent.get("payload") is not None and parent.get("verified_load_receipt") is not None,
                "Parent must be a payload model with verified load provenance")
        payload, _ = self._artifact(connection, parent["payload"]["sha256"], purposes={"model", "checkpoint"}, visibility="model")
        receipt, raw = self._artifact(connection, parent["verified_load_receipt"]["sha256"], purposes={"load_receipt"}, visibility="evidence")
        self._check_receipt(_json(raw), payload.sha256, parent["backend"], parent["tensor_digest"], parent["runtime_digest"])
        require(receipt.media_type == "application/json", "Parent load receipt must be JSON")
        source_binding = None
        if "catalog:checkpoint-adoption-v1" in parent["provenance"]:
            _, blob = self._artifact(connection, _provenance_value(parent, "binding:"), purposes={"model"}, visibility="model")
            source_binding = _json(blob)
        return parent, source_binding

    @staticmethod
    def _check_receipt(receipt, payload_sha, backend, tensor_digest, runtime_digest):
        require(receipt == {"schema_version": 1, "verified": True, "backend": backend,
                            "tensor_digest": tensor_digest, "runtime_digest": runtime_digest,
                            "payload_sha256": payload_sha}, "Load receipt does not bind the selected model")
        require(type(receipt["schema_version"]) is int and receipt["verified"] is True, "Invalid load receipt types")
        require_digest(tensor_digest); require_digest(runtime_digest)

    def adopt_checkpoint(self, *, execution_id: str, attempt_id: str, outcome_id: str,
                         checkpoint_name: str, parent_model_id: str, expected_head=None, command_id=None) -> dict:
        """Publish one explicitly selected checkpoint from accepted, settled work."""
        require(isinstance(checkpoint_name, str) and re.fullmatch(r"checkpoint_(0|[1-9][0-9]*)", checkpoint_name) is not None,
                "Exact checkpoint output name required")
        with self.runtime._read() as connection:
            head = self.runtime._head(connection)
            if expected_head is not None and head != expected_head:
                raise Conflict("Expected event head is stale")
            run = self.runtime._row(connection, "executions", execution_id)
            attempt = self.runtime._row(connection, "attempts", attempt_id)
            outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
            require(outcome is not None, "Unknown outcome identity")
            require(attempt["execution_id"] == execution_id and outcome["attempt_id"] == attempt_id,
                    "Execution/attempt/outcome identities disagree")
            require(run["status"] == attempt["status"] == outcome["status"] == "completed"
                    and run["accepted_result_id"] == outcome_id and outcome["accepted"] == 1 and outcome["anomaly"] == 0,
                    "Only the accepted successful result can become a model")
            require(attempt["settled"] == 1 and run["settled_spend_nano_usd"] == 0
                    and run["needs_reconciliation"] == 0 and run["reservation_nano_usd"] == 0
                    and run["original_reservation_nano_usd"] == 0 and run["resource"] == "cpu",
                    "Model adoption requires settled, unambiguous zero-cost local work")
            spec = _json(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            policy = self.policies.get((spec.get("backend"), spec.get("worker_source_sha256")))
            require(policy is not None and spec.get("local_worker") == policy.worker_module
                    and spec.get("execution_boundary") == policy.execution_boundary, "Worker source is not explicitly trusted for adoption")
            require(spec.get("source_sha256") == dict(policy.source_sha256)
                    and spec.get("runtime_environment") == dict(policy.runtime_environment)
                    and spec.get("expected_runtime_digest") == policy.expected_runtime_digest,
                    "Execution source capsule/runtime differs from the trusted release")
            receipt = _json(outcome["receipt"])
            require(receipt.get("executor") == "local-development" and receipt.get("pipeline_status") == "completed"
                    and receipt.get("request_sha256") == spec.get("request_sha256"), "Outcome is not a bound local worker collection")
            manifest_sha = receipt.get("manifest_sha256")
            require_digest(manifest_sha)
            # A receipt-shaped JSON object alone is not a LocalExecutor collection.
            for suffix, field, value in ((f"outcome:{manifest_sha}", "outcome_id", outcome_id),
                                          (f"settle:{manifest_sha}", "execution_id", execution_id)):
                command = connection.execute("SELECT response FROM commands WHERE id=?", (f"local:{attempt_id}:{suffix}",)).fetchone()
                require(command is not None and _json(command[0]).get(field) == value,
                        "Missing durable LocalExecutor collection/settlement command")
            _, request_blob = self._artifact(connection, spec["request_sha256"], purposes={"private_continuation"}, visibility="private_continuation")
            request = _json(request_blob)
            require(request.get("backend") == policy.backend and request.get("operation") == spec.get("operation"),
                    "Specification and serialized request differ")
            _, raw_manifest = self._artifact(connection, manifest_sha, purposes={"private_continuation"}, visibility="private_continuation")
            manifest = _json(raw_manifest)
            require(manifest.get("schema_version") == 1 and manifest.get("complete") is True and manifest.get("error") is None
                    and manifest.get("backend") == policy.backend and manifest.get("operation") == spec["operation"]
                    and manifest.get("request_sha256") == spec["request_sha256"]
                    and manifest.get("worker_source_sha256") == policy.worker_source_sha256,
                    "Manifest is not the accepted trusted worker completion")
            require(type(manifest.get("summary")) is dict and type(manifest.get("outputs")) is list,
                    "Malformed checkpoint completion manifest")
            accepted_artifacts = set(_json(outcome["artifacts"]))
            require(manifest_sha in accepted_artifacts, "Manifest was not part of the accepted outcome")
            outputs, blobs = {}, {}
            for item in manifest["outputs"]:
                name = item.get("name")
                require(isinstance(name, str) and name not in outputs, "Duplicate output name")
                if re.fullmatch(r"checkpoint_(0|[1-9][0-9]*)", name):
                    purpose, visibility, media = "checkpoint", "model", "application/x-pytorch"
                    path = f"checkpoint-{int(name.split('_')[-1]):06d}.pt"
                elif re.fullmatch(r"load_receipt_(0|[1-9][0-9]*)", name):
                    purpose, visibility, media = "load_receipt", "evidence", "application/json"
                    path = f"load-receipt-{int(name.split('_')[-1]):06d}.json"
                else:
                    require(name in {"binding", "training"}, "Unknown checkpoint output")
                    purpose, visibility, media, path = ("model" if name == "binding" else "evidence"), ("model" if name == "binding" else "evidence"), "application/json", name + ".json"
                ref, blob = self._artifact(connection, item.get("sha256"), purposes={purpose}, visibility=visibility)
                require(ref.sha256 in accepted_artifacts and item.get("size_bytes") == ref.size_bytes
                        and item.get("media_type") == ref.media_type == media and item.get("visibility") == visibility
                        and item.get("path") == path, "Output is not bound to its accepted artifact role")
                outputs[name], blobs[name] = ref, blob
            require({"binding", "training", checkpoint_name} <= outputs.keys(), "Selected checkpoint or its binding is missing")
            binding, training = _json(blobs["binding"]), _json(blobs["training"])
            parent, source_binding = self._parent(connection, parent_model_id)
            inspected = spec.get("input_model")
            require(type(inspected) is dict and inspected.get("sha256") == parent["payload"]["sha256"]
                    and inspected.get("tensor_digest") == parent["tensor_digest"],
                    "Prepared source inspection does not match the selected parent")
            require(binding.get("runtime_digest") == policy.expected_runtime_digest,
                    "Model runtime differs from the trusted release")
            if request["operation"] in {"train", "fork"}:
                require(inspected.get("source") == "checkpoint" and inspected.get("binding") == source_binding
                        and str(inspected.get("completed_updates")) == _provenance_value(parent, "completed_updates:"),
                        "Prepared checkpoint inspection differs from catalog lineage")
            else:
                require(inspected.get("source") == "parent_checkpoint" and inspected.get("completed_updates") == 2000
                        and inspected.get("binding") is None, "Prepared parent inspection differs from the pinned reference")
            expected_boundaries = policy.validate(request, binding, parent, source_binding, manifest)
            checkpoints = {int(name.split('_')[-1]) for name in outputs if name.startswith("checkpoint_")}
            receipts = {int(name.split('_')[-1]) for name in outputs if name.startswith("load_receipt_")}
            require(checkpoints == receipts == expected_boundaries, "Checkpoint/load receipt boundaries differ from the request")
            summary = manifest["summary"]
            require(summary.get("binding_digest") == digest(binding) and summary.get("runtime_digest") == binding["runtime_digest"]
                    and summary.get("checkpoint_name") == f"checkpoint_{summary.get('completed_updates')}"
                    and training.get("backend") == policy.backend
                    and training.get("completed_updates") == summary["completed_updates"]
                    and training.get("updates_in_request") == summary["updates_in_request"]
                    and training.get("sampler_cursor") == summary["sampler_cursor"], "Summary/training/checkpoint metadata disagree")
            loaded = {}
            for boundary in checkpoints:
                load = _json(blobs[f"load_receipt_{boundary}"])
                self._check_receipt(load, outputs[f"checkpoint_{boundary}"].sha256, policy.backend,
                                    load.get("tensor_digest"), binding["runtime_digest"])
                loaded[boundary] = load
            require(loaded[summary["completed_updates"]]["tensor_digest"] == summary.get("model_tensor_digest"),
                    "Final tensor digest disagrees with the accepted summary")
            boundary = int(checkpoint_name.split("_")[-1])
            model = ModelArtifact(backend=policy.backend, parents=(parent_model_id,),
                    tensor_digest=loaded[boundary]["tensor_digest"], runtime_digest=binding["runtime_digest"],
                    trainable_scope=policy.trainable_scope, payload=outputs[checkpoint_name], backend_reference=None,
                    verified_load_receipt=outputs[f"load_receipt_{boundary}"],
                    provenance=("catalog:checkpoint-adoption-v1", "verification:trusted-fixed-worker-load",
                                "execution_boundary:" + policy.execution_boundary, "execution:" + execution_id,
                                "attempt:" + attempt_id, "outcome:" + outcome_id, "request:" + spec["request_sha256"],
                                "worker_source:" + policy.worker_source_sha256, "manifest:" + manifest_sha,
                                "source_bundle:" + digest(dict(policy.source_sha256)),
                                "runtime_environment:" + digest(dict(policy.runtime_environment)),
                                "binding:" + outputs["binding"].sha256, "intervention:" + binding["intervention_id"],
                                "plan:" + binding["plan_digest"], "completed_updates:" + str(boundary)))
        result = self.runtime.publish_model(model, expected_head=head,
                                            command_id=command_id or "catalog:adopt:" + model.id)
        return {**result, "execution_id": execution_id, "attempt_id": attempt_id, "outcome_id": outcome_id,
                "checkpoint_name": checkpoint_name, "parent_model_id": parent_model_id,
                "verification": "accepted_trusted_worker_load", "model": json.loads(canonical_json(model))}

    def import_tiny_parent(self, *, manifest_sha256: str, checkpoint_sha256: str,
                           expected_head=None, command_id=None) -> dict:
        """Explicitly verify and import the unchanged pinned copied parent.

        No historical path or dispatcher is opened. This is actual tensor
        deserialization and strict architecture loading, not JSON attestation.
        """
        from .backends import tiny_revision as tiny
        import torch
        require(manifest_sha256 == tiny.PARENT_MANIFEST_SHA and checkpoint_sha256 == tiny.PARENT_CHECKPOINT_SHA,
                "Only the pinned tiny parent can use this import capability")
        with self.runtime._read() as connection:
            head = self.runtime._head(connection)
            if expected_head is not None and expected_head != head:
                raise Conflict("Expected event head is stale")
            _, manifest_blob = self._artifact(connection, manifest_sha256, purposes={"evidence", "model"})
            payload, checkpoint_blob = self._artifact(connection, checkpoint_sha256, purposes={"model", "checkpoint"}, visibility="model")
        manifest = _json(manifest_blob)
        matches = [record for record in manifest["models"] if record["seed"] == tiny.PARENT_SEED]
        require(len(matches) == 1 and matches[0]["checkpoint"] == f"seed-{tiny.PARENT_SEED}-checkpoint.pt"
                and matches[0]["checkpoint_sha256"] == checkpoint_sha256, "Pinned parent manifest/model mismatch")
        stored = torch.load(io.BytesIO(checkpoint_blob), map_location="cpu", weights_only=True)
        require(stored["seed"] == tiny.PARENT_SEED and stored["updates_completed"] == 2000, "Incomplete tiny parent")
        torch.set_num_threads(tiny.THREADS)
        numerical, _ = tiny._construct("dense")
        numerical.load_state_dict(stored["state_dict"], strict=True)
        require(all(value.dtype == torch.float32 and value.device.type == "cpu" and torch.isfinite(value).all()
                    for value in stored["state_dict"].values()), "Invalid parent tensor dtype or values")
        tensor_digest, runtime_digest = tiny.tensor_identity(numerical.state_dict()), digest(tiny.runtime_identity())
        require(tensor_digest == tiny.tensor_identity(stored["state_dict"]), "Parent load changed tensor identity")
        receipt = {"schema_version": 1, "verified": True, "backend": tiny.BACKEND, "tensor_digest": tensor_digest,
                   "runtime_digest": runtime_digest, "payload_sha256": checkpoint_sha256}
        receipt_blob = canonical_json(receipt)
        receipt_sha = hashlib.sha256(receipt_blob).hexdigest()
        # A prior interrupted registration is reusable; publication still CASes
        # against the last observed head and never adopts across an unseen event.
        with self.runtime._read() as connection:
            require(self.runtime._head(connection) == head, "Coordinator changed during parent verification")
            registered = connection.execute("SELECT 1 FROM artifacts WHERE sha256=?", (receipt_sha,)).fetchone()
            if registered:
                load_ref, _ = self._artifact(connection, receipt_sha, purposes={"load_receipt"}, visibility="evidence")
        if not registered:
            record = self.runtime.register_artifact(receipt_blob, purpose="load_receipt", media_type="application/json",
                        expected_head=head, command_id=(command_id + ":load") if command_id else "catalog:parent-load:" + receipt_sha)
            head = record["head"]
            load_ref = ArtifactRef(**record["artifact"])
        model = ModelArtifact(backend=tiny.BACKEND, parents=(), tensor_digest=tensor_digest,
                    runtime_digest=runtime_digest, trainable_scope=(), payload=payload, backend_reference=None,
                    verified_load_receipt=load_ref,
                    provenance=("catalog:tiny-parent-import-v1", "verification:actual-trusted-deserialization",
                                "parent_manifest:" + manifest_sha256, "historical_seed:" + str(tiny.PARENT_SEED),
                                "frozen_representation:" + tiny.frozen_identity(numerical),
                                "historical_completed_updates:2000", "role:unchanged-parent-reference"))
        result = self.runtime.publish_model(model, expected_head=head,
                                            command_id=command_id or "catalog:parent-model:" + model.id)
        return {**result, "verification": "actual_trusted_deserialization", "model": json.loads(canonical_json(model))}
