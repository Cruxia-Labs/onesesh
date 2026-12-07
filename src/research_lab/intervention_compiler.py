"""Pure, coordinator-side compilation of unapproved training drafts.

No imports of runtime, workers, numerical packages or historical code; no I/O.
Trusted context is an authenticated coordinator input, not investigator authority.
Compilation never grants dispatch, proves a load, or makes a scientific claim.
"""
from __future__ import annotations

import json
import math

from .contracts import canonical_json, digest, require_digest, specification_id

BACKEND = "tiny_revision_v1"
WORKER = "research_lab.backends.tiny_worker"
SOURCE_FILES = {"__init__.py", "contracts.py", "backends/__init__.py",
                "backends/tiny_worker.py", "backends/tiny_revision.py", "backends/tiny_data.py"}
PARENT_MANIFEST = "629875cdb2f82d8221af1dab396bc1600a05ad2204f58b05427590db2c6f5d74"
PARENT_CHECKPOINT = "92ff35cb345c4655652a1bc6062669cd8e26d76a8290578346cb7d586c034ebd"
OBJECTIVE = {"addressed_mse": .5, "unrelated_mse": .5, "detached_encoder_teacher_mse": 1.}
OPTIMIZER = {"type": "Adam", "betas": [.9, .999], "eps": 1e-8, "weight_decay": 0.,
             "amsgrad": False, "foreach": False, "fused": False}
RESOURCE_FIELDS = {"max_cost_nusd", "timeout_seconds", "cpu", "memory_mib", "gpu"}
MODEL_FIELDS = {"backend", "parents", "tensor_digest", "runtime_digest", "trainable_scope", "payload",
                "backend_reference", "provenance", "verified_load_receipt", "schema_version"}
BINDING_FIELDS = {"backend", "schema_version", "arm", "plan_digest", "intervention_id", "parent_model_id",
                  "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256", "training_data_digest",
                  "frozen_representation_digest", "layout_digest", "runtime_digest", "head_seed", "sampler_seed",
                  "batch_size", "objective", "optimizer_policy", "learning_rate", "max_updates",
                  "sampler_start_cursor", "optimizer"}
LIMITATIONS = [
    "Pure compilation only: no registration, budget reservation, execution, dispatch grant, or scientific approval.",
    "Trusted metadata is supplied by the coordinator; this function does not verify artifact bytes or execute checkpoint loads.",
    "The coordinator must revalidate exact state, classifications, release pins, financial/history obligations and authorization before dispatch.",
    "Local development only; memory is a planning bound, not an enforced OS sandbox limit.",
    "A later accepted result, verified catalog adoption and explicit evaluation are required; compilation is not a successful research cycle.",
]


class _Refusal(Exception):
    def __init__(self, code, status="refused"):
        self.code, self.status = code, status


def _check(condition, code, *, unsupported=False):
    if not condition:
        raise _Refusal(code, "unsupported" if unsupported else "refused")


def _fields(value, fields):
    _check(type(value) is dict and set(value) == set(fields), "invalid_fields")


def _text(value, maximum=200):
    _check(type(value) is str and 0 < len(value) <= maximum and value.strip()
           and not any(ord(c) < 32 and c not in "\n\t" for c in value), "invalid_text")


def _integer(value, low, high):
    _check(type(value) is int and low <= value <= high, "invalid_integer")


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _prefix(model, prefix):
    values = [s[len(prefix):] for s in model["provenance"] if s.startswith(prefix)]
    _check(len(values) == 1, "ambiguous_catalog_provenance")
    return values[0]


def _catalog_position(model):
    """Read consistent lineage markers, not checkpoint bytes or load proof."""
    binding, plan = _prefix(model, "binding:"), _prefix(model, "plan:")
    require_digest(binding); require_digest(plan)
    intervention = _prefix(model, "intervention:")
    _text(intervention)
    completed = _prefix(model, "completed_updates:")
    _check(completed.isascii() and completed.isdecimal() and len(completed) <= 4
           and str(int(completed)) == completed, "invalid_catalog_update_boundary")
    count = int(completed)
    _integer(count, 0, 4096)
    return {"binding": binding, "plan": plan, "intervention": intervention, "completed": count}


def _artifact(registry, sha, purposes, visibility):
    require_digest(sha)
    row = registry.get(sha)
    _fields(row, {"sha256", "size_bytes", "media_type", "visibility", "purpose"})
    _check(row["sha256"] == sha and row["purpose"] in purposes and row["visibility"] in visibility,
           "artifact_role_not_permitted")
    _integer(row["size_bytes"], 0, 32 * 1024 * 1024)
    _text(row["media_type"], 200)
    return {k: row[k] for k in ("sha256", "size_bytes", "media_type", "visibility")} | {"schema_version": 1}


def _reference(registry, reference, purposes, visibility):
    _fields(reference, {"sha256", "size_bytes", "media_type", "visibility", "schema_version"})
    _check(_same(reference, _artifact(registry, reference["sha256"], purposes, visibility)), "artifact_metadata_mismatch")
    return reference


def _models(models, selected, registry):
    _check(type(models) is dict and 1 <= len(models) <= 64, "bounded_model_lineage_required")
    result, positions, visiting = {}, {}, set()

    def visit(model_id):
        _text(model_id)
        _check(model_id not in visiting, "cyclic_model_lineage")
        if model_id in result:
            return
        model = models.get(model_id)
        _fields(model, MODEL_FIELDS)
        _check(model_id == "model_" + digest(model), "model_identity_mismatch")
        _check(type(model["schema_version"]) is int and model["schema_version"] == 1
               and model["backend"] == BACKEND and model["backend_reference"] is None, "unsupported_model_route", unsupported=True)
        require_digest(model["tensor_digest"]); require_digest(model["runtime_digest"])
        _check(type(model["parents"]) is list and len(model["parents"]) <= 1, "unsupported_parent_lineage", unsupported=True)
        _check(type(model["provenance"]) is list and len(model["provenance"]) <= 64, "invalid_catalog_provenance")
        for entry in model["provenance"]:
            _text(entry, 512)
        _reference(registry, model["payload"], {"checkpoint", "model"}, {"model"})
        _reference(registry, model["verified_load_receipt"], {"load_receipt"}, {"evidence"})
        _check(model["verified_load_receipt"]["media_type"] == "application/json", "load_receipt_media_mismatch")
        if model["parents"]:
            _check("catalog:checkpoint-adoption-v1" in model["provenance"]
                   and "verification:trusted-fixed-worker-load" in model["provenance"]
                   and model["trainable_scope"] == ["updater."], "unverified_catalog_model")
        else:
            _check("catalog:tiny-parent-import-v1" in model["provenance"]
                   and "verification:actual-trusted-deserialization" in model["provenance"]
                   and model["trainable_scope"] == [] and model["payload"]["sha256"] == PARENT_CHECKPOINT,
                   "unverified_root_parent")
            _check(_prefix(model, "parent_manifest:") == PARENT_MANIFEST, "parent_manifest_binding_mismatch")
            require_digest(_prefix(model, "frozen_representation:"))
        visiting.add(model_id)
        for parent_id in model["parents"]:
            visit(parent_id)
        visiting.remove(model_id)
        if model["parents"]:
            position = _catalog_position(model)
            _artifact(registry, position["binding"], {"model"}, {"model"})
            parent_id = model["parents"][0]
            parent_position = positions[parent_id]
            parent = result[parent_id]
            _check(model["runtime_digest"] == parent["runtime_digest"], "catalog_runtime_transition_mismatch")
            if parent_position is None:
                position.update(origin=parent_id, policy="continue", maximum=4096)
            elif position["binding"] == parent_position["binding"]:
                _check(position["plan"] == parent_position["plan"]
                       and position["intervention"] == parent_position["intervention"]
                       and position["completed"] > parent_position["completed"],
                       "catalog_continuation_edge_mismatch")
                position.update({key: parent_position[key] for key in ("origin", "policy", "maximum")})
            else:
                _check(parent_position["policy"] == "continue" and parent_position["completed"] == 2048
                       and position["plan"] != parent_position["plan"]
                       and position["intervention"] != parent_position["intervention"],
                       "catalog_reset_edge_mismatch")
                position.update(origin=parent_id, policy="reset_for_new_intervention", maximum=8)
            _check(position["completed"] <= position["maximum"], "catalog_trajectory_bound_mismatch")
            positions[model_id] = position
        else:
            positions[model_id] = None
        result[model_id] = model
    visit(selected)
    _check(set(result) == set(models), "lineage_has_unrelated_models")
    return result, positions


def _resources(value):
    _fields(value, RESOURCE_FIELDS)
    _integer(value["max_cost_nusd"], 0, 0)
    _integer(value["timeout_seconds"], 1, 3600)
    _integer(value["cpu"], 2, 2)
    _integer(value["memory_mib"], 1, 32768)
    _check(value["gpu"] is None, "gpu_not_supported", unsupported=True)


def _release(release, operation, resources):
    _fields(release, {"schema_version", "release_id", "backend", "worker_module", "execution_boundary",
                      "worker_source_sha256", "source_sha256", "runtime_environment", "expected_runtime_digest",
                      "approved_operations", "resource_caps"})
    _check(type(release["schema_version"]) is int and release["schema_version"] == 1, "unsupported_release_schema")
    _text(release["release_id"])
    _check(release["backend"] == BACKEND and release["worker_module"] == WORKER
           and release["execution_boundary"] == "local_development", "release_route_unavailable", unsupported=True)
    _check(type(release["approved_operations"]) is list and release["approved_operations"]
           and all(type(v) is str and v in {"initialize", "train", "fork"} for v in release["approved_operations"])
           and len(set(release["approved_operations"])) == len(release["approved_operations"]), "invalid_release_operations")
    _check(operation in release["approved_operations"], "operation_not_released", unsupported=True)
    _fields(release["source_sha256"], SOURCE_FILES)
    for sha in release["source_sha256"].values():
        require_digest(sha)
    require_digest(release["expected_runtime_digest"])
    _check(release["worker_source_sha256"] == release["source_sha256"]["backends/tiny_worker.py"], "worker_source_pin_mismatch")
    _fields(release["runtime_environment"], {"python", "interpreter_sha256", "torch", "numpy"})
    require_digest(release["runtime_environment"]["interpreter_sha256"])
    for key in ("python", "torch", "numpy"):
        _text(release["runtime_environment"][key], 100)
    _resources(resources); _resources(release["resource_caps"])
    _check(all(resources[k] <= release["resource_caps"][k] for k in ("timeout_seconds", "cpu", "memory_mib", "max_cost_nusd")),
           "resources_exceed_release", unsupported=True)


def _checkpoint(checkpoint, model, models, positions, registry, runtime_digest, training_identity):
    _fields(checkpoint, {"payload_sha256", "tensor_digest", "runtime_digest", "completed_updates", "sampler_cursor", "binding", "load_receipt"})
    _check(checkpoint["payload_sha256"] == model["payload"]["sha256"]
           and checkpoint["tensor_digest"] == model["tensor_digest"]
           and checkpoint["runtime_digest"] == model["runtime_digest"] == runtime_digest,
           "checkpoint_model_binding_mismatch")
    receipt = {"schema_version": 1, "verified": True, "backend": BACKEND, "tensor_digest": model["tensor_digest"],
               "runtime_digest": runtime_digest, "payload_sha256": checkpoint["payload_sha256"]}
    _check(_same(checkpoint["load_receipt"], receipt)
           and digest(receipt) == model["verified_load_receipt"]["sha256"]
           and len(canonical_json(receipt)) == model["verified_load_receipt"]["size_bytes"], "load_receipt_binding_mismatch")
    _integer(checkpoint["completed_updates"], 0, 4096)
    _integer(checkpoint["sampler_cursor"], 0, 4096 * 64 + 8 * 64)
    binding = checkpoint["binding"]
    if binding is None:
        _check(not model["parents"] and checkpoint["completed_updates"] == 2000
               and checkpoint["sampler_cursor"] == 0, "invalid_imported_parent_boundary")
        return None
    reset = type(binding) is dict and binding.get("optimizer_policy") == "reset_for_new_intervention"
    _fields(binding, BINDING_FIELDS | ({"parent_completed_updates"} if reset else set()))
    _check(type(binding["schema_version"]) is int and binding["schema_version"] == 1
           and binding["backend"] == BACKEND and binding["runtime_digest"] == runtime_digest
           and binding["training_data_digest"] == training_identity, "checkpoint_training_binding_mismatch")
    for key in ("layout_digest", "frozen_representation_digest", "parent_tensor_digest", "parent_checkpoint_sha256",
                "parent_manifest_sha256", "plan_digest"):
        require_digest(binding[key])
    _text(binding["intervention_id"]); _text(binding["parent_model_id"])
    _check(binding["arm"] in {"dense", "residual"} and _same(binding["objective"], OBJECTIVE)
           and _same(binding["optimizer"], OPTIMIZER) and type(binding["head_seed"]) is int and binding["head_seed"] == 26100811
           and type(binding["sampler_seed"]) is int and binding["sampler_seed"] == 26100812
           and type(binding["batch_size"]) is int and binding["batch_size"] == 64, "unsupported_checkpoint_numerics", unsupported=True)
    _integer(binding["max_updates"], 1, 4096); _integer(binding["sampler_start_cursor"], 0, 2048 * 64)
    if reset:
        _check(binding["learning_rate"] in {.001, .0005} and binding["max_updates"] == 8
               and type(binding["parent_completed_updates"]) is int and binding["parent_completed_updates"] == 2048
               and binding["sampler_start_cursor"] == 2048 * 64, "unsupported_reset_binding", unsupported=True)
    else:
        _check(binding["optimizer_policy"] == "continue" and binding["learning_rate"] == .001
               and binding["max_updates"] == 4096 and binding["sampler_start_cursor"] == 0,
               "unsupported_continuation_binding", unsupported=True)
    _check(checkpoint["completed_updates"] <= binding["max_updates"]
           and checkpoint["sampler_cursor"] == binding["sampler_start_cursor"] + checkpoint["completed_updates"] * 64,
           "checkpoint_boundary_mismatch")
    _check(model["parents"] and _prefix(model, "completed_updates:") == str(checkpoint["completed_updates"])
           and _prefix(model, "plan:") == binding["plan_digest"]
           and _prefix(model, "intervention:") == binding["intervention_id"]
           and _prefix(model, "binding:") == digest(binding), "catalog_checkpoint_provenance_mismatch")
    ancestor = models.get(binding["parent_model_id"])
    _check(ancestor is not None and ancestor is not model
           and ancestor["payload"]["sha256"] == binding["parent_checkpoint_sha256"]
           and ancestor["tensor_digest"] == binding["parent_tensor_digest"]
           and binding["parent_manifest_sha256"] == PARENT_MANIFEST,
           "checkpoint_ancestor_binding_mismatch")
    position = positions["model_" + digest(model)]
    _check(position["origin"] == binding["parent_model_id"]
           and position["policy"] == binding["optimizer_policy"]
           and position["maximum"] == binding["max_updates"], "checkpoint_trajectory_origin_mismatch")
    if reset:
        ancestor_position = positions[binding["parent_model_id"]]
        _check(ancestor_position is not None and ancestor_position["policy"] == "continue"
               and ancestor_position["completed"] == binding["parent_completed_updates"] == 2048,
               "reset_ancestor_boundary_mismatch")
    else:
        _check(not ancestor["parents"], "original_trajectory_requires_root_origin")
    roots = [m for m in models.values() if not m["parents"]]
    _check(len(roots) == 1 and binding["frozen_representation_digest"] == _prefix(roots[0], "frozen_representation:"),
           "frozen_representation_binding_mismatch")
    ref = _artifact(registry, digest(binding), {"model"}, {"model"})
    _check(ref["media_type"] == "application/json" and ref["size_bytes"] == len(canonical_json(binding)),
           "checkpoint_binding_metadata_mismatch")
    return binding


def _compile(proposal, context):
    _fields(proposal, {"parent_model_id", "hypothesis", "training"})
    _text(proposal["parent_model_id"]); _text(proposal["hypothesis"], 8192)
    training = proposal["training"]
    _fields(training, {"updates", "learning_rate", "trainable_scope"})
    _integer(training["updates"], 1, 1000000)
    rate = training["learning_rate"]
    _check(type(rate) in {int, float} and 0 < rate <= 1 and math.isfinite(rate), "invalid_learning_rate")
    _check(training["trainable_scope"] == ["updater."], "trainable_scope_not_supported", unsupported=True)
    _fields(context, {"schema_version", "coordinator_head", "proposal_sha256", "mode", "arm", "models", "checkpoint",
                      "artifacts", "training", "evaluation", "evidence", "objective", "resources", "release"})
    _check(type(context["schema_version"]) is int and context["schema_version"] == 1, "unsupported_context_schema")
    require_digest(context["coordinator_head"])
    _check(context["proposal_sha256"] == digest(proposal), "proposal_digest_mismatch")
    mode = context["mode"]
    _check(type(mode) is str and mode in {"initialize", "continue", "fork_reset_optimizer"}, "explicit_mode_required")
    operation = {"initialize": "initialize", "continue": "train", "fork_reset_optimizer": "fork"}[mode]
    _check(context["arm"] in {"dense", "residual"}, "unsupported_arm", unsupported=True)
    release = context["release"]
    _release(release, operation, context["resources"])
    registry = context["artifacts"]
    _check(type(registry) is dict and len(registry) <= 512, "bounded_artifact_registry_required")
    models, positions = _models(context["models"], proposal["parent_model_id"], registry)
    model = models[proposal["parent_model_id"]]
    _fields(context["training"], {"sha256", "identity"})
    training_ref = _artifact(registry, context["training"]["sha256"], {"training"}, {"training"})
    require_digest(context["training"]["identity"])
    _check(_same(context["objective"], OBJECTIVE), "objective_not_supported", unsupported=True)
    evaluation = context["evaluation"]
    _fields(evaluation, {"specification_id", "specification"})
    spec = evaluation["specification"]
    _fields(spec, {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_digest"})
    _check(evaluation["specification_id"] == specification_id(spec), "evaluation_specification_mismatch")
    _check(spec["backend"] == BACKEND and spec["evaluation_name"] == "dev", "evaluation_scope_not_supported", unsupported=True)
    require_digest(spec["evaluation_identity"])
    _check(spec["checker_digest"] == release["source_sha256"]["backends/tiny_revision.py"], "evaluation_checker_mismatch")
    evaluation_ref = _artifact(registry, spec["data_sha256"], {"development"}, {"development"})
    _check(spec["data_sha256"] != training_ref["sha256"] and spec["evaluation_identity"] != context["training"]["identity"],
           "training_evaluation_identity_overlap")
    _check(type(context["evidence"]) is list and 1 <= len(context["evidence"]) <= 32
           and all(type(v) is str for v in context["evidence"])
           and len(set(context["evidence"])) == len(context["evidence"]), "bounded_visible_evidence_required")
    evidence = [_artifact(registry, sha, {"evidence", "development"}, {"evidence", "development"}) for sha in context["evidence"]]
    source = context["checkpoint"]
    binding = _checkpoint(source, model, models, positions, registry, release["expected_runtime_digest"], context["training"]["identity"])
    if mode == "initialize":
        _check(binding is None, "initialize_requires_imported_parent", unsupported=True)
        _check(rate == .001 and training["updates"] <= 4096, "initialization_request_not_supported", unsupported=True)
        _check(_prefix(model, "parent_manifest:") == PARENT_MANIFEST, "parent_manifest_binding_mismatch")
        _artifact(registry, PARENT_MANIFEST, {"evidence", "model"}, {"evidence", "model"})
        start, cursor = 0, 0
    else:
        _check(binding is not None, "checkpoint_required", unsupported=True)
        _check(binding["arm"] == context["arm"], "arm_change_not_supported", unsupported=True)
        if mode == "continue":
            _check(rate == binding["learning_rate"], "continuation_learning_rate_change", unsupported=True)
            _check(training["updates"] <= binding["max_updates"] - source["completed_updates"],
                   "continuation_exceeds_remaining_updates", unsupported=True)
            start, cursor = source["completed_updates"], source["sampler_cursor"]
        else:
            _check(source["completed_updates"] == 2048 and binding["optimizer_policy"] == "continue",
                   "reset_requires_update_2048_checkpoint", unsupported=True)
            _check(training["updates"] <= 8 and rate in {.001, .0005}, "reset_request_not_supported", unsupported=True)
            start, cursor = 0, source["sampler_cursor"]
    # Semantic plan excludes coordinator head/command/session IDs, so a read or
    # transport identifier cannot disguise an identical operation as new work.
    plan = {"schema_version": 1, "kind": "compiled_training_plan", "proposal": proposal, "mode": mode, "arm": context["arm"],
            "models": models, "checkpoint": source, "training": context["training"] | {"artifact": training_ref},
            "evaluation": evaluation | {"artifact": evaluation_ref}, "evidence": sorted(evidence, key=lambda a: a["sha256"]),
            "objective": context["objective"], "resources": context["resources"], "release": release}
    plan_sha = digest(plan)
    intervention_id = "intervention_" + plan_sha
    params = {"training_identity": context["training"]["identity"], "updates": training["updates"]}
    inputs = {"training_data": training_ref["sha256"]}
    if mode == "initialize":
        params.update(arm=context["arm"], plan_digest=plan_sha, intervention_id=intervention_id, parent_model_id=proposal["parent_model_id"])
        inputs.update(parent_manifest=PARENT_MANIFEST, parent_checkpoint=source["payload_sha256"])
    else:
        params["expected_binding"] = binding
        inputs["checkpoint"] = source["payload_sha256"]
        if mode == "fork_reset_optimizer":
            _check(plan_sha != binding["plan_digest"] and intervention_id != binding["intervention_id"]
                   and proposal["parent_model_id"] != binding["parent_model_id"], "reset_requires_new_intervention")
            params.update(plan_digest=plan_sha, intervention_id=intervention_id,
                          parent_model_id=proposal["parent_model_id"], learning_rate=rate)
        else:
            intervention_id = binding["intervention_id"]
    request = {"schema_version": 1, "backend": BACKEND, "operation": operation, "parameters": params,
               "files": [{"name": role, "path": role + ".artifact", "sha": sha} for role, sha in sorted(inputs.items())]}
    final = start + training["updates"]
    checkpoints = {final} | ({0} if mode != "continue" else set())
    if mode != "fork_reset_optimizer" and (binding is None or binding["optimizer_policy"] == "continue"):
        checkpoints |= {n for n in (2048, 4096) if start < n < final}
    return {"plan": plan, "plan_sha256": plan_sha, "request": request, "request_sha256": digest(request),
            "prepare": {"operation": operation, "parameters": params, "inputs": inputs,
                        "timeout_seconds": context["resources"]["timeout_seconds"], "replication": False},
            "required_release": release, "observed_head": context["coordinator_head"],
            "lineage": {"source_model_id": proposal["parent_model_id"], "model_ids": list(models),
                        "intervention_id": intervention_id, "new_intervention": mode != "continue",
                        "optimizer_policy": "reset_for_new_intervention" if mode == "fork_reset_optimizer" else
                            binding["optimizer_policy"] if binding else "continue"},
            "expected_result": {"completed_updates": final, "sampler_cursor": cursor + training["updates"] * 64,
                                "checkpoint_names": [f"checkpoint_{n}" for n in sorted(checkpoints)]},
            "evaluation_followup": {"specification_id": evaluation["specification_id"], "specification": spec,
                                    "requires_accepted_settled_result_and_catalog_adoption": True,
                                    "checkpoint_selection": f"checkpoint_{final}"}}


def compile_training_proposal(proposal, *, trusted_context):
    """Return compiled/refused/unsupported; never authorizes any external effect.

    Inputs must be plain finite JSON and context must originate with the trusted
    coordinator. Untrusted callers cannot promote their own context to authority.
    Output is coordinator-private metadata, not investigator-visible evidence.
    """
    result = {"schema_version": 1, "compiler": "tiny_intervention_compiler_v1", "status": "refused",
              "reason": "invalid_input", "dispatch_authorized": False, "execution_queued": False,
              "scientific_approval": "not granted", "scientific_claim": None, "limitations": list(LIMITATIONS)}
    try:
        raw = canonical_json({"proposal": proposal, "context": trusted_context})
        _check(len(raw) <= 1024 * 1024, "compilation_input_too_large")
        copied = json.loads(raw)
        compiled = _compile(copied["proposal"], copied["context"])
        return {**result, **compiled, "status": "compiled", "reason": "supported_exact_request"}
    except _Refusal as exc:
        result.update(status=exc.status, reason=exc.code)
    except Exception:
        # Never echo investigator text, paths or malformed private metadata.
        pass
    return result
