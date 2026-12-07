"""Version 3: cross-runtime initialization with pinned model-private manifest.

Only bounded JSON metadata is consumed. The coordinator must authenticate owned
proposal/evidence history and current remote catalog/source/financial state.
No runtime, checkpoint loader, provider, filesystem or numerical code is called.
The unchanged scientific schema v2 is prospective: this module does not activate its catalog
reader, reserve money, register/submit work, or authorize execution.
"""
from __future__ import annotations

import json
import math
import re

from .contracts import ArtifactRef, ContractError, ResearchIntervention, ResourceBounds, canonical_json, digest, specification_id
from .intervention_compiler import (BACKEND, BINDING_FIELDS, MODEL_FIELDS, OBJECTIVE, OPTIMIZER,
                                    PARENT_CHECKPOINT, PARENT_MANIFEST, SOURCE_FILES)
from .remote_worker_contracts import INPUT_ROLES, _plain, validate_release
from .remote_intervention_records import validate_owned_association

ORIGIN_FIELDS = frozenset({"schema_version", "session_id", "branch_id", "release_id", "scope_sha256",
    "batch_version", "call_id", "receipt_sha256", "arguments_sha256", "execution_id", "attempt_id", "outcome_id",
    "spec_id", "request_sha256", "request_session_version", "request_state_sha256", "response_received_event_hash",
    "delivery_event_hash", "delivered_basis_sha256"})
CONTEXT_FIELDS = frozenset({"schema_version", "branch_id", "proposal_origin", "mode", "arm", "parent", "artifacts",
    "training", "evaluation", "hypothesis_id", "evidence", "resources", "worker_release", "producer_policy"})
SPEC_FIELDS = frozenset({"schema_version", "kind", "operation", "parent_model_id", "intervention", "plan", "parameters", "inputs"})
RESOURCE_FIELDS = frozenset({"max_cost_nusd", "timeout_seconds", "cpu", "memory_mib", "gpu"})
LOAD_FIELDS = frozenset({"schema_version", "verified", "backend", "tensor_digest", "runtime_digest", "payload_sha256"})
REMOTE_LOAD_FIELDS = LOAD_FIELDS | {"verification_kind", "verifier_runtime_digest", "verifier_runtime", "acceptance_id",
    "outcome_id", "completion_id", "accepted_effect_sha256", "snapshot_sha256", "catalog_anchor_sha256",
    "catalog_release_sha256", "report_sha256", "verification_id", "publication_id", "scientific_association", "limitations"}
REFUSAL = "Remote prospective compilation metadata refused"
LIMITATIONS = [
    "Prospective pure metadata compilation only; no catalog v2 activation, registration, reservation, preparation or dispatch.",
    "Supplied metadata is not authentication; the coordinator must freshly verify owned proposal-time evidence, remote model lineage, financial state and reviewed release pins.",
    "Hypothesis, evidence and evaluation selections are explicit operator compilation choices, not invented investigator authorship.",
    "The semantic numerical-work key is a duplicate guard input, not permission; atomic claim/submission/reservation is outside this compiler.",
    "Partial updates do not complete either required 4096-update trajectory; the 2048 reset fork is a separate at-most-eight-update intervention.",
    "Development follow-up only; confirmation custody, evaluation authority, actual model loading and scientific conclusions remain separate.",
    "Cross-runtime initialization preserves the unchanged parent load runtime; only the new trajectory uses the qualified target runtime. This is not a remote parent-load or serialization-compatibility claim.",
    "The pinned parent manifest keeps its registered model or evidence role; no model-to-evidence disclosure or historical artifact relabeling is authorized.",
]


class _Refused(Exception):
    def __init__(self, reason, unsupported=False):
        self.reason, self.status = reason, "unsupported" if unsupported else "refused"


def _check(condition, reason="invalid_metadata", *, unsupported=False):
    if not condition:
        raise _Refused(reason, unsupported)


def _fields(value, fields):
    _check(type(value) is dict and set(value) == set(fields), "invalid_fields")


def _integer(value, low, high):
    _check(type(value) is int and low <= value <= high, "invalid_integer")


def _text(value, maximum=120):
    _check(type(value) is str and 0 < len(value) <= maximum and bool(value.strip())
           and not any(ord(c) < 32 and c not in "\n\t" for c in value), "invalid_text")


def _id(value):
    _check(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", value) is not None, "invalid_identity")


def _sha(value):
    _check(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None, "invalid_digest")


def _same(left, right):
    return canonical_json(left) == canonical_json(right)


def _origin(value):
    _fields(value, ORIGIN_FIELDS)
    _integer(value["schema_version"], 1, 1)
    for key in ("session_id", "branch_id", "release_id"):
        _id(value[key])
    _text(value["call_id"], 800)
    for key in ("scope_sha256", "receipt_sha256", "arguments_sha256", "request_sha256", "request_state_sha256",
                "response_received_event_hash", "delivery_event_hash", "delivered_basis_sha256"):
        _sha(value[key])
    for key, prefix in (("execution_id", "exec"), ("attempt_id", "attempt"), ("outcome_id", "outcome")):
        _check(type(value[key]) is str and re.fullmatch(prefix + r"_[0-9a-f]{32}", value[key]) is not None,
               "invalid_provider_origin_identity")
    _check(type(value["spec_id"]) is str and value["spec_id"].startswith("spec_"), "invalid_provider_specification")
    _sha(value["spec_id"][5:])
    _integer(value["batch_version"], 1, 10**9)
    _integer(value["request_session_version"], 1, value["batch_version"] - 1)
    return value


def validate_proposal_origin(value):
    """Strict plain origin copy; IDs refer to the producing provider call.

    Shape/hash syntax validation is not ownership, delivery or exposure proof.
    The helper/coordinator must verify every join against retained current state.
    """
    try:
        return _origin(_plain(value))
    except Exception:
        raise ContractError(REFUSAL) from None


def _artifact(registry, sha, purposes, visibility, media=None, ref=None):
    _sha(sha)
    row = registry.get(sha)
    _fields(row, {"sha256", "size_bytes", "media_type", "visibility", "purpose"})
    _integer(row["size_bytes"], 1, 32 * 1024 * 1024)
    _check(row["sha256"] == sha and row["purpose"] in purposes and row["visibility"] == visibility
           and (media is None or row["media_type"] == media), "artifact_role_mismatch")
    _text(row["media_type"], 200)
    reference = {key: row[key] for key in ("sha256", "size_bytes", "media_type", "visibility")} | {"schema_version": 1}
    if ref is not None:
        _fields(ref, reference)
        _integer(ref["schema_version"], 1, 1)
        _check(_same(ref, reference), "artifact_reference_mismatch")
    return reference


def _resources(value, caps=None):
    _fields(value, RESOURCE_FIELDS)
    _integer(value["max_cost_nusd"], 1, 10**15)
    _integer(value["cpu"], 2, 2)
    _integer(value["memory_mib"], 1, 32768)
    _integer(value["timeout_seconds"], 1, 3600)
    _check(value["gpu"] is None, "gpu_not_supported", unsupported=True)
    if caps is not None:
        _check(all(value[key] <= caps["max_cost_nano_usd" if key == "max_cost_nusd" else key]
                   for key in ("max_cost_nusd", "cpu", "memory_mib", "timeout_seconds")), "resources_exceed_remote_release")


def _parent_manifest(registry):
    """Preserve the exact pinned manifest's registered privacy classification."""
    row = registry.get(PARENT_MANIFEST)
    _check(type(row) is dict and (row.get("purpose"), row.get("visibility"))
           in {("evidence", "evidence"), ("model", "model")}, "parent_manifest_role_mismatch")
    return _artifact(registry, PARENT_MANIFEST, {row["purpose"]}, row["visibility"], "application/json")


def _release(context, operation):
    release = validate_release(context["worker_release"])
    _check(operation in release["operations"], "operation_not_released", unsupported=True)
    policy = context["producer_policy"]
    _fields(policy, {"worker_source_sha256", "source_sha256", "runtime_environment", "expected_runtime_digest"})
    _fields(policy["source_sha256"], SOURCE_FILES)
    for name, sha in policy["source_sha256"].items():
        _sha(sha)
        _check(release["source_sha256"].get("research_lab/" + name) == sha, "worker_source_mismatch")
    _check(policy["worker_source_sha256"] == policy["source_sha256"]["backends/tiny_worker.py"], "worker_source_mismatch")
    _sha(policy["expected_runtime_digest"])
    _check(release["runtime_sha256"] == policy["expected_runtime_digest"], "producer_runtime_mismatch")
    environment = policy["runtime_environment"]
    _fields(environment, {"python", "interpreter_sha256", "torch", "numpy"})
    _sha(environment["interpreter_sha256"])
    for key in ("python", "torch", "numpy"):
        _text(environment[key], 1000)
    _resources(context["resources"], release["caps"])
    return release


def _binding(binding, model, training_identity):
    reset = type(binding) is dict and binding.get("optimizer_policy") == "reset_for_new_intervention"
    _fields(binding, BINDING_FIELDS | ({"parent_completed_updates"} if reset else set()))
    _integer(binding["schema_version"], 1, 1)
    _check(binding["backend"] == BACKEND and binding["runtime_digest"] == model["runtime_digest"]
           and binding["training_data_digest"] == training_identity, "binding_identity_mismatch")
    for key in ("layout_digest", "frozen_representation_digest", "parent_tensor_digest", "parent_checkpoint_sha256",
                "parent_manifest_sha256", "plan_digest"):
        _sha(binding[key])
    _check(binding["parent_manifest_sha256"] == PARENT_MANIFEST, "parent_manifest_mismatch")
    _id(binding["parent_model_id"])
    _check(binding["arm"] in {"dense", "residual"} and _same(binding["objective"], OBJECTIVE)
           and _same(binding["optimizer"], OPTIMIZER), "unsupported_numerical_policy", unsupported=True)
    for key, expected in (("head_seed", 26100811), ("sampler_seed", 26100812), ("batch_size", 64)):
        _integer(binding[key], expected, expected)
    _check(type(binding["learning_rate"]) in {int, float}, "invalid_learning_rate")
    if reset:
        _check(binding["learning_rate"] in {.001, .0005}, "unsupported_reset_rate", unsupported=True)
        _integer(binding["max_updates"], 8, 8)
        _integer(binding["parent_completed_updates"], 2048, 2048)
        _integer(binding["sampler_start_cursor"], 2048 * 64, 2048 * 64)
    else:
        _check(binding["optimizer_policy"] == "continue" and binding["learning_rate"] == .001,
               "unsupported_continuation_policy", unsupported=True)
        _integer(binding["max_updates"], 4096, 4096)
        _integer(binding["sampler_start_cursor"], 0, 0)


def _intervention(raw, registry):
    _fields(raw, ResearchIntervention.__dataclass_fields__)
    _integer(raw["schema_version"], 1, 1)
    for key in ("hypothesis_id", "parent_model_id", "evaluation_spec_id"):
        _id(raw[key])
    _sha(raw["runtime_digest"])
    _check(raw["backend"] == BACKEND and _same(raw["objective"], OBJECTIVE), "intervention_policy_mismatch")
    _resources(raw["resources"])
    _artifact(registry, raw["training_data"]["sha256"], {"training"}, "training", "application/x-npz", raw["training_data"])
    _check(type(raw["evidence"]) is list and len(raw["evidence"]) <= 32
           and len({ref["sha256"] for ref in raw["evidence"]}) == len(raw["evidence"]), "invalid_evidence_selection")
    for ref in raw["evidence"]:
        _check(ref["visibility"] in {"evidence", "development"}, "restricted_evidence")
        _artifact(registry, ref["sha256"], {"evidence", "load_receipt"} if ref["visibility"] == "evidence" else {"development"},
                  ref["visibility"], ref=ref)
    value = ResearchIntervention(**{**raw, "evidence": tuple(ArtifactRef(**ref) for ref in raw["evidence"]),
        "training_data": ArtifactRef(**raw["training_data"]), "resources": ResourceBounds(**raw["resources"])})
    _check(_same(value, raw), "intervention_shape_mismatch")
    return value


def _source_request(source, binding, model, registry, completed):
    """Consistency of the retained producing declaration, not authentication."""
    operation, params = source["operation"], source["parameters"]
    fields = {"training_identity", "updates"}
    fields |= ({"arm", "plan_digest", "intervention_id", "parent_model_id"} if operation == "initialize"
               else {"expected_binding"})
    if operation == "fork":
        fields |= {"plan_digest", "intervention_id", "parent_model_id", "learning_rate"}
    _fields(params, fields)
    _check(params["training_identity"] == binding["training_data_digest"], "source_training_identity_mismatch")
    _integer(params["updates"], 1 if operation == "train" else 0, 8 if operation == "fork" else 4096)
    _check(type(source["inputs"]) is list and 1 <= len(source["inputs"]) <= 3, "source_input_mismatch")
    refs, hashes = {}, set()
    for item in source["inputs"]:
        _fields(item, {"name", "path", "role", "sha256", "size_bytes"})
        name = item["name"]
        roles = {"training_data": ({"training"}, "training", "application/x-npz"),
                 "parent_manifest": ({"evidence"}, "evidence", "application/json"),
                 "parent_checkpoint": ({"checkpoint", "model"}, "model", "application/x-pytorch"),
                 "checkpoint": ({"checkpoint", "model"}, "model", "application/x-pytorch")}
        _check(type(name) is str and name in roles and name not in refs and item["sha256"] not in hashes
               and item["path"] == name + ".artifact", "source_input_mismatch")
        ref = (_parent_manifest(registry) if name == "parent_manifest"
               else _artifact(registry, item["sha256"], *roles[name]))
        _check(item["sha256"] == ref["sha256"] and item["role"] == ref["visibility"], "source_input_mismatch")
        _integer(item["size_bytes"], 1, 32 * 1024 * 1024)
        _check(item["size_bytes"] == ref["size_bytes"], "source_input_mismatch")
        refs[name] = ref; hashes.add(item["sha256"])
    expected_roles = {"training_data", "parent_manifest", "parent_checkpoint"} if operation == "initialize" else {"training_data", "checkpoint"}
    _check(set(refs) == expected_roles and _same(refs["training_data"], source["intervention"]["training_data"]), "source_input_mismatch")
    if operation == "train":
        _check(_same(params["expected_binding"], binding), "source_continuation_binding_mismatch")
    else:
        _check(params["plan_digest"] == binding["plan_digest"] and params["intervention_id"] == binding["intervention_id"]
               and params["parent_model_id"] == source["parent_model_id"] == binding["parent_model_id"], "source_lineage_mismatch")
        if operation == "initialize":
            _check(params["arm"] == binding["arm"] and binding["optimizer_policy"] == "continue"
                   and refs["parent_manifest"]["sha256"] == PARENT_MANIFEST
                   and refs["parent_checkpoint"]["sha256"] == binding["parent_checkpoint_sha256"] == PARENT_CHECKPOINT,
                   "source_initialization_mismatch")
        else:
            old = params["expected_binding"]
            _binding(old, model, binding["training_data_digest"])
            _check(old["optimizer_policy"] == "continue" and type(params["learning_rate"]) in {int, float}
                   and params["learning_rate"] in {.001, .0005}, "source_reset_mismatch")
            expected = {**old, "plan_digest": params["plan_digest"], "intervention_id": params["intervention_id"],
                "parent_model_id": source["parent_model_id"], "parent_checkpoint_sha256": refs["checkpoint"]["sha256"],
                "parent_tensor_digest": binding["parent_tensor_digest"], "optimizer_policy": "reset_for_new_intervention",
                "learning_rate": params["learning_rate"], "max_updates": 8, "sampler_start_cursor": 2048 * 64, "parent_completed_updates": 2048}
            _check(_same(binding, expected) and params["plan_digest"] != old["plan_digest"]
                   and params["intervention_id"] != old["intervention_id"], "source_reset_mismatch")
        boundaries = {0, params["updates"]}
        if operation == "initialize":
            boundaries |= {point for point in (2048, 4096) if point < params["updates"]}
        _check(completed in boundaries, "source_checkpoint_boundary_mismatch")


def _parent(context):
    parent, registry = context["parent"], context["artifacts"]
    _fields(parent, {"model", "binding", "load_receipt", "source_specification"})
    model, binding, receipt, source = (parent[key] for key in ("model", "binding", "load_receipt", "source_specification"))
    _fields(model, MODEL_FIELDS | {"id"})
    _integer(model["schema_version"], 1, 1)
    _check(model["id"] == "model_" + digest({key: value for key, value in model.items() if key != "id"})
           and model["backend"] == BACKEND and model["backend_reference"] is None, "model_identity_mismatch")
    _sha(model["tensor_digest"])
    _sha(model["runtime_digest"])
    _check((context["mode"] == "initialize" and binding is None)
           or model["runtime_digest"] == context["producer_policy"]["expected_runtime_digest"], "model_runtime_mismatch")
    _artifact(registry, model["payload"]["sha256"], {"checkpoint", "model"}, "model", "application/x-pytorch", model["payload"])
    ref = _artifact(registry, model["verified_load_receipt"]["sha256"], {"load_receipt"}, "evidence", "application/json",
                    model["verified_load_receipt"])
    _check(digest(receipt) == ref["sha256"] and len(canonical_json(receipt)) == ref["size_bytes"], "load_receipt_digest_mismatch")
    _integer(receipt["schema_version"], 1, 1)
    _check(receipt["verified"] is True and receipt["backend"] == BACKEND and receipt["tensor_digest"] == model["tensor_digest"]
           and receipt["runtime_digest"] == model["runtime_digest"] and receipt["payload_sha256"] == model["payload"]["sha256"],
           "load_receipt_model_mismatch")
    if binding is None:
        _fields(receipt, LOAD_FIELDS)
        _check(source is None and model["parents"] == [] and model["trainable_scope"] == []
               and model["payload"]["sha256"] == PARENT_CHECKPOINT, "unchanged_parent_required")
        entries = model["provenance"]
        _check(type(entries) is list and len(entries) == 7 and type(entries[4]) is str
               and entries[4].startswith("frozen_representation:"), "unchanged_parent_provenance_required")
        _sha(entries[4].split(":", 1)[1])
        _check(entries == ["catalog:tiny-parent-import-v1", "verification:actual-trusted-deserialization",
            "parent_manifest:" + PARENT_MANIFEST, "historical_seed:24092421", entries[4],
            "historical_completed_updates:2000", "role:unchanged-parent-reference"], "unchanged_parent_provenance_required")
        _parent_manifest(registry)
        return model, None, None, 0
    _fields(receipt, REMOTE_LOAD_FIELDS)
    _check(receipt["verification_kind"] == "structural_load_v1" and type(receipt["verifier_runtime"]) is dict
           and bool(receipt["verifier_runtime"])
           and receipt["verifier_runtime_digest"] == digest(receipt["verifier_runtime"]), "remote_structural_receipt_required")
    for field in ("verifier_runtime_digest", "accepted_effect_sha256", "snapshot_sha256", "catalog_anchor_sha256",
                  "catalog_release_sha256", "report_sha256"):
        _sha(receipt[field])
    for field, prefix in (("publication_id", "rcat_"), ("acceptance_id", "racc_"), ("completion_id", "rcomp_"), ("verification_id", "rtv_")):
        _check(type(receipt[field]) is str and receipt[field].startswith(prefix), "invalid_remote_receipt_identity")
        _sha(receipt[field][len(prefix):])
    _id(receipt["outcome_id"])
    _check(type(receipt["limitations"]) is list and all(type(item) is str for item in receipt["limitations"]), "invalid_remote_receipt")
    _binding(binding, model, context["training"]["identity"])
    owned_source = type(source) is dict and type(source.get("schema_version")) is int and source["schema_version"] == 2
    _fields(source, SPEC_FIELDS | ({"branch_id", "proposal_origin"} if owned_source else set()))
    _integer(source["schema_version"], 2 if owned_source else 1, 2 if owned_source else 1)
    _check(source["kind"] == ("remote_operator_training_v2" if owned_source else "remote_operator_training_v1")
           and source["operation"] in {"initialize", "train", "fork"}, "current_remote_source_required")
    association = receipt["scientific_association"]
    _fields(association, {"scientific_spec_sha256", "association", "evidence_rows", "dependencies"} | ({"owned_proposal"} if owned_source else set()))
    _check(association["scientific_spec_sha256"] == digest(source)
           and association["association"] == ("committed_owned_investigator_proposal" if owned_source else "submitted_operator_scientific_specification"), "source_scientific_association_mismatch")
    if owned_source:
        validate_owned_association(association["owned_proposal"], source=source)
    intervention = _intervention(source["intervention"], registry)
    change = {key: binding[key] for key in ("arm", "optimizer_policy", "learning_rate", "max_updates")} | {"trainable_scope": ["updater."]}
    plan = dict(schema_version=1, kind="remote_operator_plan_v1", intervention_id=intervention.id,
                permitted_change=change, objective=OBJECTIVE)
    _check(_same(source["plan"], plan) and digest(plan) == binding["plan_digest"]
           and intervention.id == binding["intervention_id"] and _same(source["intervention"]["permitted_change"], change)
           and source["intervention"]["parent_model_id"] == binding["parent_model_id"]
           and source["intervention"]["runtime_digest"] == binding["runtime_digest"], "source_intervention_binding_mismatch")
    expected_dependencies = {name: dict(id=source["intervention"][name], relationship="declared_dependency")
                             for name in ("hypothesis_id", "evaluation_spec_id")}
    _check(association["dependencies"] == expected_dependencies
           and association["evidence_rows"] == [registry[ref["sha256"]] for ref in source["intervention"]["evidence"]],
           "source_dependency_mismatch")
    _check(model["parents"] == [source["parent_model_id"]] and model["trainable_scope"] == ["updater."], "source_model_parent_mismatch")
    entries = model["provenance"]
    _check(type(entries) is list and len(entries) == 9 and type(entries[-1]) is str
           and re.fullmatch(r"completed_updates:(0|[1-9][0-9]{0,3})", entries[-1]) is not None, "remote_provenance_required")
    completed = int(entries[-1].split(":")[1])
    _integer(completed, 0, binding["max_updates"])
    _check(entries == ["catalog:remote-checkpoint-v1", "verification:remote-structural-load-v1",
        "scientific:owned-investigator-proposal-v2" if owned_source else "scientific:submitted-operator-specification-v1", "remote_publication:" + receipt["publication_id"],
        "remote_acceptance:" + receipt["acceptance_id"], "binding:" + digest(binding),
        "intervention:" + binding["intervention_id"], "plan:" + binding["plan_digest"], entries[-1]], "remote_provenance_required")
    binding_ref = _artifact(registry, digest(binding), {"model"}, "model", "application/json")
    _check(binding_ref["size_bytes"] == len(canonical_json(binding)), "binding_metadata_mismatch")
    _source_request(source, binding, model, registry, completed)
    return model, binding, source, completed


def _compile(proposal, context):
    _fields(proposal, {"parent_model_id", "hypothesis", "training"})
    _id(proposal["parent_model_id"]); _text(proposal["hypothesis"], 8192)
    _fields(proposal["training"], {"updates", "learning_rate", "trainable_scope"})
    updates, rate = proposal["training"]["updates"], proposal["training"]["learning_rate"]
    _integer(updates, 1, 4096)
    _check(type(rate) in {int, float} and math.isfinite(rate) and rate in {.001, .0005}, "unsupported_rate", unsupported=True)
    _check(proposal["training"]["trainable_scope"] == ["updater."], "unsupported_trainable_scope", unsupported=True)
    _fields(context, CONTEXT_FIELDS)
    _integer(context["schema_version"], 1, 1)
    origin = _origin(context["proposal_origin"])
    _check(context["branch_id"] == origin["branch_id"] and origin["arguments_sha256"] == digest(proposal), "owned_proposal_binding_mismatch")
    mode = context["mode"]
    _check(type(mode) is str and mode in {"initialize", "continue", "fork_reset_optimizer"}, "unsupported_mode", unsupported=True)
    _check(context["arm"] in {"dense", "residual"}, "unsupported_arm", unsupported=True)
    operation = {"initialize": "initialize", "continue": "train", "fork_reset_optimizer": "fork"}[mode]
    release = _release(context, operation)
    target_runtime_digest = release["runtime_sha256"]
    registry = context["artifacts"]
    _check(type(registry) is dict and 1 <= len(registry) <= 512, "bounded_registry_required")
    _fields(context["training"], {"sha256", "identity"})
    _sha(context["training"]["identity"])
    training = _artifact(registry, context["training"]["sha256"], {"training"}, "training", "application/x-npz")
    _fields(context["evaluation"], {"specification_id", "specification"})
    evaluation = context["evaluation"]["specification"]
    _fields(evaluation, {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_policy_sha256"})
    _check(evaluation["backend"] == BACKEND and evaluation["evaluation_name"] == "dev", "development_only", unsupported=True)
    _sha(evaluation["evaluation_identity"]); _sha(evaluation["checker_policy_sha256"])
    _check(context["evaluation"]["specification_id"] == specification_id(evaluation), "evaluation_identity_mismatch")
    evaluation_ref = _artifact(registry, evaluation["data_sha256"], {"development"}, "development", "application/x-npz")
    _check(evaluation_ref["sha256"] != training["sha256"] and evaluation["evaluation_identity"] != context["training"]["identity"],
           "training_evaluation_overlap")
    _id(context["hypothesis_id"])
    selected = context["evidence"]
    _check(type(selected) is list and 1 <= len(selected) <= 32 and all(type(item) is str for item in selected)
           and len(set(selected)) == len(selected), "invalid_evidence_selection")
    evidence = []
    for sha in sorted(selected):
        row = registry.get(sha)
        _check(type(row) is dict and row.get("visibility") in {"evidence", "development"}, "restricted_evidence")
        evidence.append(_artifact(registry, sha, {"evidence", "load_receipt"} if row["visibility"] == "evidence" else {"development"}, row["visibility"]))
    model, binding, source, completed = _parent(context)
    _check(proposal["parent_model_id"] == model["id"], "selected_parent_mismatch")
    if mode == "initialize":
        _check(binding is None and rate == .001 and bool(evidence), "initialization_policy_mismatch", unsupported=True)
        start, cursor, maximum, optimizer_policy = 0, 0, 4096, "continue"
    else:
        _check(binding is not None and binding["arm"] == context["arm"], "checkpoint_arm_mismatch", unsupported=True)
        _check(_same(source["intervention"]["training_data"], training), "continuation_training_data_changed")
        if mode == "continue":
            _check(rate == binding["learning_rate"] and updates <= binding["max_updates"] - completed,
                   "continuation_exceeds_policy", unsupported=True)
            start, cursor, maximum = completed, binding["sampler_start_cursor"] + completed * 64, binding["max_updates"]
            optimizer_policy = binding["optimizer_policy"]
        else:
            _check(completed == 2048 and binding["optimizer_policy"] == "continue" and updates <= 8 and bool(evidence),
                   "reset_requires_original_2048_checkpoint", unsupported=True)
            start, cursor, maximum, optimizer_policy = 0, 2048 * 64, 8, "reset_for_new_intervention"
    change = dict(arm=context["arm"], trainable_scope=["updater."], optimizer_policy=optimizer_policy,
                  learning_rate=rate, max_updates=maximum)
    if mode == "continue":
        intervention, plan = source["intervention"], source["plan"]
        # New operator choices explain this proposal; they do not rewrite the
        # original trajectory's scientific dependencies or checkpoint binding.
        _check(all(context["resources"][key] <= intervention["resources"][key]
                   for key in ("max_cost_nusd", "timeout_seconds", "cpu", "memory_mib")), "continuation_resources_exceed_intervention")
    else:
        intervention = json.loads(canonical_json(ResearchIntervention(hypothesis_id=context["hypothesis_id"],
            evidence=tuple(ArtifactRef(**ref) for ref in evidence), parent_model_id=model["id"], backend=BACKEND,
            permitted_change=change, training_data=ArtifactRef(**training), objective=OBJECTIVE,
            resources=ResourceBounds(**context["resources"]), evaluation_spec_id=context["evaluation"]["specification_id"],
            runtime_digest=target_runtime_digest)))
        plan = dict(schema_version=1, kind="remote_operator_plan_v1", intervention_id=specification_id(intervention),
                    permitted_change=change, objective=OBJECTIVE)
    parameters = dict(training_identity=context["training"]["identity"], updates=updates)
    refs = {"training_data": training}
    if mode == "initialize":
        parameters.update(arm=context["arm"], plan_digest=digest(plan), intervention_id=specification_id(intervention), parent_model_id=model["id"])
        refs.update(parent_checkpoint=model["payload"], parent_manifest=_parent_manifest(registry))
    else:
        parameters["expected_binding"] = binding
        refs["checkpoint"] = model["payload"]
        if mode == "fork_reset_optimizer":
            _check(specification_id(intervention) != binding["intervention_id"] and digest(plan) != binding["plan_digest"]
                   and model["id"] != binding["parent_model_id"], "reset_requires_new_intervention")
            parameters.update(plan_digest=digest(plan), intervention_id=specification_id(intervention), parent_model_id=model["id"], learning_rate=rate)
    inputs = [dict(name=name, path=name + ".artifact", role=ref["visibility"] if name == "parent_manifest" else INPUT_ROLES[name], sha256=ref["sha256"], size_bytes=ref["size_bytes"])
              for name, ref in sorted(refs.items())]
    _check(len({item["sha256"] for item in inputs}) == len(inputs)
           and all(item["size_bytes"] <= release["caps"]["file_bytes"] for item in inputs)
           and sum(item["size_bytes"] for item in inputs) <= release["caps"]["total_input_bytes"], "input_release_bounds")
    final = start + updates
    boundaries = {final} | ({0} if mode != "continue" else set())
    if optimizer_policy == "continue":
        boundaries |= {point for point in (2048, 4096) if start < point < final}
    outputs = [dict(name="binding", path="binding.json", role="model"), dict(name="training", path="training.json", role="evidence")]
    for point in sorted(boundaries):
        outputs += [dict(name=f"checkpoint_{point}", path=f"checkpoint-{point:06d}.pt", role="model"),
                    dict(name=f"load_receipt_{point}", path=f"load-receipt-{point:06d}.json", role="evidence")]
    _check(len(outputs) <= release["caps"]["output_files"], "output_release_bounds")
    worker_spec = dict(schema_version=1, release_sha256=digest(release), backend=BACKEND, runtime_sha256=target_runtime_digest,
        operation=operation, parameters=parameters, inputs=inputs, outputs=outputs,
        resources={"max_cost_nano_usd" if key == "max_cost_nusd" else key: value for key, value in context["resources"].items() if key != "gpu"})
    spec = dict(schema_version=2, kind="remote_operator_training_v2", branch_id=context["branch_id"], proposal_origin=origin,
        operation=operation, parent_model_id=model["id"], intervention=intervention, plan=plan, parameters=parameters, inputs=inputs)
    scientific_context = dict(schema_version=2, kind="remote_catalog_training_v2", scientific_spec_sha256=digest(spec),
        branch_id=context["branch_id"], proposal_origin_sha256=digest(origin), parent_model_id=model["id"], operation=operation,
        plan_digest=digest(plan), intervention_id=specification_id(intervention))
    numerical_work = dict(schema_version=1, kind="remote_numerical_work_v1", operation=operation,
        source_payload_sha256=model["payload"]["sha256"], source_tensor_digest=model["tensor_digest"], training_data_sha256=training["sha256"],
        training_identity=context["training"]["identity"], arm=context["arm"], optimizer_policy=optimizer_policy, learning_rate=rate,
        updates=updates, start_completed_updates=start, sampler_start_cursor=cursor, max_updates=maximum,
        objective=OBJECTIVE, optimizer=OPTIMIZER, head_seed=26100811, sampler_seed=26100812, batch_size=64,
        runtime_digest=target_runtime_digest, worker_image_sha256=release["image"].split("@sha256:")[1], worker_source_sha256=release["source_sha256"])
    return dict(scientific_spec=spec, scientific_spec_id=specification_id(spec), scientific_context=scientific_context,
        worker_spec=worker_spec, worker_spec_sha256=digest(worker_spec), semantic_work=numerical_work,
        semantic_work_sha256=digest(numerical_work), context_sha256=digest(context),
        operator_compilation_choices=dict(hypothesis_id=context["hypothesis_id"], evidence=evidence,
            evaluation=context["evaluation"], selection_authorship="operator_selected_not_investigator_authored"),
        expected_result=dict(completed_updates=final, sampler_cursor=cursor + updates * 64,
            checkpoint_names=[f"checkpoint_{point}" for point in sorted(boundaries)], reaches_original_trajectory_end=optimizer_policy == "continue" and final == 4096),
        evaluation_followup=dict(specification_id=context["evaluation"]["specification_id"], specification=evaluation,
            data=evaluation_ref, checkpoint_selection=f"checkpoint_{final}", requires_separate_accepted_catalog_model_and_evaluation_authority=True))


def compile_remote_training_proposal(proposal, *, trusted_context):
    """Compile consistency metadata; caller-supplied context never becomes authority."""
    result = dict(schema_version=1, compiler="remote_intervention_compiler_v3", status="refused", reason="invalid_input",
        dispatch_authorized=False, execution_queued=False, catalog_activation_authorized=False, reservation_authorized=False,
        scientific_approval="not granted", scientific_claim=None, limitations=list(LIMITATIONS))
    try:
        copied = _plain(dict(proposal=proposal, context=trusted_context))
        value = _compile(copied["proposal"], copied["context"])
        return json.loads(canonical_json({**result, **value, "status": "compiled", "reason": "supported_prospective_request"}))
    except _Refused as exc:
        result.update(status=exc.status, reason=exc.reason)
    except Exception:
        pass  # Refusals never echo private context, proposal text or exception details.
    return result
