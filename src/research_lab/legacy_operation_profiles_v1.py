"""Pure, bounded validators for original producer JSON; never a dispatcher.

The pinned sources identify the contract interpreted here, not the historical
producer. The caller must join audited rows and independently verify retained
evidence. No SQL, Runtime, files, callbacks, imports of producers or I/O occur.
Original finite floating-point JSON is hashed with the original codec. Outputs
contain only fixed labels, approved route metadata, validated hashes and counts.
"""
from __future__ import annotations

import hashlib
import math
import re

from .contracts import canonical_json

PROFILE = "legacy_operation_profiles_v1"
MAX_BYTES = 4 * 1024 * 1024
MAX_NODES = 50_000
MAX_DEPTH = 32
MAX_ARTIFACTS = 256

# Static contract identities: loading this module never reads these paths.
SOURCE_CONTRACTS = {
    "investigators.py": "42bdec7f2d6ac65f09f08dd6f21dc29108a011f08e115d6123105bd23075e37a",
    "providers.py": "a56db396e84fcdc0abb89383d49d91c64e734d836001d9ff066b2acc450adbcb",
    "provider_execution.py": "c611928798838d8963871c206b626755894c4b7115f1920fb9b5cc772becdf3f",
    "provider_start_boundary_v1.py": "c46659d578bc27cf6283653548823aaa177af781a5c980f9eef0360ff5d7fb64",
    "local_execution.py": "958aeca69252c82f92ffde6db7f4bdc1c71a5d1bc03476d09f0a34663b71ee14",
    "intervention_director.py": "636acb131ccdf99fab1f10ede6647a3bb8ba70be0e938a718a8a9c999f3d1686",
    "backends/tiny_revision.py": "01f47673f5928038b16aeb2453b6c18639ba13976adc6f1424e7c7539195f8a5",
    "cloud_effects.py": "1898b0503eeeac749a9704003276fedf60833ff8902b3b4f4ef5cd57449ea147",
    "ecr_effects.py": "3b20b42fc8b634320754737322ee78251a05f5f2cc5131dee133ddcbb5f65f79",
    "ecr_control.py": "1993e380dff47dd74375fbe03b18de1157340223666e80849620fbb8016f1744",
    "docker_registry_transfer.py": "8619c816de83d78bac70d1cd1365c7602876d206515aaa1e928db242c3f05e23",
    "docker_registry_transfer_effects.py": "4e7b07c75adb2fb4530a994895c0d66c74394efc5669a90222f653120ecdc06b",
    "docker_registry_transfer_effects_v2.py": "9a893853dc963f4d4c066f10afe00c4e43cf824aade4aed266f5dd9623a427fa",
    "modal_image_effects.py": "1e75e5735b010513eddde91ba220fbbda3ea966a310e6a15ab323d591af0c499",
    "modal_image_import.py": "9adbf63c76524aabb8de98cefb6850b963c4a5b2505af5230357bee61115354d",
    "modal_image_recovery_effects_v1.py": "a8456d2704a1a2311ea8a35f59e36d3aa16500cd9747daed66f143ee2bd76a43",
    "modal_image_completion.py": "483ff1209750e7110773cfde9cee02bb31629472c9e73463ef93fe5bc96929bf",
    "modal_runtime_witness_effects_v2.py": "e5d076dcda5184036d3bff5324c5256addbd41e3ae392b7773e6d3321ee21d6a",
    "modal_runtime_witness_recovery.py": "fcdc11b8ef2402b00890a2ecc296cc48be33d40a232f674dc2603ede7c801c4b",
    "modal_runtime_witness_deployment_v1.py": "f156485a986a5192beab99410ce5283793e73c264e27c755bec3f8a4f1828472",
    "deploy/host011_operator_v1.py": "760477b97c8ba4071f88f8b45909178d5116039524bae2529507090887119faa",
    "deploy/host_identity_existing_v1.py": "47b5928af10457ee6be28cc34d88ef8a3954cc0bcd7257a580ca2b7ccf5dca1a",
    "deploy/host_witness_existing_v1.py": "c0f73d111f003b86c7280a7ba12d32172e1b2d9c6ac35ca0ae0ccb649497b21a",
    "deploy/host_witness_v2.py": "d782ed5916b5c6a610e6fabe9df2a7d14421281ac71777e8bac153d5fcc1497b",
    "deploy/current_cloud_publication_v1/effects.py": "371b47138e98b8a7eaf9b43355e88f1b8c3ca9b674c831f8245c2cc201ed793f",
    "deploy/current_cloud_publication_v2/effects.py": "08dae8e1bc08e1f4386f71906031b93d03adae027f94009d59a66db29fabd0ce",
}

ROUTES = {
    "anthropic_direct": ("claude-fable-5-1", "https://api.anthropic.com/v1/messages", "anthropic_messages_v1"),
    "openrouter_inferencenet": ("moonshotai/kimi-k3", "https://openrouter.ai/api/v1/chat/completions", "openai_chat_v1"),
}
CLOUD_OPERATIONS = frozenset({"lightsail:CreateInstances", "lightsail:CreateDisk", "lightsail:AttachDisk",
    "lightsail:PutInstancePublicPorts", "s3:CreateBucket", "s3:PutPublicAccessBlock",
    "s3:PutBucketOwnershipControls", "s3:PutBucketVersioning", "s3:PutBucketEncryption", "s3:PutBucketPolicy"})
DOCKER_KINDS = frozenset({"docker_registry_transfer_v1", "docker_registry_cloud_transfer_v1", "docker_registry_cloud_transfer_v2"})
LOCAL_SOURCES = frozenset({"__init__.py", "contracts.py", "backends/__init__.py", "backends/tiny_worker.py",
    "backends/tiny_revision.py", "backends/tiny_data.py"})
HOST_EXECUTION = "exec_26b8eeeec125419b98158cdf58fd5c39"
HOST_ATTEMPT = "attempt_28f85d48d65d4740b1aadd23e495d8ed"
HOST_ARN = "arn:aws:lightsail:us-east-2:005535963664:Instance/52022ec3-e064-4cdb-8461-7640ad7008d0"
REGISTRY = "005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker"
SPEC_KINDS = frozenset({"investigator_provider", "cloud_effect", "ecr_control_v1",
    "modal_registry_image_import_v1", "modal_runtime_witness_v2", "additional_existing_host_witness_011"}) | DOCKER_KINDS
OUTCOME_KINDS = frozenset({"provider_dispatch", "investigator_provider_receipt", "cloud_call", "ecr_control",
    "docker_transfer_candidate", "docker_cloud_transfer_candidate", "docker_publication_readback", "docker_publication_readback_v2",
    "root_verified_pre_push_failure_v1", "modal_image_import", "modal_image_app_recovery",
    "root_verified_app_only_import_failure_v1", "verified_image_build_completion_v1", "modal_runtime_witness_v2",
    "modal_runtime_witness_recovery_v1", "root_verified_read_only_witness_failure_v1", "host011_public_witness"})


class _Invalid(ValueError):
    pass


def _need(condition, code="invalid_contract"):
    if not condition:
        raise _Invalid(code)


def _digest(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _bounded(value):
    """Reject custom objects before invoking serialization or their methods."""
    pending, seen, nodes, text = [(value, 0)], set(), 0, 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        _need(nodes <= MAX_NODES and depth <= MAX_DEPTH, "input_bound_exceeded")
        t = type(item)
        if t in (dict, list):
            _need(id(item) not in seen, "aliased_or_cyclic_input")
            seen.add(id(item))
            _need(len(item) <= MAX_NODES, "input_bound_exceeded")
            if t is dict:
                _need(all(type(k) is str for k in item), "non_json_input")
                pending.extend((k, depth + 1) for k in item)
                pending.extend((v, depth + 1) for v in item.values())
            else:
                pending.extend((v, depth + 1) for v in item)
        elif t is str:
            text += len(item.encode("utf-8"))
            _need(text <= MAX_BYTES, "input_bound_exceeded")
        elif t is int:
            _need(item.bit_length() <= 1024, "input_bound_exceeded")
        elif t is float:
            _need(math.isfinite(item), "nonfinite_input")
        else:
            _need(item is None or t is bool, "non_json_input")
    raw = canonical_json(value)
    _need(len(raw) <= MAX_BYTES, "input_bound_exceeded")
    return hashlib.sha256(raw).hexdigest()


def _exact(value, keys):
    _need(type(value) is dict and set(value) == set(keys.split() if type(keys) is str else keys), "field_set_differs")


def _text(value, maximum=200, pattern=None):
    _need(type(value) is str and 0 < len(value) <= maximum and (pattern is None or re.fullmatch(pattern, value)), "invalid_text")


def _hash(value):
    _text(value, 64, r"[0-9a-f]{64}")


def _nullable_hash(value):
    if value is not None:
        _hash(value)


def _id(value, prefix=None):
    _text(value, 128, prefix + r"_[0-9a-f]{32}" if prefix else r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def _integer(value, minimum=0, maximum=2**63 - 1):
    _need(type(value) is int and minimum <= value <= maximum, "invalid_integer")


def _literal(actual, expected):
    _need(type(actual) is type(expected) and actual == expected, "literal_differs")


def _flags(value, **flags):
    for key, expected in flags.items():
        _literal(value[key], expected)


def _boolean(value):
    _need(type(value) is bool, "invalid_boolean")


def _enum(value, choices):
    _need(type(value) is str and value in choices, "unknown_literal")


def _sources(value, exact=None):
    _need(type(value) is dict and 1 <= len(value) <= 256, "invalid_source_map")
    if exact is not None:
        _exact(value, exact)
    for name, sha in value.items():
        _text(name, 256, r"[A-Za-z0-9_.+/-]+")
        _need(not name.startswith("/") and ".." not in name.split("/"), "invalid_source_path")
        _hash(sha)


def _refs(*names):
    return [{"path": name if name.startswith("deploy/") else "src/research_lab/" + name,
             "sha256": SOURCE_CONTRACTS[name]} for name in sorted(set(names))]


def _evidence(role, sha):
    _hash(sha)
    return {"role": role, "sha256": sha}


def _base(value_hash, specification_hash=None):
    return {"schema_version": 1, "profile": PROFILE, "producer_profile": None,
        "disposition": "unsupported", "semantic_schema_valid": False, "value_sha256": value_hash,
        "specification_sha256": specification_hash, "source_contracts": [], "targets": [],
        "required_evidence": [], "identity_requirements": [], "reason_codes": ["unsupported_profile"],
        "trust": {"producer_authenticated": False, "external_liabilities_bounded": False,
                  "target_exclusion_qualified": False, "dispatch_authorized": False}}


def _recognized(result, profile, sources, targets, evidence, reasons=()):
    result.update(producer_profile=profile, disposition="recognized", semantic_schema_valid=True,
        source_contracts=_refs(*sources), targets=targets, required_evidence=evidence,
        reason_codes=["schema_only", *reasons])
    return result


def _failed(result, code, profile=None):
    result.update(producer_profile=profile, disposition="conflicting", semantic_schema_valid=False,
                  targets=[], required_evidence=[], identity_requirements=[], reason_codes=[code])
    return result


def _identity(role, identity, *, execution=None, attempt=None):
    value = {"role": role, "identity_sha256": _digest(identity)}
    if execution is not None:
        value["execution_identity_sha256"] = _digest(execution)
    if attempt is not None:
        value["attempt_identity_sha256"] = _digest(attempt)
    return value


def _spec_identity_requirements(v, result):
    """Requirements for the audited byte mapper, not self-authenticated IDs."""
    kind = v.get("kind")
    if kind == "additional_existing_host_witness_011":
        result["identity_requirements"] = [
            _identity("referenced_execution", v["original_execution_id"]),
            _identity("referenced_attempt", v["original_attempt_id"], execution=v["original_execution_id"])]
    elif kind == "modal_runtime_witness_v2":
        p = v["import_provenance"]
        result["identity_requirements"] = [_identity("referenced_execution", p["execution_id"]),
            _identity("referenced_attempt", p["original_attempt_id"], execution=p["execution_id"]),
            _identity("referenced_attempt", p["recovery_attempt_id"], execution=p["execution_id"])]
        if v["import_observation_id"] is not None:
            result["reason_codes"].append("unresolved_embedded_identity")
    return result


def _model_binding(b, runtime):
    fields = set("backend schema_version arm plan_digest intervention_id parent_model_id parent_checkpoint_sha256 parent_tensor_digest parent_manifest_sha256 training_data_digest frozen_representation_digest layout_digest runtime_digest head_seed sampler_seed batch_size objective optimizer_policy learning_rate max_updates sampler_start_cursor optimizer".split())
    _need(type(b) is dict, "invalid_model_binding")
    reset = b.get("optimizer_policy") == "reset_for_new_intervention"
    _exact(b, fields | ({"parent_completed_updates"} if reset else set()))
    _flags(b, backend="tiny_revision_v1", schema_version=1, head_seed=26100811, sampler_seed=26100812, batch_size=64)
    _enum(b["arm"], {"dense", "residual"})
    for key in ("plan_digest", "parent_checkpoint_sha256", "parent_tensor_digest", "parent_manifest_sha256",
                "training_data_digest", "frozen_representation_digest", "layout_digest", "runtime_digest"):
        _hash(b[key])
    _need(b["runtime_digest"] == runtime, "runtime_binding_differs")
    for key in ("intervention_id", "parent_model_id"):
        _text(b[key])
    _exact(b["objective"], "addressed_mse unrelated_mse detached_encoder_teacher_mse")
    for key, expected in {"addressed_mse": .5, "unrelated_mse": .5, "detached_encoder_teacher_mse": 1.}.items():
        _literal(b["objective"][key], expected)
    _need(canonical_json(b["optimizer"]) == canonical_json({"type": "Adam", "betas": [.9, .999], "eps": 1e-8,
        "weight_decay": 0., "amsgrad": False, "foreach": False, "fused": False}), "optimizer_binding_differs")
    _need(type(b["learning_rate"]) is float, "invalid_learning_rate")
    if reset:
        _flags(b, max_updates=8, parent_completed_updates=2048, sampler_start_cursor=2048 * 64)
        _need(b["learning_rate"] in {.001, .0005}, "invalid_learning_rate")
    else:
        _flags(b, optimizer_policy="continue", max_updates=4096, sampler_start_cursor=0, learning_rate=.001)


def _local_spec(v):
    fields = set("backend operation local_worker request_sha256 worker_source_sha256 source_sha256 runtime_environment expected_runtime_digest input_model timeout_seconds execution_boundary".split())
    _exact(v, fields | ({"branch_id"} if "branch_id" in v else set()))
    _flags(v, backend="tiny_revision_v1", local_worker="research_lab.backends.tiny_worker", execution_boundary="local_development")
    _enum(v["operation"], {"initialize", "train", "evaluate", "fork"})
    if "branch_id" in v:
        _id(v["branch_id"])
    for key in ("request_sha256", "worker_source_sha256", "expected_runtime_digest"):
        _hash(v[key])
    _sources(v["source_sha256"], LOCAL_SOURCES)
    _need(v["worker_source_sha256"] == v["source_sha256"]["backends/tiny_worker.py"], "worker_source_differs")
    env = v["runtime_environment"]
    _exact(env, "python interpreter_sha256 torch numpy")
    _hash(env["interpreter_sha256"])
    for key in ("python", "torch", "numpy"):
        _text(env[key], 1024)
    _integer(v["timeout_seconds"], 1, 3600)
    m = v["input_model"]
    _exact(m, "source sha256 tensor_digest completed_updates sampler_cursor binding")
    _hash(m["sha256"]); _hash(m["tensor_digest"])
    _integer(m["completed_updates"], 0, 4096); _integer(m["sampler_cursor"], 0, 4096 * 128)
    _enum(m["source"], {"checkpoint", "parent_checkpoint"})
    if m["source"] == "parent_checkpoint":
        _need(v["operation"] in {"initialize", "evaluate"}, "operation_input_differs")
        _flags(m, completed_updates=2000, sampler_cursor=0)
        _need(m["binding"] is None and m["sha256"] == "92ff35cb345c4655652a1bc6062669cd8e26d76a8290578346cb7d586c034ebd", "parent_binding_differs")
    else:
        _need(v["operation"] != "initialize", "operation_input_differs")
        _model_binding(m["binding"], v["expected_runtime_digest"])
        _need(m["completed_updates"] <= m["binding"]["max_updates"] and m["sampler_cursor"] == m["binding"]["sampler_start_cursor"] + 64 * m["completed_updates"], "checkpoint_boundary_differs")
    return [{"type": "local_worker", "backend": "tiny_revision_v1", "worker": "research_lab.backends.tiny_worker", "operation": v["operation"]}], [
        _evidence("original_request", v["request_sha256"]), _evidence("original_worker_source", v["worker_source_sha256"]),
        _evidence("original_input_model", m["sha256"]), _evidence("original_source_map", _digest(v["source_sha256"]))]


def _modal_id(value, prefix):
    _text(value, 123, prefix + r"-[A-Za-z0-9_-]{1,120}")


def _registry_image(value):
    _text(value, 512, r"[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}")


def _modal_config(c, witness=False):
    _exact(c, "app_name environment_name mode expected_app_id expected_function_id" if witness else "app_name environment_name registry_image expected_app_id create_if_missing")
    for key in ("app_name", "environment_name"):
        _text(c[key], 63, r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
    if witness:
        _enum(c["mode"], {"create", "existing"})
        if c["mode"] == "create":
            _need(c["expected_app_id"] is None and c["expected_function_id"] is None, "create_identity_differs")
        else:
            _modal_id(c["expected_app_id"], "ap"); _modal_id(c["expected_function_id"], "fu")
    else:
        _registry_image(c["registry_image"]); _boolean(c["create_if_missing"])
        if c["create_if_missing"]:
            _need(c["expected_app_id"] is None, "create_identity_differs")
        else:
            _modal_id(c["expected_app_id"], "ap")


def _provenance(p):
    _exact(p, "execution_id original_attempt_id recovery_attempt_id app_id image_id account_scope_sha256 environment_name registry_image original_manifest_sha256 recovery_manifest_sha256 observation_manifest_sha256 image_qualified")
    _id(p["execution_id"], "exec")
    _id(p["original_attempt_id"], "attempt"); _id(p["recovery_attempt_id"], "attempt")
    _need(p["original_attempt_id"] != p["recovery_attempt_id"], "attempt_identity_differs")
    _modal_id(p["app_id"], "ap"); _modal_id(p["image_id"], "im")
    _text(p["environment_name"], 63, r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
    _registry_image(p["registry_image"])
    for key in ("account_scope_sha256", "original_manifest_sha256", "recovery_manifest_sha256"):
        _hash(p[key])
    _nullable_hash(p["observation_manifest_sha256"]); _literal(p["image_qualified"], False)


def _spec(v, result):
    kind = v.get("kind")
    if kind is None:
        targets, evidence = _local_spec(v)
        return _recognized(result, "local_tiny_spec_v1", ("local_execution.py", "intervention_director.py", "backends/tiny_revision.py"), targets, evidence)
    if kind == "investigator_provider":
        _exact(v, "kind session_id session_version route model endpoint continuation_format request_sha256 release_id release_source_digest")
        for key in ("session_id", "release_id"):
            _text(v[key], 120, r"[A-Za-z0-9_.-]{1,120}")
        _integer(v["session_version"]); _enum(v["route"], ROUTES)
        _need((v["model"], v["endpoint"], v["continuation_format"]) == ROUTES[v["route"]], "route_binding_differs")
        _hash(v["request_sha256"]); _hash(v["release_source_digest"])
        return _recognized(result, kind, ("investigators.py", "providers.py"), [{"type": "provider_route", "route": v["route"],
            "model": v["model"], "continuation_format": v["continuation_format"], "session_sha256": _digest(v["session_id"])}],
            [_evidence("original_request", v["request_sha256"]), _evidence("original_release_source_map", v["release_source_digest"])])
    _literal(v.get("schema_version"), 2 if kind == "modal_runtime_witness_v2" else 1)
    if kind == "cloud_effect":
        _exact(v, "schema_version kind account_id region operation request_sha256")
        _text(v["account_id"], 12, r"[0-9]{12}"); _literal(v["region"], "us-east-2")
        _enum(v["operation"], CLOUD_OPERATIONS); _hash(v["request_sha256"])
        return _recognized(result, kind, ("cloud_effects.py",), [{"type": "aws_request", "account_sha256": _digest(v["account_id"]),
            "region": "us-east-2", "operation": v["operation"]}], [_evidence("original_request", v["request_sha256"])])
    if kind == "ecr_control_v1":
        _exact(v, "schema_version kind operation operation_id target image_digest")
        _enum(v["operation"], {"create_repository", "describe_repository", "read_image", "issue_token"})
        if v["operation"] == "create_repository":
            _need(v["operation_id"] is None, "operation_identity_differs")
        else:
            _id(v["operation_id"])
        t = v["target"]; _exact(t, "account_id principal_arn region repository")
        _text(t["account_id"], 12, r"[0-9]{12}")
        _flags(t, region="us-east-2", repository="research-lab-alpha-worker")
        _text(t["principal_arn"], 170, r"arn:aws:iam::" + t["account_id"] + r":user/[A-Za-z0-9+=,.@_/-]{1,128}")
        if v["operation"] == "read_image":
            _text(v["image_digest"], 71, r"sha256:[0-9a-f]{64}")
        else:
            _need(v["image_digest"] is None, "image_identity_differs")
        return _recognized(result, kind, ("ecr_effects.py", "ecr_control.py"), [{"type": "ecr_repository", "operation": v["operation"],
            "target_sha256": _digest(t), "account_sha256": _digest(t["account_id"]), "principal_sha256": _digest(t["principal_arn"]),
            "region": "us-east-2", "repository": "research-lab-alpha-worker", "image_sha256": v["image_digest"][7:] if v["image_digest"] else None}], [])
    if kind in DOCKER_KINDS:
        _exact(v, "schema_version kind source_image_id manifest_digest destination")
        for key in ("source_image_id", "manifest_digest"):
            _text(v[key], 71, r"sha256:[0-9a-f]{64}")
        _literal(v["destination"], REGISTRY + ":transfer-" + v["manifest_digest"][7:])
        source = "docker_registry_transfer_effects.py" if kind == "docker_registry_transfer_v1" else "deploy/current_cloud_publication_" + kind[-2:] + "/effects.py"
        return _recognized(result, kind, (source, "docker_registry_transfer.py"), [{"type": "registry_transfer", "destination_sha256": _digest(v["destination"]),
            "source_image_sha256": v["source_image_id"][7:], "manifest_sha256": v["manifest_digest"][7:]}], [])
    if kind == "modal_registry_image_import_v1":
        _exact(v, "schema_version kind account_scope_sha256 config source_sha256")
        _hash(v["account_scope_sha256"]); _sources(v["source_sha256"]); _modal_config(v["config"])
        return _recognized(result, kind, ("modal_image_effects.py", "modal_image_import.py"), [{"type": "modal_import", "account_scope_sha256": v["account_scope_sha256"],
            "config_sha256": _digest(v["config"]), "registry_image_sha256": _digest(v["config"]["registry_image"])}], [_evidence("original_source_map", _digest(v["source_sha256"]))])
    if kind == "modal_runtime_witness_v2":
        _exact(v, "schema_version kind account_scope_sha256 import_execution_id import_manifest_sha256 recovery_manifest_sha256 import_observation_id registry_image build_manifest_sha256 config source_sha256 import_provenance")
        _hash(v["account_scope_sha256"]); _id(v["import_execution_id"], "exec")
        if v["import_observation_id"] is not None:
            _id(v["import_observation_id"])
        for key in ("import_manifest_sha256", "recovery_manifest_sha256", "build_manifest_sha256"):
            _hash(v[key])
        _registry_image(v["registry_image"]); _sources(v["source_sha256"]); _modal_config(v["config"], True)
        p = v["import_provenance"]; _provenance(p)
        _need(p["execution_id"] == v["import_execution_id"] and p["account_scope_sha256"] == v["account_scope_sha256"]
            and p["environment_name"] == v["config"]["environment_name"] and p["registry_image"] == v["registry_image"]
            and p["original_manifest_sha256"] == v["import_manifest_sha256"] and p["recovery_manifest_sha256"] == v["recovery_manifest_sha256"], "import_owner_differs")
        return _recognized(result, kind, ("modal_runtime_witness_effects_v2.py", "modal_runtime_witness_deployment_v1.py", "modal_image_recovery_effects_v1.py"),
            [{"type": "modal_witness", "account_scope_sha256": v["account_scope_sha256"], "config_sha256": _digest(v["config"]), "import_execution_sha256": _digest(v["import_execution_id"])}],
            [_evidence(key, v[key]) for key in ("import_manifest_sha256", "recovery_manifest_sha256", "build_manifest_sha256")])
    _exact(v, "schema_version kind original_execution_id original_attempt_id instance_arn")
    _flags(v, original_execution_id=HOST_EXECUTION, original_attempt_id=HOST_ATTEMPT, instance_arn=HOST_ARN)
    return _recognized(result, kind, ("deploy/host011_operator_v1.py", "deploy/host_identity_existing_v1.py"),
        [{"type": "existing_host_witness", "instance_arn_sha256": _digest(HOST_ARN), "original_execution_sha256": _digest(HOST_EXECUTION)}], [])


def classify_specification(value: object) -> dict:
    result = _base(None)
    try:
        result["value_sha256"] = _bounded(value)
        if type(value) is not dict:
            return result
        kind = value.get("kind")
        local = kind is None and (value.get("backend") == "tiny_revision_v1" or value.get("local_worker") == "research_lab.backends.tiny_worker")
        if not local and not (type(kind) is str and kind in SPEC_KINDS):
            return result
        return _spec_identity_requirements(value, _spec(value, result))
    except _Invalid as exc:
        return _failed(result, str(exc))
    except (TypeError, ValueError, UnicodeError, OverflowError, RecursionError, KeyError):
        return _failed(result, "invalid_json_contract")


def _status(actual, permitted):
    _need(type(actual) is str and actual in permitted, "outcome_status_differs")


def _owner(spec, kinds):
    _need(spec["producer_profile"] in kinds, "specification_profile_differs")


def _request(v, specification):
    _hash(v["request_sha256"])
    _need(v["request_sha256"] == specification["request_sha256"], "request_owner_differs")


def _custody(v, field, artifacts):
    _boolean(v[field])
    # The producer can create a ref before a later metadata commit fails.
    # Therefore false does not imply that no artifact ref exists.
    _need(not v[field] or bool(artifacts), "declared_custody_missing")


def _provider_receipt(v, s, status, artifacts):
    _exact(v, "schema_version kind request_sha256 response_sha256 response_artifact_sha256 proof_artifact_sha256 route requested_model returned_model provider_request_id_sha256 outcome usage continuation_format cost_status transport_qualified")
    _flags(v, schema_version=1, cost_status="unsettled", transport_qualified=False)
    _request(v, s)
    _need(v["route"] == s["route"] and v["requested_model"] == s["model"] and v["continuation_format"] == s["continuation_format"], "route_binding_differs")
    _need(v["returned_model"] is None or v["returned_model"] == s["model"], "returned_model_differs")
    for key in ("response_sha256", "response_artifact_sha256", "provider_request_id_sha256"):
        _nullable_hash(v[key])
    _hash(v["proof_artifact_sha256"])
    _need(v["proof_artifact_sha256"] in artifacts, "proof_artifact_missing")
    _need((v["response_sha256"] is None) == (v["response_artifact_sha256"] is None), "response_binding_differs")
    if v["response_artifact_sha256"] is not None:
        _need(v["response_artifact_sha256"] in artifacts, "response_artifact_missing")
    _enum(v["outcome"], {"completed", "refused", "incomplete", "uncertain"})
    expected = "uncertain" if v["outcome"] == "uncertain" else "refused" if v["outcome"] == "refused" else "completed"
    _status(status, {expected})
    if v["outcome"] != "uncertain":
        _need(v["response_artifact_sha256"] is not None and v["returned_model"] == s["model"], "response_binding_differs")
    if v["response_sha256"] is None:
        _need(v["returned_model"] is None and v["provider_request_id_sha256"] is None and v["usage"] == {}, "absent_response_differs")
    usage_keys = {"input_tokens", "output_tokens", "prompt_tokens", "completion_tokens", "total_tokens",
                  "cache_creation_input_tokens", "cache_read_input_tokens", "reasoning_tokens", "cached_tokens"}
    _need(type(v["usage"]) is dict and set(v["usage"]) <= usage_keys, "usage_fields_differ")
    for value in v["usage"].values():
        _need(type(value) in (int, float) and 0 <= value <= 1_000_000_000_000 and math.isfinite(value), "invalid_usage")
    return ["legacy_incomplete_mapped_to_completed_status"] if v["outcome"] == "incomplete" else []


def _completion(v, s, status, artifacts):
    flags = {"provider_build_completed": True, "image_qualified": False, "runtime_witness_completed": False,
        "scientific_result_accepted": False, "billing_closed": False, "reservation_released": False, "dispatch_authorized": False}
    _exact(v, {"schema_version", "kind", "request", "source_sha256", "provenance", "prior_outcome_id", "prior_recovery_status", "observation_ids"} | set(flags))
    _literal(v["schema_version"], 1); _flags(v, **flags); _status(status, {"completed"})
    r = v["request"]; _exact(r, "schema_version execution_id original_manifest_sha256 recovery_manifest_sha256 observation_id permission_sha256")
    _literal(r["schema_version"], 1); _id(r["execution_id"], "exec")
    for key in ("original_manifest_sha256", "recovery_manifest_sha256", "permission_sha256"):
        _hash(r[key])
    if r["observation_id"] is not None:
        _id(r["observation_id"])
    _sources(v["source_sha256"]); _provenance(v["provenance"]); _id(v["prior_outcome_id"], "outcome")
    _enum(v["prior_recovery_status"], {"running", "uncertain"})
    ids = v["observation_ids"]
    _need(type(ids) is list and len(ids) <= 16 and len(ids) == len(set(ids)), "observation_inventory_differs")
    for identity in ids:
        _id(identity)
    p, c = v["provenance"], s["config"]
    _need(p["execution_id"] == r["execution_id"] and p["original_manifest_sha256"] == r["original_manifest_sha256"]
        and p["recovery_manifest_sha256"] == r["recovery_manifest_sha256"]
        and p["account_scope_sha256"] == s["account_scope_sha256"] and p["environment_name"] == c["environment_name"]
        and p["registry_image"] == c["registry_image"], "import_owner_differs")
    if not c["create_if_missing"]:
        _need(p["app_id"] == c["expected_app_id"], "app_owner_differs")
    _need(_digest(v) in artifacts, "completion_certificate_missing")


_HOST_STAGES = frozenset("not_started binding clients sts_call sts_response instance_call instance_response access_details_call access_details_response public_verifier complete".split())
_HOST_STATUSES = frozenset("not_started in_progress provider_error local_rejected verifier_rejected unexpected_failure succeeded".split())
_HOST_PROVIDER_CODES = frozenset("AccessDenied AccessDeniedException AccountSetupInProgressException InvalidInputException NotFoundException OperationFailureException RegionSetupInProgressException ServiceException UnauthenticatedException InvalidClientTokenId SignatureDoesNotMatch RequestExpired ExpiredToken ExpiredTokenException Throttling ThrottlingException RequestLimitExceeded provider_other".split())
_HOST_REASONS = frozenset("timestamp_timezone_missing timestamp_invalid instance_arn_invalid instance_name_invalid ipv4_invalid ipv4_not_public_unicast instance_not_fresh access_details_missing instance_or_route_mismatch host_key_set_missing_or_unbounded host_key_entry_malformed ed25519_key_missing_or_unbounded public_key_fields_unsupported public_key_encoding_invalid ed25519_structure_invalid ed25519_encoding_noncanonical fingerprint_mismatch witness_time_outside_window ed25519_identity_absent_or_ambiguous verifier_other".split())
_HOST_LOCAL_CODES = frozenset("invalid_timestamp invalid_binding invalid_account invalid_region invalid_principal invalid_instance_name invalid_instance_arn invalid_public_ipv4 instance_not_fresh invalid_permission_window unsafe_debug_logging unexpected_client_route sdk_retries_not_disabled unsigned_or_unknown_client unbounded_sdk_timeout tls_verification_disabled unexpected_signing_route missing_signing_provider invalid_aws_response unsuccessful_or_retried_response client_signers_not_shared permission_window_elapsed_or_clock_changed fresh_observation_window_elapsed caller_identity_mismatch client_signer_changed invalid_instance_response creation_binding_mismatch instance_not_running project_tag_mismatch retriever_already_consumed client_or_witness_validation_failed".split())


def _host_diagnostic(d):
    _exact(d, "schema_version kind stage status metadata_stage http_status retry_attempts request_id provider_code verifier_reason local_code access_details_attempted")
    _flags(d, schema_version=2, kind="host_witness_diagnostic")
    _enum(d["stage"], _HOST_STAGES); _enum(d["status"], _HOST_STATUSES)
    for key, choices in (("metadata_stage", _HOST_STAGES), ("provider_code", _HOST_PROVIDER_CODES),
                         ("verifier_reason", _HOST_REASONS), ("local_code", _HOST_LOCAL_CODES)):
        if d[key] is not None:
            _enum(d[key], choices)
    if d["http_status"] is not None:
        _integer(d["http_status"], 100, 599)
    if d["retry_attempts"] is not None:
        _integer(d["retry_attempts"], 0, 999)
    if d["request_id"] is not None:
        _text(d["request_id"], 36, r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    _boolean(d["access_details_attempted"])


def _outcome(v, s, status, artifacts, spec, result):
    kind, evidence, reasons = v.get("kind"), [], []
    if kind is None:
        _owner(spec, {"local_tiny_spec_v1"})
        _literal(v.get("executor"), "local-development"); _request(v, s)
        if "manifest_sha256" in v:
            _exact(v, "executor request_sha256 manifest_sha256 pipeline_status")
            _enum(v["pipeline_status"], {"completed", "failed"}); _status(status, {v["pipeline_status"]})
            _hash(v["manifest_sha256"]); _need(v["manifest_sha256"] in artifacts, "manifest_artifact_missing")
            _need(len(artifacts) >= 2, "local_report_missing")
            evidence.append(_evidence("original_worker_manifest", v["manifest_sha256"]))
            profile = "local_tiny_completion_v1"
        elif "reason" in v:
            _exact(v, "executor request_sha256 reason"); _status(status, {"uncertain"})
            _enum(v["reason"], {"timeout", "transport_failed_or_interrupted", "missing_or_invalid_completion"})
            _need(len(artifacts) == 1, "local_report_missing")
            profile = "local_tiny_uncertain_v1"
        else:
            _exact(v, "executor request_sha256"); _status(status, {"running"})
            _need(not artifacts, "unexpected_artifact_reference")
            profile = "local_tiny_running_v1"; reasons.append("pre_execution_marker")
        sources = ("local_execution.py",)
    elif kind in {"provider_dispatch", "investigator_provider_receipt"}:
        _owner(spec, {"investigator_provider"})
        if kind == "provider_dispatch":
            _exact(v, "kind request_sha256 policy_sha256"); _request(v, s); _hash(v["policy_sha256"])
            _status(status, {"running"}); _need(not artifacts, "unexpected_artifact_reference")
            evidence.append(_evidence("original_provider_policy", v["policy_sha256"]))
            sources = ("provider_execution.py", "provider_start_boundary_v1.py")
            reasons.append("pre_transport_marker_not_response")
        else:
            reasons.extend(_provider_receipt(v, s, status, artifacts))
            sources = ("investigators.py", "providers.py")
        profile = kind
    elif kind == "cloud_call":
        _owner(spec, {"cloud_effect"})
        _exact(v, "kind operation release_sha256 request_sha256 effect_call_attempted api_acknowledged resource_qualified lifecycle_complete billing_closed ongoing_billing_obligation_possible reservation_released aws_cost_ceiling_enforced")
        _request(v, s); _hash(v["release_sha256"]); _need(v["operation"] == s["operation"], "operation_owner_differs")
        _flags(v, resource_qualified=False, lifecycle_complete=False, billing_closed=False, reservation_released=False, aws_cost_ceiling_enforced=False)
        for key in ("effect_call_attempted", "api_acknowledged", "ongoing_billing_obligation_possible"):
            _boolean(v[key])
        _need(v["ongoing_billing_obligation_possible"] == v["effect_call_attempted"] and (not v["api_acknowledged"] or v["effect_call_attempted"]), "effect_flags_differ")
        _status(status, {"completed" if v["api_acknowledged"] else "uncertain" if v["effect_call_attempted"] else "refused"})
        evidence.append(_evidence("original_cloud_release", v["release_sha256"]))
        profile, sources = kind, ("cloud_effects.py",)
    elif kind == "ecr_control":
        _owner(spec, {"ecr_control_v1"})
        _exact(v, "kind api_profile_completed private_custody_retained credential_authorized image_qualified billing_closed reservation_released")
        _flags(v, credential_authorized=False, image_qualified=False, billing_closed=False, reservation_released=False)
        _boolean(v["api_profile_completed"]); _custody(v, "private_custody_retained", artifacts)
        _status(status, {"completed" if v["api_profile_completed"] and v["private_custody_retained"] else "uncertain"})
        profile, sources = kind, ("ecr_effects.py",)
    elif kind in {"docker_transfer_candidate", "docker_cloud_transfer_candidate"}:
        _owner(spec, {"docker_registry_transfer_v1"} if kind == "docker_transfer_candidate" else DOCKER_KINDS - {"docker_registry_transfer_v1"})
        _exact(v, "kind process_profile_completed custody_retained publication_accepted readback_required reservation_released")
        _flags(v, publication_accepted=False, readback_required=True, reservation_released=False)
        _boolean(v["process_profile_completed"]); _custody(v, "custody_retained", artifacts); _status(status, {"uncertain"})
        profile = kind
        sources = ("docker_registry_transfer_effects.py", "docker_registry_transfer_effects_v2.py") if kind == "docker_transfer_candidate" else (
            "deploy/current_cloud_publication_v1/effects.py", "deploy/current_cloud_publication_v2/effects.py")
    elif kind in {"docker_publication_readback", "docker_publication_readback_v2"}:
        _owner(spec, {"docker_registry_transfer_v1"} if kind.endswith("_v2") else DOCKER_KINDS)
        _exact(v, "kind read_execution_id read_manifest_sha256 manifest_digest publication_accepted image_qualified billing_closed")
        _id(v["read_execution_id"], "exec"); _hash(v["read_manifest_sha256"])
        _need(v["manifest_digest"] == s["manifest_digest"], "manifest_owner_differs")
        _flags(v, publication_accepted=True, image_qualified=False, billing_closed=False)
        _status(status, {"completed"}); _need(len(artifacts) == 1, "publication_custody_missing")
        evidence.append(_evidence("original_ecr_read_manifest", v["read_manifest_sha256"]))
        profile = kind
        sources = ("docker_registry_transfer_effects_v2.py",) if kind.endswith("_v2") else ("docker_registry_transfer_effects.py", "deploy/current_cloud_publication_v1/effects.py", "deploy/current_cloud_publication_v2/effects.py")
    elif kind == "root_verified_pre_push_failure_v1":
        _owner(spec, {"docker_registry_transfer_v1"})
        _exact(v, "kind cause original_manifest_sha256 completed_local_stages push_invoked local_tag_retained private_auth_cleanup_complete provider_effects_from_this_transfer source_and_child_unchanged billing_closed recovery_authorized")
        _flags(v, cause="destination_inspect_returns_verified_platform_child_not_source_index", completed_local_stages=4,
            push_invoked=False, local_tag_retained=True, private_auth_cleanup_complete=True, provider_effects_from_this_transfer=False,
            source_and_child_unchanged=True, billing_closed=False, recovery_authorized=False)
        _hash(v["original_manifest_sha256"]); _status(status, {"failed"})
        evidence.append(_evidence("original_transfer_manifest", v["original_manifest_sha256"]))
        profile, sources = kind, ("docker_registry_transfer_effects_v2.py",)
    elif kind in {"modal_image_import", "modal_image_app_recovery"}:
        _owner(spec, {"modal_registry_image_import_v1"})
        common = set("kind pending_verification private_receipts_retained image_qualified billing_closed".split())
        _exact(v, common | ({"exact_pre_send_rpc_custody"} if kind == "modal_image_import" else {"phase_completed", "reservation_released"}))
        _flags(v, pending_verification=True, image_qualified=False, billing_closed=False)
        _custody(v, "private_receipts_retained", artifacts)
        if kind == "modal_image_import":
            _literal(v["exact_pre_send_rpc_custody"], False); _status(status, {"running", "uncertain"})
            _need(status != "running" or v["private_receipts_retained"], "running_custody_missing")
            sources = ("modal_image_effects.py",)
        else:
            _literal(v["reservation_released"], False); _boolean(v["phase_completed"])
            _need(not v["phase_completed"] or v["private_receipts_retained"], "phase_custody_missing")
            _status(status, {"running" if v["phase_completed"] else "uncertain"})
            sources = ("modal_image_recovery_effects_v1.py",)
        profile = kind
    elif kind == "root_verified_app_only_import_failure_v1":
        _owner(spec, {"modal_registry_image_import_v1"})
        _exact(v, "kind original_manifest_sha256 original_response_sha256 app_id late_ack_is_historical_identity remaining_phases_not_started original_dispatcher_stopped image_qualified billing_closed recovery_authorized")
        _flags(v, late_ack_is_historical_identity=True, remaining_phases_not_started=True, original_dispatcher_stopped=True,
            image_qualified=False, billing_closed=False, recovery_authorized=False)
        _modal_id(v["app_id"], "ap"); _status(status, {"failed"})
        if not s["config"]["create_if_missing"]:
            _need(v["app_id"] == s["config"]["expected_app_id"], "app_owner_differs")
        evidence.extend(_evidence(key, v[key]) for key in ("original_manifest_sha256", "original_response_sha256"))
        profile, sources = kind, ("modal_image_recovery_effects_v1.py",)
    elif kind == "verified_image_build_completion_v1":
        _owner(spec, {"modal_registry_image_import_v1"}); _completion(v, s, status, artifacts)
        evidence.extend(_evidence(key, v["request"][key]) for key in ("original_manifest_sha256", "recovery_manifest_sha256", "permission_sha256"))
        profile, sources = kind, ("modal_image_completion.py", "modal_image_recovery_effects_v1.py")
    elif kind in {"modal_runtime_witness_v2", "modal_runtime_witness_recovery_v1"}:
        _owner(spec, {"modal_runtime_witness_v2"})
        _exact(v, "kind phase key private_receipts_retained operational_completion image_qualified scientific_result_accepted billing_closed")
        _enum(v["phase"], {"deploy", "send", "read"}); _text(v["key"], 320, r"[A-Za-z0-9_.:-]+")
        prefix = r"exec_[0-9a-f]{32}" + (r":attempt_[0-9a-f]{32}" if kind.endswith("recovery_v1") else "")
        suffix = ":" + v["phase"] + (r":[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}" if v["phase"] == "read" else "")
        _need(re.fullmatch(prefix + suffix, v["key"]), "phase_identity_differs")
        _custody(v, "private_receipts_retained", artifacts); _boolean(v["operational_completion"])
        _flags(v, image_qualified=False, scientific_result_accepted=False, billing_closed=False)
        _status(status, {"completed", "running", "uncertain"})
        _need(v["operational_completion"] == (status == "completed") and (status == "uncertain" or v["private_receipts_retained"]), "phase_status_differs")
        _need(not v["operational_completion"] or v["phase"] == "read", "phase_completion_differs")
        profile = kind
        sources = ("modal_runtime_witness_recovery.py",) if kind.endswith("recovery_v1") else ("modal_runtime_witness_effects_v2.py",)
    elif kind == "root_verified_read_only_witness_failure_v1":
        _owner(spec, {"modal_runtime_witness_v2"})
        _exact(v, "kind original_manifest_sha256 original_request_sha256 original_response_sha256 lookup_only late_absence_is_historical original_dispatcher_stopped original_client_closed operational_failure billing_closed recovery_authorized")
        _flags(v, lookup_only=True, late_absence_is_historical=True, original_dispatcher_stopped=True,
            original_client_closed=True, operational_failure=True, billing_closed=False, recovery_authorized=False)
        _status(status, {"failed"})
        evidence.extend(_evidence(key, v[key]) for key in ("original_manifest_sha256", "original_request_sha256", "original_response_sha256"))
        profile, sources = kind, ("modal_runtime_witness_recovery.py",)
    else:
        _owner(spec, {"additional_existing_host_witness_011"})
        _exact(v, "kind diagnostic projection_retained private_custody_retained clients_closed ssh_connection_tested iam_cleanup_verified billing_closed reservation_released")
        _host_diagnostic(v["diagnostic"])
        _flags(v, ssh_connection_tested=False, iam_cleanup_verified=False, billing_closed=False, reservation_released=False)
        _boolean(v["projection_retained"]); _boolean(v["clients_closed"]); _custody(v, "private_custody_retained", artifacts)
        _status(status, {"completed", "uncertain"})
        _need(not v["projection_retained"] or v["private_custody_retained"], "projection_custody_missing")
        if status == "completed":
            _need(v["clients_closed"] and v["private_custody_retained"] and v["projection_retained"] and v["diagnostic"]["status"] == "succeeded", "host_completion_differs")
        profile, sources = kind, ("deploy/host011_operator_v1.py", "deploy/host_witness_existing_v1.py", "deploy/host_witness_v2.py")
    evidence.extend(_evidence("original_outcome_artifact", sha) for sha in artifacts)
    evidence.extend(spec["required_evidence"])
    recognized = _recognized(result, profile, sources, spec["targets"], evidence, reasons)
    joined = {item["path"]: item for item in spec["source_contracts"] + recognized["source_contracts"]}
    recognized["source_contracts"] = [joined[path] for path in sorted(joined)]
    recognized["identity_requirements"] = list(spec["identity_requirements"])
    if "unresolved_embedded_identity" in spec["reason_codes"]:
        recognized["reason_codes"].append("unresolved_embedded_identity")
    if kind in {"docker_publication_readback", "docker_publication_readback_v2"}:
        recognized["identity_requirements"].append(_identity("referenced_execution", v["read_execution_id"]))
    elif kind in {"modal_runtime_witness_v2", "modal_runtime_witness_recovery_v1"}:
        parts = v["key"].split(":")
        recognized["identity_requirements"].append(_identity("owner_execution", parts[0]))
        if kind == "modal_runtime_witness_recovery_v1":
            recognized["identity_requirements"].append(_identity("owner_attempt", parts[1]))
        if v["phase"] == "read":
            recognized["reason_codes"].append("unresolved_embedded_identity")
    elif kind == "verified_image_build_completion_v1":
        p = v["provenance"]
        recognized["identity_requirements"].extend([
            _identity("owner_execution", p["execution_id"]),
            _identity("owner_attempt", p["recovery_attempt_id"]),
            _identity("referenced_attempt", p["original_attempt_id"], execution=p["execution_id"]),
            _identity("referenced_outcome", v["prior_outcome_id"], execution=p["execution_id"], attempt=p["recovery_attempt_id"])])
        if v["observation_ids"] or v["request"]["observation_id"] is not None:
            recognized["reason_codes"].append("unresolved_embedded_identity")
    recognized["reason_codes"] = list(dict.fromkeys(recognized["reason_codes"]))
    return recognized


def classify_outcome(value: object, *, specification: object, outcome_status: str, artifact_hashes: list[str]) -> dict:
    """Classify one original outcome; never collapse or replace its history.

    Row ownership is deliberately not an argument supplied by a model. The
    byte-source mapper must establish it through the audited original ledger.
    Explicit request/route/input joins here reject incompatible combinations.
    """
    result = _base(None)
    try:
        result["value_sha256"] = _bounded(value)
        result["specification_sha256"] = _bounded(specification)
        _need(type(artifact_hashes) is list and len(artifact_hashes) <= MAX_ARTIFACTS, "artifact_inventory_bound")
        for sha in artifact_hashes:
            _hash(sha)
        _need(len(artifact_hashes) == len(set(artifact_hashes)), "duplicate_artifact_reference")
        _status(outcome_status, {"running", "uncertain", "completed", "failed", "refused", "cancelled_unsent"})
        if type(value) is not dict:
            return result
        kind = value.get("kind")
        local = kind is None and value.get("executor") == "local-development"
        if not local and not (type(kind) is str and kind in OUTCOME_KINDS):
            return result
        spec = classify_specification(specification)
        if spec["disposition"] != "recognized":
            result["reason_codes"] = ["unsupported_specification"]
            if spec["disposition"] == "conflicting":
                return _failed(result, "conflicting_specification")
            return result
        return _outcome(value, specification, outcome_status, artifact_hashes, spec, result)
    except _Invalid as exc:
        return _failed(result, str(exc))
    except (TypeError, ValueError, UnicodeError, OverflowError, RecursionError, KeyError):
        return _failed(result, "invalid_json_contract")
