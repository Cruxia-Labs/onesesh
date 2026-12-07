"""Pure remote-report validation; no execution, files, provider or qualification.

Expected inventories/versions/root must come from the caller's bound image
release. A well-formed report alone does not authenticate a task or image.
"""
from __future__ import annotations

import json
from pathlib import PurePosixPath

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .modal_runtime_witness import (KIND, LIMITATIONS, MAX_RETURN, MODULE_NAMES,
                                    NUMERICAL_SOURCES, RUNTIME_FIELDS, WORKER_SOURCES)

REFUSAL = "Remote runtime report does not match its declared observation contract"


def _path(value):
    require(type(value) is str and 0 < len(value) <= 4096
            and value.startswith("/") and not value.startswith("//")
            and not any(c in value for c in "\x00\r\n\\")
            and ".." not in value.split("/") and str(PurePosixPath(value)) == value, REFUSAL)
    return value


def validate_remote_report(blob: bytes, *, nonce: str, worker_sources: dict,
                           witness_sha256: str, versions: dict,
                           package_root: str) -> dict:
    """Return the exact decoded report, retaining kernel/runtime distinctions.

    This accepts observed remote paths without resolving them on the coordinator.
    It does NOT accept provider envelopes, deserialize pickle, or grant dispatch.
    """
    try:
        require(type(blob) is bytes and 0 < len(blob) <= MAX_RETURN, REFUSAL)
        require_digest(nonce); require_digest(witness_sha256)
        _path(package_root)
        require(type(worker_sources) is dict and set(worker_sources) == {
            "research_lab/" + name for name in WORKER_SOURCES}, REFUSAL)
        for value in worker_sources.values():
            require_digest(value)
        require(type(versions) is dict and set(versions) == {"modal", "torch", "numpy"}
                and all(type(v) is str and 0 < len(v) <= 256 for v in versions.values()), REFUSAL)
        value = json.loads(blob)
        require(type(value) is dict and canonical_json(value) == blob and set(value) == {
            "schema_version", "kind", "nonce", "worker_source_sha256", "numerical_source_sha256",
            "witness_source_sha256", "source_relation", "module_paths", "distribution_versions",
            "runtime_identity", "runtime_sha256", "process", "training_performed", "image_qualified",
            "provider_attested", "dispatch_authorized", "limitations"}, REFUSAL)
        numerical = {"research_lab/" + name: worker_sources["research_lab/" + name]
                     for name in NUMERICAL_SOURCES}
        require(type(value["schema_version"]) is int and value["schema_version"] == 1
                and value["kind"] == KIND and value["nonce"] == nonce
                and value["worker_source_sha256"] == worker_sources
                and value["numerical_source_sha256"] == numerical
                and value["witness_source_sha256"] == witness_sha256
                and value["source_relation"] == "exact_8_source_subset_of_installed_16_worker_sources"
                and value["distribution_versions"] == versions and value["limitations"] == LIMITATIONS, REFUSAL)
        for key in ("training_performed", "image_qualified", "provider_attested", "dispatch_authorized"):
            require(value[key] is False, REFUSAL)
        process = value["process"]
        require(type(process) is dict and set(process) == {"python_executable", "isolated",
                "bytecode_disabled", "numerical_modules_fresh", "modal_sdk_imported"}, REFUSAL)
        _path(process["python_executable"])
        require(all(process[k] is True for k in ("isolated", "bytecode_disabled", "numerical_modules_fresh"))
                and process["modal_sdk_imported"] is False, REFUSAL)
        modules = value["module_paths"]
        require(type(modules) is dict and set(modules) == set(MODULE_NAMES), REFUSAL)
        for name, paths in modules.items():
            require(type(paths) is dict and set(paths) == {"file", "origin"}, REFUSAL)
            _path(paths["file"])
            if name == "modal_distribution":
                require(paths["origin"] == "distribution_metadata_not_imported", REFUSAL)
            else:
                _path(paths["origin"])
                require(paths["file"] == paths["origin"], REFUSAL)
            if name.startswith("research_lab."):
                expected = package_root + "/" + name.removeprefix("research_lab.").replace(".", "/") + ".py"
                require(paths["file"] == expected, REFUSAL)
        runtime = value["runtime_identity"]
        require(type(runtime) is dict and set(runtime) == RUNTIME_FIELDS
                and value["runtime_sha256"] == digest(runtime), REFUSAL)
        for key in ("python", "torch", "numpy", "platform", "machine"):
            require(type(runtime[key]) is str and 0 < len(runtime[key]) <= 4096, REFUSAL)
        require(runtime["python"].startswith("3.12.") and runtime["torch"] == versions["torch"]
                and runtime["numpy"] == versions["numpy"] and runtime["device"] == "cpu"
                and runtime["training_dtype"] == "float32" and runtime["evaluation_dtype"] == "float64"
                and type(runtime["threads"]) is int and runtime["threads"] == 2
                and type(runtime["deterministic_algorithms"]) is bool, REFUSAL)
        require_digest(runtime["torch_build_sha256"])
        require(runtime["source_sha256"] == {name: numerical["research_lab/backends/" + name]
                for name in ("tiny_revision.py", "tiny_data.py")}, REFUSAL)
        return value
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ContractError(REFUSAL) from None
