"""Pure prospective fixed-profile invocation contracts, not deployment authority.

Expected digests come from a separately authenticated launch boundary. A caller
choosing both a body and its digest does not qualify an image or authorize work.
No token discovery, SDK, numerical imports, storage or transport occurs here.
"""
import re

from .contracts import digest, require
from .remote_worker_contracts import (
    _plain, _fields, _sha, _id, _integer, RESOURCE_KEYS, CAPS,
    validate_release, validate_request,
)

REFUSAL = "Fixed role invocation refused"
ROLES = {"structural_checkpoint": {"initialize", "train", "fork"},
         "development_evaluation": {"evaluate"}}


def validate_profile(value, *, expected_sha256):
    value = _plain(value)
    _sha(expected_sha256)
    require(digest(value) == expected_sha256, REFUSAL)
    _fields(value, {"schema", "profile_id", "role", "image", "runtime_sha256",
                    "account_scope_sha256", "image_release_sha256", "modal_image_id",
                    "app_id", "function_id", "operations", "worker_sources", "client_sources",
                    "resources", "endpoint"})
    require(value["schema"] == "fixed-role-profile/1"
            and type(value["role"]) is str and value["role"] in ROLES, REFUSAL)
    _id(value["profile_id"]); _sha(value["runtime_sha256"])
    for key in ("account_scope_sha256", "image_release_sha256"):
        _sha(value[key])
    for key in ("modal_image_id", "app_id", "function_id"):
        _id(value[key])
    require(value["operations"] == sorted(ROLES[value["role"]]), REFUSAL)
    require(type(value["image"]) is str and re.fullmatch(
        r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", value["image"]), REFUSAL)
    for key in ("worker_sources", "client_sources"):
        sources = value[key]
        require(type(sources) is dict and 1 <= len(sources) <= 64, REFUSAL)
        for name, sha in sources.items():
            require(type(name) is str and re.fullmatch(r"[A-Za-z0-9_/-]+\.py", name)
                    and not name.startswith("/") and "//" not in name, REFUSAL)
            _sha(sha)
    _fields(value["resources"], RESOURCE_KEYS)
    for key in RESOURCE_KEYS:
        _integer(value["resources"][key], 0 if key == "max_cost_nano_usd" else 1, CAPS[key])
    endpoint = value["endpoint"]
    _fields(endpoint, {"host", "port", "ca_sha256", "timeout_seconds"})
    require(type(endpoint["host"]) is str and re.fullmatch(
        r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", endpoint["host"]), REFUSAL)
    _integer(endpoint["port"], 1, 65535)
    _integer(endpoint["timeout_seconds"], 1, 120)
    _sha(endpoint["ca_sha256"])
    return value


def validate_envelope(value, *, profile, expected_profile_sha256, expected_sha256):
    profile = validate_profile(profile, expected_sha256=expected_profile_sha256)
    value = _plain(value); _sha(expected_sha256)
    require(digest(value) == expected_sha256, REFUSAL)
    _fields(value, {"schema", "profile_sha256", "submission_id", "deployment_identity_sha256",
                    "token", "request", "release"})
    require(value["schema"] == "private-role-invocation/1"
            and value["profile_sha256"] == expected_profile_sha256, REFUSAL)
    _id(value["submission_id"]); _sha(value["deployment_identity_sha256"]); _sha(value["token"])
    release = validate_release(value["release"])
    request = validate_request(value["request"], release=release)
    require(release["image"] == profile["image"]
            and release["runtime_sha256"] == profile["runtime_sha256"]
            and release["source_sha256"] == profile["worker_sources"]
            and request["spec"]["operation"] in ROLES[profile["role"]]
            and request["spec"]["resources"] == profile["resources"], REFUSAL)
    return value
