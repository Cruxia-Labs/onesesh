"""Pure v1 remote-worker consistency checks; no transport or effect authority.

Callers supply trusted release/current-attempt/history context. JSON does not
authenticate a remote worker, claim, cost or isolation boundary. These functions
never accept an effect, authorize dispatch/settlement, or release a reservation.
"""
from __future__ import annotations

import hashlib
import math
import re

from .contracts import ContractError, canonical_json, digest, require

VERSION = 1
MAX_JSON_BYTES = 1024 * 1024
MAX_CONFLICTS = 8
CAPS = {"cpu": 2, "memory_mib": 32768, "timeout_seconds": 3600,
        "max_cost_nano_usd": 10**15, "file_bytes": 32 * 1024 * 1024,
        "total_input_bytes": 128 * 1024 * 1024, "total_output_bytes": 128 * 1024 * 1024,
        "output_files": 20}
RESOURCE_KEYS = {"cpu", "memory_mib", "timeout_seconds", "max_cost_nano_usd"}
BINDING_KEYS = {"execution_id", "attempt_id", "claim_id", "claim_head", "spec_id"}
INPUT_ROLES = {"training_data": "training", "evaluation_data": "development",
               "parent_checkpoint": "model", "checkpoint": "model", "parent_manifest": "evidence"}
# Prospective compatibility for the one already pinned tiny parent. The legacy
# evidence role remains valid; model role never widens arbitrary JSON access.
MODEL_PARENT_MANIFEST_SHA256 = "629875cdb2f82d8221af1dab396bc1600a05ad2204f58b05427590db2c6f5d74"
OPERATIONS = {"initialize", "train", "fork", "evaluate"}
RECEIPT_STATES = {"running", "completed", "failed", "uncertain"}


def _need(condition):
    require(condition, "Remote worker contract refused")


def _plain(value):
    """Bounded, finite JSON copy; reject unusual Python objects before encoding."""
    remaining, byte_budget = [20000], [MAX_JSON_BYTES]
    def charge(size):
        byte_budget[0] -= size
        _need(byte_budget[0] >= 0)
    def copy(item, depth=0):
        remaining[0] -= 1
        _need(depth <= 16 and remaining[0] >= 0)
        charge(1)
        if item is None or type(item) is bool:
            return item
        if type(item) is str:
            _need(len(item) <= 8192)
            charge(len(canonical_json(item)))
            return item
        if type(item) is int:
            _need(abs(item) <= 10**18)
            return item
        if type(item) is float:
            _need(math.isfinite(item))
            return item
        if type(item) is list:
            return [copy(child, depth + 1) for child in item]
        _need(type(item) is dict and len(item) <= 20000)
        result = {}
        for key, child in item.items():
            _need(type(key) is str and len(key) <= 200)
            charge(len(canonical_json(key)))
            result[key] = copy(child, depth + 1)
        return result
    try:
        result = copy(value)
        _need(len(canonical_json(result)) <= MAX_JSON_BYTES)
        return result
    except (UnicodeError, RecursionError, OverflowError, ValueError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError("Remote worker contract refused") from None


def _fields(value, keys):
    _need(type(value) is dict and set(value) == set(keys))


def _integer(value, low, high):
    _need(type(value) is int and low <= value <= high)


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _id(value):
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", value) is not None)


def _opaque(value):
    _need(type(value) is str and 0 < len(value) <= 200)


def _path(value):
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value) is not None
          and all(part not in {".", ".."} and not part.startswith(".") for part in value.split("/")))


def _binding(value):
    _fields(value, BINDING_KEYS)
    for field, prefix in (("execution_id", "exec_"), ("attempt_id", "attempt_")):
        _need(type(value[field]) is str and re.fullmatch(prefix + r"[0-9a-f]{32}", value[field]) is not None)
    _opaque(value["claim_id"])
    _sha(value["claim_head"])
    _need(type(value["spec_id"]) is str and value["spec_id"].startswith("spec_"))
    _sha(value["spec_id"][5:])


def validate_release(value):
    """Validate a caller-selected reviewed release descriptor, never install it."""
    value = _plain(value)
    _fields(value, {"schema_version", "release_id", "image", "backend", "runtime_sha256",
                    "source_sha256", "operations", "caps"})
    _integer(value["schema_version"], VERSION, VERSION)
    _id(value["release_id"])
    _need(type(value["image"]) is str and re.fullmatch(
        r"[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}", value["image"]) is not None)
    _need(value["backend"] == "tiny_revision_v1")
    _sha(value["runtime_sha256"])
    sources = value["source_sha256"]
    _need(type(sources) is dict and 1 <= len(sources) <= 64)
    for path, sha in sources.items():
        _path(path)
        _need(path.endswith(".py"))
        _sha(sha)
    operations = value["operations"]
    _need(type(operations) is list and 1 <= len(operations) <= len(OPERATIONS)
          and all(type(item) is str and item in OPERATIONS for item in operations)
          and len(set(operations)) == len(operations))
    _fields(value["caps"], CAPS)
    for key, upper in CAPS.items():
        _integer(value["caps"][key], 0 if key == "max_cost_nano_usd" else 1, upper)
    return value


def _slots(operation, slots, cap):
    _need(type(slots) is list and 1 <= len(slots) <= cap)
    names, paths = set(), set()
    for slot in slots:
        _fields(slot, {"name", "path", "role"})
        name, path, role = slot["name"], slot["path"], slot["role"]
        _path(name); _path(path)
        _need(name not in names and path not in paths)
        names.add(name); paths.add(path)
        if operation == "evaluate":
            expected = {"predictions": ("predictions.npz", "development"), "evaluation": ("evaluation.json", "development")}
            _need(name in expected and (path, role) == expected[name])
        elif name in {"binding", "training"}:
            _need((path, role) == (name + ".json", "model" if name == "binding" else "evidence"))
        else:
            match = re.fullmatch(r"(checkpoint|load_receipt)_(0|[1-9][0-9]{0,3})", name)
            _need(match is not None)
            boundary = int(match[2]); _integer(boundary, 0, 4096)
            expected = (f"checkpoint-{boundary:06d}.pt", "model") if match[1] == "checkpoint" else (
                f"load-receipt-{boundary:06d}.json", "evidence")
            _need((path, role) == expected)
    if operation == "evaluate":
        _need(names == {"predictions", "evaluation"})
    else:
        _need({"binding", "training"} <= names)
        checkpoints = {name[11:] for name in names if name.startswith("checkpoint_")}
        receipts = {name[13:] for name in names if name.startswith("load_receipt_")}
        _need(bool(checkpoints) and checkpoints == receipts)


def _descriptors(items, caps, *, inputs=False):
    _need(type(items) is list and 1 <= len(items) <= (4 if inputs else caps["output_files"]))
    names, paths, hashes, total = set(), set(), set(), 0
    for item in items:
        _fields(item, {"name", "path", "role", "sha256", "size_bytes"})
        _path(item["name"]); _path(item["path"]); _sha(item["sha256"])
        _integer(item["size_bytes"], 0, caps["file_bytes"])
        _need(item["name"] not in names and item["path"] not in paths and item["sha256"] not in hashes)
        names.add(item["name"]); paths.add(item["path"]); hashes.add(item["sha256"])
        if inputs:
            _need(item["name"] in INPUT_ROLES and (item["role"] == INPUT_ROLES[item["name"]]
                  or (item["name"] == "parent_manifest" and item["role"] == "model"
                      and item["sha256"] == MODEL_PARENT_MANIFEST_SHA256))
                  and item["path"] == item["name"] + ".artifact")
        total += item["size_bytes"]
    _need(total <= caps["total_input_bytes" if inputs else "total_output_bytes"])
    return names


def validate_request(value, *, release):
    """Check the spec/body hashes and scoped roles; descriptors do not verify bytes."""
    release, value = validate_release(release), _plain(value)
    _fields(value, {"schema_version", "kind", "binding", "spec", "worker_spec_sha256", "request_sha256"})
    _integer(value["schema_version"], VERSION, VERSION)
    _need(value["kind"] == "remote_worker_request")
    _binding(value["binding"])
    spec = value["spec"]
    _fields(spec, {"schema_version", "release_sha256", "backend", "runtime_sha256", "operation",
                   "parameters", "inputs", "outputs", "resources"})
    _integer(spec["schema_version"], VERSION, VERSION)
    _need(spec["release_sha256"] == digest(release) and spec["backend"] == release["backend"]
          and spec["runtime_sha256"] == release["runtime_sha256"]
          and type(spec["operation"]) is str and spec["operation"] in release["operations"]
          and type(spec["parameters"]) is dict)
    _fields(spec["resources"], RESOURCE_KEYS)
    for key in RESOURCE_KEYS:
        _integer(spec["resources"][key], 0 if key == "max_cost_nano_usd" else 1, release["caps"][key])
    names = _descriptors(spec["inputs"], release["caps"], inputs=True)
    expected = {"initialize": [{"training_data", "parent_manifest", "parent_checkpoint"}],
                "train": [{"training_data", "checkpoint"}], "fork": [{"training_data", "checkpoint"}],
                "evaluate": [{"evaluation_data", "training_data", "checkpoint"},
                             {"evaluation_data", "parent_manifest", "parent_checkpoint"}]}
    _need(names in expected[spec["operation"]])
    if spec["operation"] == "evaluate":
        _need(spec["parameters"].get("evaluation_name") == "dev")
    _slots(spec["operation"], spec["outputs"], release["caps"]["output_files"])
    _sha(value["worker_spec_sha256"])
    _need(value["worker_spec_sha256"] == digest(spec))
    _sha(value["request_sha256"])
    _need(value["request_sha256"] == digest({key: item for key, item in value.items() if key != "request_sha256"}))
    return value


def _verify_bytes(descriptors, blobs):
    _need(type(blobs) is dict and set(blobs) == {item["name"] for item in descriptors})
    for item in descriptors:
        blob = blobs[item["name"]]
        _need(type(blob) is bytes and len(blob) == item["size_bytes"]
              and hashlib.sha256(blob).hexdigest() == item["sha256"])


def verify_inputs(value, *, release, blobs):
    request = validate_request(value, release=release)
    _verify_bytes(request["spec"]["inputs"], blobs)
    return {"input_bytes_verified": True, "dispatch_authorized": False}


def validate_receipt(value, *, request, release):
    """Validate reported facts; neither completion nor known cost is authenticated."""
    release = validate_release(release)
    request, value = validate_request(request, release=release), _plain(value)
    _fields(value, {"schema_version", "kind", "binding", "request_sha256", "release_sha256", "image",
                    "backend", "runtime_sha256", "remote_job_id", "remote_invocation_id", "state", "artifacts", "cost"})
    _integer(value["schema_version"], VERSION, VERSION)
    _need(value["kind"] == "remote_worker_receipt" and value["binding"] == request["binding"]
          and value["request_sha256"] == request["request_sha256"]
          and value["release_sha256"] == digest(release) and value["image"] == release["image"]
          and value["backend"] == release["backend"] and value["runtime_sha256"] == release["runtime_sha256"])
    _need(type(value["state"]) is str and value["state"] in RECEIPT_STATES)
    if value["remote_job_id"] is None:
        _need(value["state"] == "uncertain" and value["remote_invocation_id"] is None)
    else:
        _opaque(value["remote_job_id"])
    if value["remote_invocation_id"] is None:
        _need(value["state"] == "uncertain")
    else:
        _opaque(value["remote_invocation_id"])
    _fields(value["cost"], {"state", "nano_usd"})
    if value["cost"]["state"] == "unknown":
        _need(value["cost"]["nano_usd"] is None)
    else:
        _need(value["cost"]["state"] == "known")
        _integer(value["cost"]["nano_usd"], 0, 10**18)
    if value["state"] == "completed":
        _descriptors(value["artifacts"], release["caps"])
        actual = [{key: item[key] for key in ("name", "path", "role")} for item in value["artifacts"]]
        _need(sorted(actual, key=lambda item: item["name"]) == sorted(request["spec"]["outputs"], key=lambda item: item["name"]))
    else:
        _need(value["artifacts"] == [])
    return value


def _result_sha(receipt):
    return digest({key: item for key, item in receipt.items() if key != "cost"})


def assess_collection(receipt, *, request, release, current_binding, blobs=None, previous=None):
    """Pure candidate/replay classification against caller-owned authoritative context.

    The caller must atomically check the same current binding/history on commit.
    Omitting or forging history cannot be detected here. No verdict grants send,
    acceptance, settlement, receipt authenticity, or permission to release funds.
    """
    release = validate_release(release)
    request = validate_request(request, release=release)
    current = _plain(current_binding); _binding(current)
    _need(current == request["binding"])
    receipt = validate_receipt(receipt, request=request, release=release)
    result_sha, verified, disposition = _result_sha(receipt), None, "pending"
    high_water, conflicts = receipt["cost"]["nano_usd"], []
    old = None
    if previous is not None:
        previous = _plain(previous)
        _fields(previous, {"schema_version", "receipt", "verified_result_sha256",
                           "conflicting_receipts", "highest_reported_cost_nano_usd"})
        _integer(previous["schema_version"], VERSION, VERSION)
        old = validate_receipt(previous["receipt"], request=request, release=release)
        verified = previous["verified_result_sha256"]
        _need(verified is None or (old["state"] == "completed" and verified == _result_sha(old)))
        conflicts = previous["conflicting_receipts"]
        _need(type(conflicts) is list and len(conflicts) <= MAX_CONFLICTS)
        seen = {digest(old)}
        for item in conflicts:
            validate_receipt(item, request=request, release=release)
            _need(digest(item) not in seen)
            seen.add(digest(item))
        old_high_water = previous["highest_reported_cost_nano_usd"]
        if old_high_water is not None:
            _integer(old_high_water, 0, 10**18)
        observed = [item["cost"]["nano_usd"] for item in [old, *conflicts]]
        _need(old_high_water == max((item for item in observed if item is not None), default=None))
        high_water = max((item for item in (old_high_water, high_water) if item is not None), default=None)
        terminal_change = old["state"] in {"completed", "failed"} and result_sha != _result_sha(old)
        job_change = old["remote_job_id"] is not None and receipt["remote_job_id"] != old["remote_job_id"]
        invocation_change = old["remote_invocation_id"] is not None and receipt["remote_invocation_id"] != old["remote_invocation_id"]
        cost_loss = old["cost"]["state"] == "known" and (receipt["cost"]["state"] != "known"
                    or receipt["cost"]["nano_usd"] < old["cost"]["nano_usd"])
        if conflicts or terminal_change or job_change or invocation_change or cost_loss:
            # Preserve the first result and a sticky reconciliation hold. Cost is
            # an observed high-water mark, NOT a bound on aggregate liability.
            if digest(receipt) not in seen:
                _need(len(conflicts) < MAX_CONFLICTS)
                conflicts.append(receipt)
            record = {**previous, "conflicting_receipts": conflicts,
                      "highest_reported_cost_nano_usd": high_water}
            return {"record": _plain(record), "status": _status(old, request, verified, "conflict", high_water)}
    if blobs is not None:
        _need(receipt["state"] == "completed")
        _verify_bytes(receipt["artifacts"], blobs)
        verified = result_sha
    if verified is not None:
        _need(verified == result_sha)
        disposition = "candidate"
    if old is not None and old == receipt and previous["verified_result_sha256"] == verified:
        disposition = "duplicate"
    elif old is not None and previous["verified_result_sha256"] is not None and result_sha == _result_sha(old):
        disposition = "cost_update"
    record = {"schema_version": VERSION, "receipt": receipt, "verified_result_sha256": verified,
              "conflicting_receipts": [], "highest_reported_cost_nano_usd": high_water}
    return {"record": _plain(record), "status": _status(receipt, request, verified, disposition, high_water)}


def _status(receipt, request, verified, disposition, high_water):
    conflict = disposition == "conflict"
    return {"schema_version": VERSION, "reported_state": receipt["state"], "disposition": disposition,
            "collection_state": "bytes_verified" if verified is not None else "unverified",
            "artifact_count": len(receipt["artifacts"]) if verified is not None else 0,
            "cost_state": "unknown" if conflict else receipt["cost"]["state"],
            "known_cost_nano_usd": None if conflict else receipt["cost"]["nano_usd"],
            "highest_reported_cost_nano_usd": high_water,
            "cost_over_cap": high_water is not None and high_water > request["spec"]["resources"]["max_cost_nano_usd"],
            "unresolved_conflict": conflict,
            "effect_possible": True, "accepted": False, "dispatch_authorized": False,
            "settlement_authorized": False, "reservation_release_authorized": False,
            "remote_execution_authenticated": False}
