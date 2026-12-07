"""Publish retained completion sidecars once; no start, compute, readback or retry.

Local consistency checks do not reconstruct/authenticate the original remote
request. RemoteCompletion must compare it with its retained envelope and CAS.
The exclusive intent is written before the one HTTP call; even lost ACKs leave
it in place. Reconciliation is a separate trusted coordinator operation.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import re
import stat

from .contracts import ContractError, canonical_json, digest, require
from .remote_completion_http import BODY_LIMIT, SIDECAR_LIMIT, project_summary
from .remote_tiny_client import LoopbackWorkerClient
from .remote_worker_contracts import _binding, _descriptors, _plain, validate_release, INPUT_ROLES
from .remote_worker_http import _json, _summary

REFUSAL = "Completion publication stopped; reconcile original binding, do not resend"
CONFIG_FIELDS = {"host", "port", "binding_id", "token", "remote_job_id", "remote_invocation_id"}


def _private_dir(info):
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, REFUSAL)


def _open_workspace(path):
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, REFUSAL)
    descriptor = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor); descriptor = child
        _private_dir(os.fstat(descriptor))
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read(root, relative, limit=SIDECAR_LIMIT):
    parent = os.dup(root)
    try:
        parts = relative.split("/")
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent); parent = child
            _private_dir(os.fstat(parent))
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.getuid()
                    and not stat.S_IMODE(before.st_mode) & 0o077 and 0 < before.st_size <= limit, REFUSAL)
            blob = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            # Reading may legitimately update atime on Linux; never excuse
            # changes to identity, ownership, permissions, size or write times.
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                      'st_size', 'st_mtime_ns', 'st_ctime_ns')
            require(len(blob) == before.st_size and all(getattr(before, key) == getattr(after, key)
                                                       for key in fields), REFUSAL)
            return blob
    finally:
        os.close(parent)


def _write_new(root, name, value):
    blob = canonical_json(value)
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(blob); stream.flush(); os.fsync(stream.fileno())
    os.fsync(root)


def _canonical(blob):
    value = _plain(_json(blob))
    require(canonical_json(value) == blob, REFUSAL)
    return value


def _verify(client, release, request_blob, manifest_blob, receipt_blob, custody_blob, manifest_hash):
    request, manifest, receipt, custody = map(_canonical, (request_blob, manifest_blob, receipt_blob, custody_blob))
    require(type(request) is dict and set(request) == {"schema_version", "backend", "operation", "parameters", "files"}
            and type(request["schema_version"]) is int and request["schema_version"] == 1
            and request["backend"] == release["backend"] and request["operation"] in release["operations"]
            and type(request["parameters"]) is dict and type(request["files"]) is list
            and 1 <= len(request["files"]) <= 4, REFUSAL)
    names = set()
    for item in request["files"]:
        require(type(item) is dict and set(item) == {"name", "path", "sha"}
                and type(item["name"]) is str and item["name"] in INPUT_ROLES
                and item["name"] not in names and item["path"] == item["name"] + ".artifact"
                and type(item["sha"]) is str and re.fullmatch(r"[a-f0-9]{64}", item["sha"]), REFUSAL)
        names.add(item["name"])
    require(type(receipt) is dict and set(receipt) == {"schema_version", "kind", "binding", "request_sha256",
            "release_sha256", "image", "backend", "runtime_sha256", "remote_job_id", "remote_invocation_id",
            "state", "artifacts", "cost"} and type(receipt["schema_version"]) is int
            and receipt["schema_version"] == 1 and receipt["kind"] == "remote_worker_receipt"
            and receipt["state"] == "completed" and receipt["cost"] == {"state": "unknown", "nano_usd": None}
            and receipt["release_sha256"] == digest(release)
            and all(receipt[key] == release[key] for key in ("image", "backend", "runtime_sha256"))
            and all(receipt[key] == client.identity[key] for key in ("remote_job_id", "remote_invocation_id"))
            and client.identity["binding_id"] == "radm_" + receipt["request_sha256"], REFUSAL)
    _binding(receipt["binding"]); _descriptors(receipt["artifacts"], release["caps"])
    require(type(manifest) is dict and set(manifest) == {"schema_version", "backend", "operation", "complete",
            "request_sha256", "outputs", "summary", "error", "worker_source_sha256", "isolation"}
            and type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and manifest["complete"] is True and manifest["error"] is None
            and manifest["backend"] == request["backend"] and manifest["operation"] == request["operation"]
            and manifest["request_sha256"] == digest(request)
            and manifest["worker_source_sha256"] == release["source_sha256"]["research_lab/backends/tiny_worker.py"]
            and manifest_hash == (hashlib.sha256(manifest_blob).hexdigest() + "\n").encode()
            and type(manifest["summary"]) is dict and type(manifest["isolation"]) is str
            and type(manifest["outputs"]) is list and len(manifest["outputs"]) == len(receipt["artifacts"]), REFUSAL)
    outputs = []
    for item in manifest["outputs"]:
        require(type(item) is dict and set(item) == {"name", "path", "sha256", "size_bytes", "media_type", "visibility"}
                and item["media_type"] in {"application/json", "application/x-pytorch", "application/x-npz"}, REFUSAL)
        outputs.append({**{key: item[key] for key in ("name", "path", "sha256", "size_bytes")}, "role": item["visibility"]})
    require(sorted(outputs, key=lambda item: item["name"]) == sorted(receipt["artifacts"], key=lambda item: item["name"]), REFUSAL)
    _summary(custody, client.identity["binding_id"], receipt["request_sha256"], receipt)
    require(custody["disposition"] in {"candidate", "duplicate"} and custody["unresolved_conflict"] is False
            and custody["first_receipt_sha256"] == digest(receipt)
            and custody["artifact_count"] == len(receipt["artifacts"]), REFUSAL)
    return receipt, custody


def publish_completion_once(config, *, workspace, expected_release):
    """Config is exact loopback host/port/binding/token/job/invocation mapping.

    The reviewed release is supplied by the caller, never learned from an ACK.
    Only retained JSON sidecars are read; no tensors/data/compute are opened.
    A prior intent (including partial failure) refuses before another HTTP call.
    """
    root = None
    try:
        require(type(config) is dict and set(config) == CONFIG_FIELDS, REFUSAL)
        client = LoopbackWorkerClient(**config)
        release = validate_release(expected_release)
        root = _open_workspace(workspace)
        for name in ("completion-intent.json", "completion-ack.json"):
            try:
                os.stat(name, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ContractError(REFUSAL)
        request_blob = _read(root, "inputs/request.json")
        manifest_blob = _read(root, "outputs/manifest.json")
        receipt_blob = _read(root, "worker-receipt.json")
        custody_blob = _read(root, "custody.json")
        receipt, custody = _verify(client, release, request_blob, manifest_blob, receipt_blob, custody_blob,
                                   _read(root, "outputs/manifest.sha256", 65))
        fields = {"request": base64.b64encode(request_blob).decode("ascii"),
                  "manifest": base64.b64encode(manifest_blob).decode("ascii")}
        require(len(canonical_json({**client.identity, **fields})) <= BODY_LIMIT, REFUSAL)
        intent = {"schema_version": 1, **client.identity, "host": config["host"], "port": config["port"],
                  "release_sha256": digest(release), "worker_request_sha256": hashlib.sha256(request_blob).hexdigest(),
                  "manifest_sha256": hashlib.sha256(manifest_blob).hexdigest(),
                  "custody_receipt_sha256": digest(receipt), "custody_sha256": hashlib.sha256(custody_blob).hexdigest(),
                  "start_authorized": False, "retry_authorized": False}
        _write_new(root, "completion-intent.json", intent)  # Exclusive before any potentially ambiguous effect.
        answer = client._post("/v1/completion", fields, byte_limit=4096)
        answer = project_summary(answer, binding_id=client.identity["binding_id"], request_blob=request_blob,
                                 manifest_blob=manifest_blob, custody_receipt_sha256=digest(receipt))
        expected_id = "rcomp_" + digest({"schema_version": 1, "binding_id": client.identity["binding_id"],
            "request_sha256": receipt["request_sha256"], "release_sha256": digest(release),
            **{key: answer[key] for key in ("custody_receipt_sha256", "worker_request_sha256", "manifest_sha256")}})
        require(answer["completion_id"] == expected_id, REFUSAL)
        _write_new(root, "completion-ack.json", answer)
        return answer
    except Exception:
        raise ContractError(REFUSAL) from None
    finally:
        if root is not None:
            os.close(root)
