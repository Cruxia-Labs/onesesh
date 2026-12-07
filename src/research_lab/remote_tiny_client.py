"""One-shot loopback transport and fixed tiny worker bridge.

This is not a Modal launcher, an OS sandbox, a provider attestation or a model
acceptance path. The caller supplies one reviewed request/release identity and
a fresh private workspace. A failed/uncertain start is never retried. Tokens
stay in memory; neither worker output nor errors can select another endpoint.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

from .contracts import ContractError, canonical_json, digest, require
from .remote_worker_contracts import CAPS, validate_request, validate_receipt, verify_inputs

REFUSAL = "Remote tiny worker stopped; reconcile the original binding, do not resend"
CONTROL_LIMIT = 1024 * 1024


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _json(blob):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, REFUSAL)
            result[key] = value
        return result
    def constant(_):
        raise ContractError(REFUSAL)
    return json.loads(blob, object_pairs_hook=pairs, parse_constant=constant)


class LoopbackWorkerClient:
    """No proxies, redirects, fallback or retries. Local qualification only."""

    def __init__(self, *, host, port, binding_id, token, remote_job_id, remote_invocation_id):
        require(host == "127.0.0.1" and type(port) is int and 1 <= port <= 65535, REFUSAL)
        require(type(token) is str and re.fullmatch(r"[0-9a-f]{64}", token) is not None, REFUSAL)
        require(type(binding_id) is str and re.fullmatch(r"radm_[0-9a-f]{64}", binding_id) is not None, REFUSAL)
        require(all(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", value)
                    for value in (remote_job_id, remote_invocation_id)), REFUSAL)
        self.host, self.port, self._token = host, port, token
        self.identity = dict(binding_id=binding_id, remote_job_id=remote_job_id,
                             remote_invocation_id=remote_invocation_id)
        self._start_used = False

    def _post(self, path, fields=None, *, byte_limit=CONTROL_LIMIT, binary=False):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            body = canonical_json({**self.identity, **(fields or {})})
            connection.request("POST", path, body=body, headers={
                "Authorization": "Bearer " + self._token, "Content-Type": "application/json",
                "Content-Length": str(len(body)), "Connection": "close"})
            response = connection.getresponse()
            headers = response.getheaders()
            lengths = [value for name, value in headers if name.lower() == "content-length"]
            require(response.status == 200 and len(lengths) == 1 and lengths[0].isdigit(), REFUSAL)
            require(not any(name.lower() in {"transfer-encoding", "content-encoding", "location"}
                            for name, _ in headers), REFUSAL)
            size = int(lengths[0]); require(size <= byte_limit, REFUSAL)
            media = [value for name, value in headers if name.lower() == "content-type"]
            expected = "application/octet-stream" if binary else "application/json"
            require(len(media) == 1 and media[0].split(";")[0] == expected, REFUSAL)
            blob = response.read(size + 1)
            require(len(blob) == size, REFUSAL)
            return blob if binary else _json(blob)
        except Exception:
            raise ContractError(REFUSAL) from None
        finally:
            connection.close()

    def start(self):
        require(not self._start_used, REFUSAL)
        self._start_used = True  # Set before any external outcome can become unknown.
        result = self._post("/v1/start")
        require(type(result) is dict and set(result) == {
            *self.identity, "request_sha256", "head", "start_authorized", "accepted",
            "settlement_authorized", "reservation_released", "provider_attested"}, REFUSAL)
        require(all(result[key] == value for key, value in self.identity.items())
                and result["request_sha256"] == self.identity["binding_id"][5:]
                and result["start_authorized"] is True
                and all(result[key] is False for key in ("accepted", "settlement_authorized",
                                                        "reservation_released", "provider_attested")), REFUSAL)
        return result

    def context(self):
        return self._post("/v1/context", byte_limit=2 * CONTROL_LIMIT + 32)

    def input(self, name, size):
        require(type(size) is int and 0 <= size <= CAPS["file_bytes"], REFUSAL)
        return self._post("/v1/input", {"name": name}, byte_limit=size, binary=True)

    def publish(self, receipt, blobs):
        require(type(blobs) is dict and len(blobs) <= CAPS["output_files"]
                and all(type(blob) is bytes and len(blob) <= CAPS["file_bytes"] for blob in blobs.values())
                and sum(map(len, blobs.values())) <= CAPS["total_output_bytes"], REFUSAL)
        encoded = {name: base64.b64encode(blob).decode("ascii") for name, blob in blobs.items()}
        return self._post("/v1/result", {"receipt": receipt, "blobs": encoded})


def source_fingerprints():
    """Closed fixed-worker source profile, without importing NumPy or Torch."""
    root = Path(__file__).parent
    paths = ("__init__.py", "contracts.py", "remote_worker_contracts.py", "remote_tiny_client.py",
             "backends/__init__.py", "backends/tiny_worker.py", "backends/tiny_revision.py",
             "backends/tiny_data.py")
    return {"research_lab/" + name: _sha((root / name).read_bytes()) for name in paths}


def _require_fresh_worker():
    # Disk hashes cannot attest cached Python code from an earlier release.
    require(not any(name in sys.modules for name in (
        "torch", "numpy", "research_lab.backends.tiny_worker",
        "research_lab.backends.tiny_revision", "research_lab.backends.tiny_data")), REFUSAL)


def _new_workspace(path):
    require(path.is_absolute() and ".." not in path.parts, REFUSAL)
    current = Path(path.anchor)
    for part in path.parts[1:-1]:
        current /= part
        info = current.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode), REFUSAL)
    path.mkdir(mode=0o700)  # Exclusive; never reuse a partially executed workspace.
    require(stat.S_IMODE(path.stat().st_mode) == 0o700, REFUSAL)


def _write_new(path, blob):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(blob); output.flush(); os.fsync(output.fileno())


def _read_file(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, REFUSAL)
        blob = source.read(limit + 1)
        require(len(blob) == info.st_size, REFUSAL)
        return blob


def run_tiny_once(client, *, expected_release_sha256, image_identity, workspace):
    """Run fixed tiny code after a unique grant; retain bytes, never accept them.

    ``image_identity`` is supplied by a trusted launch boundary, not attested by
    this function. Local use proves byte flow only. Caps require a real isolated
    worker boundary before remote deployment. Failures preserve the workspace
    and obligation; recovery must not call this function again for that binding.
    """
    stage = "workspace"
    began = time.monotonic()
    try:
        workspace = Path(workspace)
        _new_workspace(workspace)
        def record(name):
            _write_new(workspace / (name + ".json"), canonical_json({
                "stage": name, "binding_id": client.identity["binding_id"],
                "elapsed_seconds": time.monotonic() - began}))
        _require_fresh_worker()
        stage = "start"; record(stage)
        grant = client.start()
        stage = "context"; record(stage)
        context = client.context()
        require(type(context) is dict and set(context) == {"request", "release"}, REFUSAL)
        release = context["release"]
        request = validate_request(context["request"], release=release)
        require(digest(release) == expected_release_sha256 and release["image"] == image_identity
                and release["source_sha256"] == source_fingerprints()
                and request["request_sha256"] == grant["request_sha256"], REFUSAL)
        stage = "inputs"; record(stage)
        blobs = {item["name"]: client.input(item["name"], item["size_bytes"])
                 for item in request["spec"]["inputs"]}
        verify_inputs(request, release=release, blobs=blobs)
        inputs = workspace / "inputs"; inputs.mkdir(mode=0o700)
        for item in request["spec"]["inputs"]:
            _write_new(inputs / item["path"], blobs[item["name"]])
        local_request = {"schema_version": 1, "backend": release["backend"],
                         "operation": request["spec"]["operation"], "parameters": request["spec"]["parameters"],
                         "files": [{"name": item["name"], "path": item["path"], "sha": item["sha256"]}
                                   for item in request["spec"]["inputs"]]}
        _write_new(inputs / "request.json", canonical_json(local_request))
        # Numerical code is imported only after the grant and all input hashes.
        stage = "runtime"; record(stage)
        import torch
        from .backends import tiny_revision as tiny, tiny_worker as worker
        from .backends import tiny_data
        root = Path(__file__).resolve().parent
        for module, name in ((tiny, "tiny_revision.py"), (worker, "tiny_worker.py"), (tiny_data, "tiny_data.py")):
            expected_path = root / "backends" / name
            require(Path(module.__file__).resolve() == expected_path
                    and Path(module.__spec__.origin).resolve() == expected_path, REFUSAL)
        torch.set_num_threads(tiny.THREADS)
        require(digest(tiny.runtime_identity()) == release["runtime_sha256"]
                and source_fingerprints() == release["source_sha256"], REFUSAL)
        stage = "compute"; record(stage)
        output = workspace / "outputs"
        response = worker.run_request(inputs / "request.json", output)
        require(response["complete"] is True, REFUSAL)
        manifest_bytes = _read_file(output / "manifest.json", CONTROL_LIMIT)
        require(_sha(manifest_bytes) == response["manifest_sha256"], REFUSAL)
        manifest = _json(manifest_bytes)
        require(manifest["complete"] is True and manifest["request_sha256"] == digest(local_request)
                and manifest["worker_source_sha256"] == release["source_sha256"]["research_lab/backends/tiny_worker.py"], REFUSAL)
        references = manifest["outputs"]
        require(len(references) == len(request["spec"]["outputs"])
                and len({item["name"] for item in references}) == len(references), REFUSAL)
        indexed = {item["name"]: item for item in references}
        artifacts, result_blobs = [], {}
        for slot in request["spec"]["outputs"]:
            item = indexed[slot["name"]]
            require(item["path"] == slot["path"] and item["visibility"] == slot["role"], REFUSAL)
            blob = _read_file(output / slot["path"], release["caps"]["file_bytes"])
            require(_sha(blob) == item["sha256"] and len(blob) == item["size_bytes"], REFUSAL)
            artifacts.append({**slot, "sha256": _sha(blob), "size_bytes": len(blob)})
            result_blobs[slot["name"]] = blob
        receipt = {"schema_version": 1, "kind": "remote_worker_receipt", "binding": request["binding"],
                   "request_sha256": request["request_sha256"], "release_sha256": digest(release),
                   "image": release["image"], "backend": release["backend"], "runtime_sha256": release["runtime_sha256"],
                   "remote_job_id": client.identity["remote_job_id"],
                   "remote_invocation_id": client.identity["remote_invocation_id"], "state": "completed",
                   "artifacts": artifacts, "cost": {"state": "unknown", "nano_usd": None}}
        validate_receipt(receipt, request=request, release=release)
        _write_new(workspace / "worker-receipt.json", canonical_json(receipt))
        stage = "publish"; record(stage)
        custody = client.publish(receipt, result_blobs)
        require(custody["binding_id"] == client.identity["binding_id"]
                and custody["request_sha256"] == request["request_sha256"]
                and custody["publication_sha256"] == digest(receipt)
                and custody["collection_state"] == "bytes_verified"
                and custody["disposition"] in {"candidate", "duplicate"}
                and custody["unresolved_conflict"] is False
                and all(custody[key] is False for key in ("accepted", "settlement_authorized",
                                                        "reservation_released", "provider_attested")), REFUSAL)
        _write_new(workspace / "custody.json", canonical_json(custody))
        return {"completed": True, "custody": custody, "summary": manifest["summary"],
                "elapsed_seconds": time.monotonic() - began, "isolation_attested": False,
                "provider_attested": False, "accepted": False}
    except Exception:
        # A failure may follow a committed start or publication. No blind resend.
        raise ContractError(REFUSAL + " (stage: " + stage + ")") from None
