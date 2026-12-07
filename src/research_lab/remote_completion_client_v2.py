"""Explicit one-shot v2 sidecar publication from a completed worker workspace.

No numerical/start/input actions. V1 records are neither replaced nor silently
upgraded; the caller deliberately selects this route and reviewed worker release.
The fixed worker request/manifest/custody remain schema 1. V2 has its own intent,
ACK, completion schema and identity hash domain. Errors never authorize resend.
"""
from __future__ import annotations

import base64
import hashlib
import os

from .contracts import ContractError, canonical_json, digest, require
from .remote_completion_client import (CONFIG_FIELDS, REFUSAL, _open_workspace, _read, _verify, _write_new)
from .remote_completion_http import BODY_LIMIT
from .remote_completion_http_v2 import project_summary_v2
from .remote_tiny_client import LoopbackWorkerClient
from .remote_worker_contracts import validate_release


def publish_completion_v2_once(config, *, workspace, expected_release):
    """One /v2/completion POST; lost ACK keeps an exclusive v2 intent."""
    root = None
    try:
        require(type(config) is dict and set(config) == CONFIG_FIELDS, REFUSAL)
        client = LoopbackWorkerClient(**config)
        release = validate_release(expected_release)
        root = _open_workspace(workspace)
        for name in ("completion-v2-intent.json", "completion-v2-ack.json"):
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
        receipt, _ = _verify(client, release, request_blob, manifest_blob, receipt_blob, custody_blob,
                             _read(root, "outputs/manifest.sha256", 65))
        fields = {"request": base64.b64encode(request_blob).decode("ascii"),
                  "manifest": base64.b64encode(manifest_blob).decode("ascii")}
        require(len(canonical_json({**client.identity, **fields})) <= BODY_LIMIT, REFUSAL)
        intent = {"schema_version": 2, **client.identity, "host": config["host"], "port": config["port"],
                  "release_sha256": digest(release), "worker_request_sha256": hashlib.sha256(request_blob).hexdigest(),
                  "manifest_sha256": hashlib.sha256(manifest_blob).hexdigest(),
                  "custody_receipt_sha256": digest(receipt), "custody_sha256": hashlib.sha256(custody_blob).hexdigest(),
                  "start_authorized": False, "retry_authorized": False}
        _write_new(root, "completion-v2-intent.json", intent)
        answer = client._post("/v2/completion", fields, byte_limit=4096)
        answer = project_summary_v2(answer, binding_id=client.identity["binding_id"], request_blob=request_blob,
                                    manifest_blob=manifest_blob, custody_receipt_sha256=digest(receipt))
        expected_id = "rcomp_" + digest({"schema_version": 2, "binding_id": client.identity["binding_id"],
            "request_sha256": receipt["request_sha256"], "release_sha256": digest(release),
            **{key: answer[key] for key in ("custody_receipt_sha256", "worker_request_sha256", "manifest_sha256")}})
        require(answer["completion_id"] == expected_id, REFUSAL)
        _write_new(root, "completion-v2-ack.json", answer)
        return answer
    except Exception:
        raise ContractError(REFUSAL) from None
    finally:
        if root is not None:
            os.close(root)
