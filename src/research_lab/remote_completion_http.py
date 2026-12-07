"""One loopback completion-sidecar route; custody evidence is not acceptance.

Reuse the frozen worker server's bounded threads, socket deadline and closed
error handling, but replace POST dispatch before serving. No start/byte/admin
route is exposed. Pin this adapter and its reused sources in deployment: a core
completion release is not automatically a transport release. I/O expiration
cannot cancel an already entered trusted coordinator operation.
"""
from __future__ import annotations

import base64
import hashlib
import re

from .contracts import ContractError, canonical_json, require
from .remote_admission import RemoteAdmission
from .remote_worker_http import _json, make_worker_server

SIDECAR_LIMIT = 1024 * 1024
BODY_LIMIT = 3 * 1024 * 1024
IDENTITY_FIELDS = {"binding_id", "remote_job_id", "remote_invocation_id"}
FIELDS = IDENTITY_FIELDS | {"request", "manifest"}
FALSE_FLAGS = {"provider_authenticated", "accepted", "settlement_authorized",
               "reservation_released", "start_authorized"}
SUMMARY_FIELDS = FALSE_FLAGS | {"schema_version", "binding_id", "completion_id", "request_sha256",
    "worker_request_sha256", "manifest_sha256", "custody_receipt_sha256", "completion_release_sha256",
    "disposition", "evidence_complete", "unresolved_conflict", "head"}


def project_summary(value, *, binding_id, request_blob, manifest_blob, custody_receipt_sha256=None):
    require(type(value) is dict and set(value) == SUMMARY_FIELDS, "Exact completion summary required")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["binding_id"] == binding_id and value["request_sha256"] == binding_id[5:], "Original binding required")
    require(type(value["completion_id"]) is str and re.fullmatch(r"rcomp_[a-f0-9]{64}", value["completion_id"]),
            "Exact completion identity required")
    for key in ("request_sha256", "worker_request_sha256", "manifest_sha256", "custody_receipt_sha256",
                "completion_release_sha256", "head"):
        require(type(value[key]) is str and re.fullmatch(r"[a-f0-9]{64}", value[key]), "Exact digest required")
    require(custody_receipt_sha256 is None or value["custody_receipt_sha256"] == custody_receipt_sha256,
            "Original custody required")
    require(all(value[key] is False for key in FALSE_FLAGS), "Evidence is not authority")
    require(value["disposition"] in {"candidate", "duplicate", "conflict"}
            and type(value["evidence_complete"]) is bool and type(value["unresolved_conflict"]) is bool
            and value["evidence_complete"] is (not value["unresolved_conflict"])
            and (value["disposition"] == "conflict") == value["unresolved_conflict"],
            "Bounded evidence state required")
    # Conflicts name the first retained pair, never mislabel a later pair as accepted.
    require(value["unresolved_conflict"] or (
        value["worker_request_sha256"] == hashlib.sha256(request_blob).hexdigest()
        and value["manifest_sha256"] == hashlib.sha256(manifest_blob).hexdigest()), "Original sidecars required")
    return dict(value)


def _decode(text):
    require(type(text) is str and 0 < len(text) <= 4 * ((SIDECAR_LIMIT + 2) // 3), "Bounded sidecar required")
    blob = base64.b64decode(text, validate=True)
    require(0 < len(blob) <= SIDECAR_LIMIT and base64.b64encode(blob).decode("ascii") == text,
            "Canonical base64 required")
    require(canonical_json(_json(blob)) == blob, "Canonical JSON sidecar required")
    return blob


def make_completion_server(completion, *, host="127.0.0.1", port=0, request_timeout_seconds=60):
    """Configure trusted completion object locally; constructor does no command."""
    server = make_worker_server(None, None, host=host, port=port, request_timeout_seconds=request_timeout_seconds)

    class Handler(server.RequestHandlerClass):
        server_version = "ResearchLabCompletion"

        def do_POST(self):
            if self.path != "/v1/completion":
                self._reply(404, {"error": "Completion route unavailable"})
                return
            if not self.server.upload_slot.acquire(blocking=False):
                self._reply(503, {"error": "Completion capacity unavailable", "retry_authorized": False})
                return
            try:
                self._post()
            finally:
                self.server.upload_slot.release()

        def _post(self):
            try:
                require(all(not self.headers.get_all(key) for key in
                            ("Transfer-Encoding", "Content-Encoding", "Expect", "Origin")), "Unsupported framing")
                require(self.headers.get_all("Content-Type") == ["application/json"], "JSON required")
                lengths = self.headers.get_all("Content-Length")
                require(lengths is not None and len(lengths) == 1 and re.fullmatch(r"[0-9]{1,9}", lengths[0]),
                        "Exact length required")
                size = int(lengths[0]); require(0 < size <= BODY_LIMIT, "Body limit")
                auth = self.headers.get_all("Authorization")
                require(auth is not None and len(auth) == 1 and re.fullmatch(r"Bearer [a-f0-9]{64}", auth[0]),
                        "Scoped bearer required")
                body = self.rfile.read(size)
                require(len(body) == size, "Complete body required")
                self._live()
                value = _json(body)
                require(type(value) is dict and set(value) == FIELDS, "Exact completion fields required")
                binding = value["binding_id"]
                credentials = {key: value[key] for key in ("remote_job_id", "remote_invocation_id")}
                credentials["token"] = auth[0][7:]
                RemoteAdmission.validate_start(binding, **credentials)  # Static, read-free validation only.
                request_blob, manifest_blob = _decode(value["request"]), _decode(value["manifest"])
                self._live()
            except Exception:
                self._reply(400, {"error": "Completion request refused before operation", "retry_authorized": False})
                return
            try:
                # Exactly once. Even a refusal/output failure can follow a commit.
                result = completion.submit_sidecars(binding, **credentials,
                    request_blob=request_blob, manifest_blob=manifest_blob)
            except ContractError:
                self._reply(409, {"error": "Completion refused; inspect original binding",
                                  "effects": "unknown", "retry_authorized": False})
                return
            except Exception:
                self._reply(500, {"error": "Completion outcome requires reconciliation",
                                  "effects": "unknown", "retry_authorized": False})
                return
            try:
                self._reply(200, project_summary(result, binding_id=binding,
                    request_blob=request_blob, manifest_blob=manifest_blob))
            except Exception:
                try:
                    self._reply(500, {"error": "Completion output requires reconciliation",
                                      "effects": "unknown", "retry_authorized": False})
                except Exception:
                    self.close_connection = True

    server.RequestHandlerClass = Handler
    return server
