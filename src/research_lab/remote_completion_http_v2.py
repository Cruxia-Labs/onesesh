"""Explicit v2 completion route; no v1 upgrade or additional effect authority.

The closed handler is versioned explicitly; thread/deadline and byte/JSON bounds
are reused from frozen transports. Worker sidecars stay schema 1. Only completion
projection/identity and the route are v2. Pin all reused code in deployment.
"""
from __future__ import annotations

import hashlib
import re

from .contracts import ContractError, require
from .remote_admission import RemoteAdmission
from .remote_worker_http import _json, make_worker_server
from .remote_completion_http import BODY_LIMIT, FIELDS, FALSE_FLAGS, SUMMARY_FIELDS, _decode


def project_summary_v2(value, *, binding_id, request_blob, manifest_blob, custody_receipt_sha256=None):
    require(type(value) is dict and set(value) == SUMMARY_FIELDS, "Exact v2 completion summary required")
    require(type(value["schema_version"]) is int and value["schema_version"] == 2
            and value["binding_id"] == binding_id and value["request_sha256"] == binding_id[5:], "Original v2 binding required")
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
            and (value["disposition"] == "conflict") == value["unresolved_conflict"], "Bounded v2 evidence state required")
    require(value["unresolved_conflict"] or (
        value["worker_request_sha256"] == hashlib.sha256(request_blob).hexdigest()
        and value["manifest_sha256"] == hashlib.sha256(manifest_blob).hexdigest()), "Original sidecars required")
    return dict(value)


def make_completion_server_v2(completion, *, host="127.0.0.1", port=0, request_timeout_seconds=60):
    """Only /v2/completion; caller explicitly installs/configures RemoteCompletionV2."""
    server = make_worker_server(None, None, host=host, port=port, request_timeout_seconds=request_timeout_seconds)

    class Handler(server.RequestHandlerClass):
        server_version = "ResearchLabCompletionV2"

        def do_POST(self):
            if self.path != "/v2/completion":
                self._reply(404, {"error": "V2 completion route unavailable"})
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
                RemoteAdmission.validate_start(binding, **credentials)
                request_blob, manifest_blob = _decode(value["request"]), _decode(value["manifest"])
                self._live()
            except Exception:
                self._reply(400, {"error": "V2 completion request refused before operation", "retry_authorized": False})
                return
            try:
                result = completion.submit_sidecars(binding, **credentials,
                    request_blob=request_blob, manifest_blob=manifest_blob)
            except ContractError:
                self._reply(409, {"error": "V2 completion refused; inspect original binding",
                                  "effects": "unknown", "retry_authorized": False})
                return
            except Exception:
                self._reply(500, {"error": "V2 completion outcome requires reconciliation",
                                  "effects": "unknown", "retry_authorized": False})
                return
            try:
                self._reply(200, project_summary_v2(result, binding_id=binding,
                    request_blob=request_blob, manifest_blob=manifest_blob))
            except Exception:
                try:
                    self._reply(500, {"error": "V2 completion output requires reconciliation",
                                      "effects": "unknown", "retry_authorized": False})
                except Exception:
                    self.close_connection = True

    server.RequestHandlerClass = Handler
    return server
