"""Loopback-only byte custody for an exact admitted remote worker.

POST start/context/input use binding_id, remote_job_id and remote_invocation_id;
input adds name. POST result adds receipt and a name -> canonical base64 map.
Every request uses one scoped Bearer token. No admin, settlement or model API.
Default limits cover the pure contract; a caller may explicitly choose a lower
max_result_body_bytes transport cap. One upload is buffered at a time. Closing
network I/O on deadline cannot cancel a trusted operation already in progress.
Pin this adapter separately in the deployed source manifest: the existing I/O
release binds its custody implementation, not this new network adapter.
"""
from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re
import socket
import threading
import time

from .contracts import ContractError, canonical_json, digest, require
from .remote_admission_http import BODY_LIMIT as START_LIMIT, FIELDS, _project as project_start
from .remote_worker_contracts import CAPS, MAX_JSON_BYTES, validate_receipt, validate_release, validate_request

MAX_RESULT_BODY = 180 * 1024 * 1024
CONTROL_LIMIT = 4096
CONTEXT_LIMIT = 2 * MAX_JSON_BYTES + 32
ROUTES = {"/v1/start": FIELDS, "/v1/context": FIELDS,
          "/v1/input": FIELDS | {"name"}, "/v1/result": FIELDS | {"receipt", "blobs"}}
FALSE_FLAGS = {"start_authorized", "accepted", "settlement_authorized", "reservation_released", "provider_attested"}
SUMMARY_FIELDS = FALSE_FLAGS | {"schema_version", "binding_id", "request_sha256", "io_release_sha256",
    "disposition", "collection_state", "first_receipt_sha256", "publication_count", "artifact_count",
    "unresolved_conflict", "head", "publication_sha256", "duplicate"}


def _json(body):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "Duplicate field")
            value[key] = item
        return value
    def invalid(_):
        raise ContractError("Nonfinite JSON")
    value = json.loads(body.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)
    # Bound structural work separately from the potentially large base64 values.
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop(); count += 1
        require(depth <= 20 and count <= 25000, "JSON structure limit")
        if type(item) is dict:
            for key, child in item.items():
                require(type(key) is str and len(key.encode("utf-8")) <= 800, "Bounded JSON key")
                pending.append((child, depth + 1))
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            item.encode("utf-8")
        else:
            require(item is None or type(item) in {bool, int, float}, "JSON scalar required")
            require(type(item) is not float or math.isfinite(item), "Finite JSON required")
    return value


def _context(value, binding_id):
    require(type(value) is dict and set(value) == {"request", "release"}, "Exact context required")
    release = validate_release(value["release"])
    request = validate_request(value["request"], release=release)
    require(binding_id == "radm_" + request["request_sha256"], "Original context required")
    return dict(request=request, release=release)


def _publication(value, context, credentials):
    receipt = validate_receipt(value["receipt"], **context)
    require(receipt["state"] == "completed" and receipt["cost"] == {"state": "unknown", "nano_usd": None}
            and all(receipt[key] == credentials[key] for key in ("remote_job_id", "remote_invocation_id")),
            "Exact completed custody receipt required")
    encoded = value["blobs"]
    descriptors = receipt["artifacts"]
    require(type(encoded) is dict and set(encoded) == {item["name"] for item in descriptors}, "Exact output names required")
    # validate_receipt already enforces per-release file/count/aggregate caps.
    blobs = {}
    for item in descriptors:
        text = encoded[item["name"]]
        require(type(text) is str and len(text) == 4 * ((item["size_bytes"] + 2) // 3), "Exact encoded size required")
        blob = base64.b64decode(text, validate=True)
        require(len(blob) == item["size_bytes"] and base64.b64encode(blob).decode("ascii") == text
                and hashlib.sha256(blob).hexdigest() == item["sha256"], "Canonical verified bytes required")
        blobs[item["name"]] = blob
    return receipt, blobs


def _summary(value, binding_id, request_sha256, receipt):
    require(type(value) is dict and set(value) == SUMMARY_FIELDS, "Exact custody summary required")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["binding_id"] == binding_id and value["request_sha256"] == request_sha256
            and value["publication_sha256"] == digest(receipt), "Original publication required")
    require(all(value[key] is False for key in FALSE_FLAGS), "Custody is not acceptance")
    for key in ("request_sha256", "io_release_sha256", "first_receipt_sha256", "head", "publication_sha256"):
        require(type(value[key]) is str and re.fullmatch(r"[a-f0-9]{64}", value[key]), "Exact digest required")
    require(value["disposition"] in {"candidate", "duplicate", "conflict"}
            and value["collection_state"] == "bytes_verified"
            and type(value["unresolved_conflict"]) is bool and type(value["duplicate"]) is bool
            and (value["disposition"] == "conflict") == value["unresolved_conflict"], "Bounded custody state required")
    require(type(value["publication_count"]) is int and 1 <= value["publication_count"] <= 9
            and type(value["artifact_count"]) is int and 1 <= value["artifact_count"] <= CAPS["output_files"],
            "Bounded custody counts required")
    return dict(value)


def make_worker_server(admission, worker_io, *, host="127.0.0.1", port=0,
                       max_result_body_bytes=MAX_RESULT_BODY, request_timeout_seconds=60):
    """Bind only loopback; constructors perform no coordinator command.

    Trusted objects are configured by the coordinator, never supplied over HTTP.
    A lower explicit upload cap is a transport limit, not a rewritten release.
    Clients must know that configured cap. No automatic retry/lease renewal.
    """
    require(host == "127.0.0.1" and type(port) is int and 0 <= port <= 65535, "Loopback binding required")
    require(type(max_result_body_bytes) is int and 1024 <= max_result_body_bytes <= MAX_RESULT_BODY, "Upload cap required")
    require(type(request_timeout_seconds) in {int, float} and math.isfinite(request_timeout_seconds)
            and 0 < request_timeout_seconds <= 3600, "Finite I/O deadline required")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = "ResearchLabWorkerIO"
        sys_version = ""

        def setup(self):
            super().setup()
            self.deadline = time.monotonic() + request_timeout_seconds
            self.expired = threading.Event()
            self.timer = threading.Timer(request_timeout_seconds, self._expire)
            self.timer.daemon = True
            self.timer.start()

        def _expire(self):
            self.expired.set()
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def _live(self):
            require(not self.expired.is_set() and time.monotonic() < self.deadline, "Request expired")

        def finish(self):
            self.timer.cancel()
            try:
                super().finish()
            except OSError:
                pass

        def log_message(self, *_args):
            pass

        def _bytes(self, status, blob, content_type):
            self._live()
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(blob)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            if content_type == "application/octet-stream":
                self.send_header("X-Content-SHA256", hashlib.sha256(blob).hexdigest())
            self.end_headers()
            self.wfile.write(blob)

        def _reply(self, status, value, limit=CONTROL_LIMIT):
            blob = canonical_json(value)
            require(len(blob) <= limit, "Response limit")
            self._bytes(status, blob, "application/json")

        def send_error(self, code, message=None, explain=None):
            self._reply(code if type(code) is int and 400 <= code <= 599 else 400,
                        {"error": "Malformed or unsupported worker request"})

        def _method_refused(self):
            self._reply(405, {"error": "Only explicit worker POST operations are supported"})

        do_GET = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _method_refused

        def do_POST(self):
            if self.path not in ROUTES:
                self._reply(404, {"error": "Worker route unavailable"})
                return
            uploading = self.path == "/v1/result"
            if uploading and not self.server.upload_slot.acquire(blocking=False):
                self._reply(503, {"error": "Upload capacity unavailable", "retry_authorized": False})
                return
            try:
                self._post()
            finally:
                if uploading:
                    self.server.upload_slot.release()

        def _start(self, binding, credentials, value):
            try:
                result = admission.admit_start(binding, **credentials)
            except ContractError:
                self._reply(409, {"error": "Admission refused; inspect original binding", "retry_authorized": False})
                return
            except Exception:
                self._reply(500, {"error": "Admission outcome requires reconciliation", "effects": "unknown", "retry_authorized": False})
                return
            try:
                projected = project_start(result, {key: value[key] for key in FIELDS})
            except Exception:
                self._reply(500, {"error": "Admission output requires reconciliation", "effects": "unknown", "retry_authorized": False})
                return
            try:
                self._reply(200, projected)
            except Exception:
                self.close_connection = True

        def _post(self):
            try:
                require(all(not self.headers.get_all(key) for key in
                            ("Transfer-Encoding", "Content-Encoding", "Expect", "Origin")), "Unsupported framing")
                require(self.headers.get_all("Content-Type") == ["application/json"], "JSON required")
                lengths = self.headers.get_all("Content-Length")
                require(lengths is not None and len(lengths) == 1 and re.fullmatch(r"[0-9]{1,9}", lengths[0]), "Exact length required")
                size = int(lengths[0])
                limit = max_result_body_bytes if self.path == "/v1/result" else START_LIMIT if self.path == "/v1/start" else CONTROL_LIMIT
                require(0 < size <= limit, "Request size limit")
                auth = self.headers.get_all("Authorization")
                require(auth is not None and len(auth) == 1 and re.fullmatch(r"Bearer [a-f0-9]{64}", auth[0]), "Scoped bearer required")
                body = self.rfile.read(size)
                require(len(body) == size, "Complete request required")
                self._live()
                value = _json(body)
                require(type(value) is dict and set(value) == ROUTES[self.path], "Exact operation fields required")
                credentials = {key: value[key] for key in ("remote_job_id", "remote_invocation_id")}
                credentials["token"] = auth[0][7:]
                binding = value["binding_id"]
                admission.validate_start(binding, **credentials)
                if self.path == "/v1/input":
                    require(type(value["name"]) is str and re.fullmatch(r"[a-z_]{1,40}", value["name"]), "Bounded input name required")
                self._live()
            except Exception:
                self._reply(400, {"error": "Worker request refused before operation", "retry_authorized": False})
                return
            if self.path == "/v1/start":
                self._start(binding, credentials, value)
                return
            try:
                context = _context(worker_io.get_context(binding, **credentials), binding)
                self._live()
                if self.path == "/v1/context":
                    self._reply(200, context, CONTEXT_LIMIT)
                    return
                if self.path == "/v1/input":
                    rows = [item for item in context["request"]["spec"]["inputs"] if item["name"] == value["name"]]
                    require(len(rows) == 1, "Scoped input required")
                    blob = worker_io.read_input(binding, **credentials, name=value["name"])
                    require(type(blob) is bytes and len(blob) == rows[0]["size_bytes"] <= CAPS["file_bytes"]
                            and hashlib.sha256(blob).hexdigest() == rows[0]["sha256"], "Verified input required")
                    self._bytes(200, blob, "application/octet-stream")
                    return
                receipt, blobs = _publication(value, context, credentials)
                self._live()
                # Exactly one publication. Failed projection/lost response may
                # follow committed custody: no retry or second operation here.
                result = worker_io.publish_result(binding, **credentials, receipt=receipt, blobs=blobs)
            except ContractError:
                self._reply(409, {"error": "Worker operation refused; inspect original binding",
                                  "effects": "unknown", "retry_authorized": False})
                return
            except Exception:
                self._reply(500, {"error": "Worker outcome requires reconciliation",
                                  "effects": "unknown", "retry_authorized": False})
                return
            try:
                result = _summary(result, binding, context["request"]["request_sha256"], receipt)
                self._reply(200, result)
            except Exception:
                # Summary validation/serialization may fail after publication.
                try:
                    self._reply(500, {"error": "Worker output requires reconciliation",
                                      "effects": "unknown", "retry_authorized": False})
                except Exception:
                    self.close_connection = True

    class Server(ThreadingHTTPServer):
        daemon_threads = False
        block_on_close = True

        def __init__(self, *args):
            self.slots = threading.BoundedSemaphore(4)
            self.upload_slot = threading.BoundedSemaphore(1)
            super().__init__(*args)

        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            return connection, address

        def process_request(self, request, client_address):
            if not self.slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self.slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self.slots.release()

        def handle_error(self, request, client_address):
            pass

    return Server((host, port), Handler)
