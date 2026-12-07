"""Private worker-start interface, not a general coordinator command endpoint.

This reference listener binds only loopback. A separately qualified authenticated
network path is required for Modal; this module does not open one. No inputs,
checkpoints, admin credentials, authority commands or settlement are served.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading

from .contracts import ContractError, canonical_json, require

BODY_LIMIT = 1024
FIELDS = {"binding_id", "remote_job_id", "remote_invocation_id"}
RESULT_FIELDS = FIELDS | {"request_sha256", "start_authorized", "head", "accepted",
                         "settlement_authorized", "reservation_released", "provider_attested"}


def _decode(body):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate start field")
            result[key] = value
        return result
    value = json.loads(body.decode("utf-8"), object_pairs_hook=pairs)
    require(type(value) is dict and set(value) == FIELDS, "Exact start fields required")
    require(all(type(item) is str and 1 <= len(item) <= 200
                and all(ord(char) >= 32 and ord(char) != 127 for char in item)
                for item in value.values()), "Bounded start identities required")
    return value


def _project(value, submitted):
    require(type(value) is dict and set(value) == RESULT_FIELDS, "Exact admission response required")
    require(all(value[key] == submitted[key] for key in FIELDS), "Original identities required")
    require(value["start_authorized"] is True, "New grant required")
    for key in ("accepted", "settlement_authorized", "reservation_released", "provider_attested"):
        require(value[key] is False, "Start is not result acceptance or provider attestation")
    for key in ("head", "request_sha256"):
        require(type(value[key]) is str and re.fullmatch(r"[0-9a-f]{64}", value[key]), "Exact digest required")
    return dict(value)


def make_admission_server(admission, *, host="127.0.0.1", port=0):
    """Bind a reference private listener; constructor performs no runtime command.

    `admission` is the trusted coordinator's RemoteAdmission instance. It is not
    supplied by a worker. No callbacks or executable objects travel over HTTP.
    """
    require(host == "127.0.0.1", "Reference admission listener is loopback-only")
    require(type(port) is int and 0 <= port <= 65535, "Valid local port required")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = "ResearchLabAdmission"
        sys_version = ""

        def log_message(self, *_args):
            pass

        def _reply(self, status, payload):
            blob = canonical_json(payload)
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(blob)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(blob)

        def send_error(self, code, message=None, explain=None):
            # BaseHTTPRequestHandler diagnostics can include request-line bytes.
            # Neither those nor authorization/body values belong in a response.
            self._reply(code if type(code) is int and 400 <= code <= 599 else 400,
                        {"error": "Malformed or unsupported admission request"})

        def _method_refused(self):
            self._reply(405, {"error": "Only explicit worker start is supported"})

        do_GET = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _method_refused

        def do_POST(self):
            if self.path != "/v1/start":
                self._reply(404, {"error": "Admission route unavailable"})
                return
            try:
                require(not self.headers.get_all("Transfer-Encoding")
                        and not self.headers.get_all("Content-Encoding")
                        and not self.headers.get_all("Expect"), "Unsupported request framing")
                require(self.headers.get_all("Content-Type") == ["application/json"], "JSON required")
                lengths = self.headers.get_all("Content-Length")
                require(lengths is not None and len(lengths) == 1
                        and re.fullmatch(r"[0-9]{1,4}", lengths[0]), "Single bounded length required")
                size = int(lengths[0])
                require(0 < size <= BODY_LIMIT, "Start request too large")
                auth = self.headers.get_all("Authorization")
                require(auth is not None and len(auth) == 1
                        and re.fullmatch(r"Bearer [0-9a-f]{64}", auth[0]), "Scoped bearer required")
                require(not self.headers.get_all("Origin"), "Browser-origin requests unsupported")
                body = self.rfile.read(size)
                require(len(body) == size, "Complete body required")
                submitted = _decode(body)
                token = auth[0][7:]
                admission.validate_start(submitted["binding_id"], token=token,
                    remote_job_id=submitted["remote_job_id"],
                    remote_invocation_id=submitted["remote_invocation_id"])
            except Exception:
                self._reply(400, {"error": "Admission request refused before invocation"})
                return

            try:
                # Exactly one command call. Lost output, refusal or an exception
                # never invokes it again and never releases an obligation.
                result = admission.admit_start(submitted["binding_id"], token=token,
                    remote_job_id=submitted["remote_job_id"],
                    remote_invocation_id=submitted["remote_invocation_id"])
            except ContractError:
                self._reply(409, {"error": "Admission refused; inspect original binding",
                                  "retry_authorized": False})
                return
            except Exception:
                self._reply(500, {"error": "Admission outcome requires reconciliation",
                                  "effects": "unknown", "retry_authorized": False})
                return
            try:
                projected = _project(result, submitted)
            except Exception:
                self._reply(500, {"error": "Admission output requires reconciliation",
                                  "effects": "unknown", "retry_authorized": False})
                return
            try:
                self._reply(200, projected)
            except (OSError, ValueError):
                # The grant may have committed. No second send/command occurs.
                self.close_connection = True

    class Server(ThreadingHTTPServer):
        daemon_threads = False
        block_on_close = True

        def __init__(self, *args):
            self._slots = threading.BoundedSemaphore(4)
            super().__init__(*args)

        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            return connection, address

        def process_request(self, request, client_address):
            if not self._slots.acquire(blocking=False):
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                self._slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._slots.release()

        def handle_error(self, request, client_address):
            # Never print exception/request/worker data via socketserver stderr.
            pass

    return Server((host, port), Handler)
