"""Authenticated private HTTP interface; UI and CLI share CommandService.

No HTTP command installs authority, dispatches external effects or reads private
continuation/model bytes. This development service is not a public web server.
"""
from __future__ import annotations
import base64
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from .contracts import Conflict, ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime


class CommandService:
    def __init__(self, runtime: Runtime):
        self.runtime = runtime

    def snapshot(self) -> dict:
        with self.runtime._read() as connection:
            coordinator = self._coordinator_genesis_identity(connection)
        return {**self.runtime.snapshot(), "coordinator_id": coordinator, "read_only": True}

    @staticmethod
    def _coordinator_genesis_identity(connection) -> str:
        row = connection.execute("SELECT * FROM events ORDER BY seq LIMIT 1").fetchone()
        require(row is not None and row["seq"] == 1 and row["kind"] == "runtime.initialized"
                and row["previous_hash"] == "0" * 64, "Valid coordinator origin required")
        event = {key: row[key] for key in ("seq", "id", "kind", "previous_hash", "created_at")}
        event["payload"] = json.loads(row["payload"])
        require(digest(event) == row["hash"], "Coordinator origin hash mismatch")
        return row["hash"]

    def command_receipt(self, command_id: str, request_hash: str) -> dict:
        """Observe a committed local command, never recover or reissue it.

        request_hash is Runtime's canonical kind/payload hash, not the HTTP
        envelope hash. No stored response body or private operation data escapes.
        Absence at this snapshot does not prove a concurrent command cannot commit.
        """
        require(type(command_id) is str and 1 <= len(command_id) <= 200
                and bool(command_id.strip()), "Bounded command identity required")
        require_digest(request_hash)
        with self.runtime._read() as connection:
            coordinator = self._coordinator_genesis_identity(connection)
            row = connection.execute("SELECT request_hash,response FROM commands WHERE id=?", (command_id,)).fetchone()
            if row is None:
                return {"command_id": command_id, "coordinator_id": coordinator, "status": "not_observed", "read_only": True,
                        "resend_authorized": False}
            if row["request_hash"] != request_hash:
                raise Conflict("Command identity belongs to a different request")
            original_head = json.loads(row["response"])["head"]
            require_digest(original_head)
            return {"command_id": command_id, "coordinator_id": coordinator, "request_hash": request_hash, "status": "committed",
                    "committed_head": original_head, "read_only": True, "resend_authorized": False}

    def command_receipt_for(self, command: dict) -> dict:
        """Normalize the saved envelope with actual Runtime code, without executing.

        Only the five current console commands are admitted. Their Runtime
        methods perform pure validation before _mutate; this projection never
        invokes the action closure, opens storage or inherits live authority.
        """
        kinds = {"create_question": "question.created", "create_branch": "branch.created",
                 "record": "record.published", "propose_experiment": "execution.submitted",
                 "pause": "runtime.pause_changed"}
        require(type(command) is dict and command.get("type") in kinds,
                "Receipt projection supports only current console commands")
        expected_kind = kinds[command["type"]]

        class ProjectionRuntime(Runtime):
            def __init__(self):
                pass  # No storage path, artifacts, authority or live Runtime.

            def _mutate(self, kind, payload, action, **kwargs):
                require(kind == expected_kind, "Unexpected command projection")
                return {"request_hash": digest({"kind": kind, "payload": payload})}

            def _read(self):
                raise ContractError("Command projection cannot read storage")

            def _connect(self, **kwargs):
                raise ContractError("Command projection cannot open storage")

            def _lock(self, **kwargs):
                raise ContractError("Command projection cannot acquire storage")

        class ProjectionService(CommandService):
            pass  # Bypass live ownership routing; never invoke mutation actions.

        projected = ProjectionService(ProjectionRuntime()).execute(command)
        return self.command_receipt(command["command_id"], projected["request_hash"])

    def evidence(self, sha256: str) -> dict:
        require_digest(sha256)
        info = self.runtime.evidence_info(sha256)
        raw = self.runtime.evidence(sha256)
        require(len(raw) <= 4 * 1024 * 1024, "Evidence is too large for this viewer; no truncated substitute")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractError("Binary evidence requires a qualified instrument, not a text preview") from exc
        return {**info, "sha256": sha256, "text": text, "size_bytes": len(raw), "read_only": True}

    def execute(self, command: dict) -> dict:
        # Existing library and HTTP callers use the same ownership-aware path as
        # the CLI. The subclass calls this implementation for ordinary commands;
        # exact-type delegation avoids recursive routing or mutable global hooks.
        if type(self) is CommandService:
            from .recovery_service import RecoveryCommandService
            return RecoveryCommandService(self.runtime).execute(command)
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"},
                "Command requires exact id, expected head, type and payload")
        require(isinstance(command["command_id"], str) and 1 <= len(command["command_id"]) <= 200,
                "Bounded command identity required")
        require_digest(command["expected_head"])
        p = command["payload"]
        require(type(p) is dict, "Command payload must be an object")
        kw = {"expected_head": command["expected_head"], "command_id": command["command_id"]}
        def keys(required, optional=()):
            require(set(required) <= set(p) <= set(required) | set(optional), "Unexpected command fields")
        match command["type"]:
            case "create_question":
                keys({"text"}); return self.runtime.create_question(p["text"], **kw)
            case "create_branch":
                keys({"question_id", "title"}, {"provider"})
                return self.runtime.create_branch(p["question_id"], p["title"], provider=p.get("provider"), **kw)
            case "fork_branch":
                keys({"parent_branch_id", "title"}, {"provider"})
                return self.runtime.fork_branch(p["parent_branch_id"], p["title"], provider=p.get("provider"), **kw)
            case "record":
                keys({"record"}); return self.runtime.publish_record(p["record"], **kw)
            case "propose_experiment":
                keys({"specification"}, {"resource", "reservation_nano_usd", "replication", "investigator_id", "tool_call_id"})
                return self.runtime.submit(p["specification"], **{k: v for k, v in p.items() if k != "specification"}, **kw)
            case "pause":
                keys({"paused"}); require(type(p["paused"]) is bool, "Pause must be boolean")
                return self.runtime.set_paused(p["paused"], **kw)
            case "authorize_recovery":
                keys({"execution_id", "reason"}, {"additional_reservation_nano_usd"})
                return self.runtime.authorize_recovery(p["execution_id"], reason=p["reason"],
                    additional_reservation_nano_usd=p.get("additional_reservation_nano_usd", 0), **kw)
            case _:
                raise ContractError("Unknown or externally unavailable command")


def make_server(service: CommandService, *, token: str, host="127.0.0.1", port=8765,
                static_root: Path | None = None, private_network=False) -> ThreadingHTTPServer:
    require(isinstance(token, str) and len(token) >= 32 and not any(c.isspace() for c in token),
            "Service authentication secret must have at least 32 characters and no whitespace")
    require(host in {"127.0.0.1", "::1", "localhost"} or private_network,
            "Non-loopback binding requires explicit private-network configuration")
    root = static_root.resolve() if static_root else None

    class Handler(BaseHTTPRequestHandler):
        server_version = "ResearchLab"
        def log_message(self, format, *args):
            # Do not log URLs, headers, credentials or scientific content.
            pass

        def _authorized(self):
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                return hmac.compare_digest(auth[7:], token)
            if auth.startswith("Basic "):
                try:
                    decoded = base64.b64decode(auth[6:], validate=True).decode("utf-8")
                    user, password = decoded.split(":", 1)
                    return user == "lab" and hmac.compare_digest(password, token)
                except (ValueError, UnicodeDecodeError):
                    return False
            return False

        def _headers(self, status, media_type, size):
            self.send_response(status)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
            if status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="Private research lab"')
            self.end_headers()

        def _json(self, status, value):
            blob = canonical_json(value)
            self._headers(status, "application/json; charset=utf-8", len(blob))
            self.wfile.write(blob)

        def _guard(self):
            if not self._authorized():
                self._json(401, {"error": "Authentication required"}); return False
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc != self.headers.get("Host"):
                self._json(403, {"error": "Cross-origin access denied"}); return False
            return True

        def do_GET(self):
            if not self._guard():
                return
            path = unquote(urlsplit(self.path).path)
            try:
                if path == "/api/snapshot":
                    self._json(200, service.snapshot()); return
                if path.startswith("/api/commands/"):
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                    require(set(query) == {"request_hash"} and len(query["request_hash"]) == 1,
                            "One exact request hash required")
                    self._json(200, service.command_receipt(path[len("/api/commands/" ):], query["request_hash"][0])); return
                if path.startswith("/api/evidence/"):
                    self._json(200, service.evidence(path[len("/api/evidence/"):])); return
                if path.startswith("/api/visible-replies/"):
                    reader = getattr(service, "visible_reply", None)
                    require(callable(reader), "Visible replies are unavailable on this service")
                    self._json(200, reader(path[len("/api/visible-replies/"):])); return
                if path.startswith("/api/request-context/"):
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                    require(set(query) == {"attempt_id", "request_sha256", "head"} and all(len(v) == 1 for v in query.values()),
                            "One exact attempt, request and snapshot head required")
                    reader = getattr(service, "request_context", None)
                    require(callable(reader), "Request context is unavailable on this service")
                    self._json(200, reader(path[len("/api/request-context/" ):], query["attempt_id"][0],
                        query["request_sha256"][0], query["head"][0])); return
                if not root or path.startswith("/api/"):
                    self._json(404, {"error": "Route not found"}); return
                relative = "index.html" if path == "/" else path.lstrip("/")
                require(not any(p in {".", ".."} or p.startswith(".") for p in relative.split("/")), "Invalid static path")
                candidate = (root / relative).resolve()
                require(candidate.is_relative_to(root), "Invalid static path")
                if not candidate.is_file():
                    self._json(404, {"error": "Static asset unavailable"}); return
                blob = candidate.read_bytes()
                self._headers(200, mimetypes.guess_type(candidate)[0] or "application/octet-stream", len(blob))
                self.wfile.write(blob)
            except Conflict as exc:
                self._json(409, {"error": str(exc)})
            except ContractError as exc:
                self._json(400, {"error": str(exc)})
            except Exception:
                self._json(500, {"error": "Retained state unavailable; no repair was initiated"})

        def do_POST(self):
            if not self._guard():
                return
            if self.path not in {"/api/commands", "/api/command-receipts"} or self.headers.get("X-Lab-Command") != "1":
                self._json(403, {"error": "Explicit command endpoint and header required"}); return
            if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
                self._json(400, {"error": "Bounded JSON request required"}); return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                require(0 < size <= 1024 * 1024, "Command byte bound exceeded")
                command = json.loads(self.rfile.read(size))
                self._json(200, service.command_receipt_for(command) if self.path == "/api/command-receipts"
                           else service.execute(command))
            except Conflict as exc:
                self._json(409, {"error": str(exc)})
            except (ContractError, ValueError, TypeError, KeyError) as exc:
                self._json(400, {"error": str(exc)})
            except Exception:
                self._json(500, {"error": "Command outcome requires reconciliation; do not blindly resend"})

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(15)
            return connection, address
    return Server((host, port), Handler)
