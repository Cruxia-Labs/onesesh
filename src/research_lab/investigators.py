"""Durable private investigator continuation; this module never sends requests.

Session heads are coordinator-owned meta references in the existing authoritative
database. Every revision is an immutable private Conversation artifact. External
provider dispatch remains a separate, currently unimplemented grant consumer.
"""
from __future__ import annotations

import base64
from dataclasses import asdict, replace
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Mapping

from .contracts import Conflict, ContractError, canonical_json, digest, require, require_digest, specification_id
from .conversation import Conversation
from .providers import ROUTES, FABLE, KIMI, PreparedRequest, ProviderAdapter, TransportResponse
from .runtime import Runtime
from .source_phase import source_map

SCHEMA_VERSION = 1
SOURCE_FILES = ("contracts.py", "conversation.py", "providers.py", "investigators.py", "source_phase.py")
MAX_PRIVATE_BYTES = 16 * 1024 * 1024
SESSION_PREFIX = "investigator.session:"
RELEASE_PREFIX = "investigator.release:"
PUBLIC_USAGE_FIELDS = frozenset({"input_tokens", "output_tokens", "prompt_tokens", "completion_tokens",
                                "total_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
                                "reasoning_tokens", "cached_tokens"})
MAX_PUBLIC_USAGE = 1_000_000_000_000


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _plain(value):
    return json.loads(canonical_json(value))


def _identifier(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", value) is not None,
            "Invalid investigator or release identity")
    return value


def _conversation(value):
    require(type(value) is dict and set(value) == set(Conversation.__dataclass_fields__), "Unknown conversation storage fields")
    require(type(value["schema_version"]) is int and value["schema_version"] == SCHEMA_VERSION, "Unsupported conversation schema")
    require(value["route_name"] in ROUTES and type(value["consumed_responses"]) is int
            and type(value["allowance"]) is int and 0 <= value["consumed_responses"] <= value["allowance"],
            "Invalid durable conversation counters")
    return Conversation(**{**value, "turns": tuple(value["turns"]), "pending": tuple(value["pending"]),
                           "exposed_evidence": tuple(value["exposed_evidence"])})


def encode_transport_response(response: TransportResponse) -> bytes:
    """Encode an already received response privately. This does not call transport."""
    require(type(response.status) is int and 100 <= response.status <= 599 and isinstance(response.body, bytes),
            "Invalid retained transport response")
    require(len(response.body) <= MAX_PRIVATE_BYTES // 2, "Response is too large to retain completely")
    return canonical_json({"schema_version": 1, "status": response.status, "headers": dict(response.headers),
                           "body_base64": base64.b64encode(response.body).decode("ascii")})


def _receipt_material(prepared, response):
    """Separate arbitrary provider metadata from the strictly public receipt.

    The JSON string preserves even nonfinite provider counters privately. Nothing
    from that string is published except fixed allowlisted bounded numeric usage.
    """
    adapter = ProviderAdapter(prepared.route)
    raw = encode_transport_response(response) if response is not None else None
    proof = adapter.verify_receipt(prepared, response) if response is not None else {
        "request_sha256": prepared.sha256, "route": prepared.route.name,
        "outcome": "uncertain", "observation": "missing_acknowledgement"}
    proof_blob = canonical_json({"schema_version": 1, "provider_proof_json":
        json.dumps(proof, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=True)})
    require(len(proof_blob) <= MAX_PRIVATE_BYTES, "Complete private provider proof exceeds retention bound")
    reply = adapter.normalize(response) if response is not None else None
    usage = proof.get("usage")
    usage = usage if type(usage) is dict else {}
    safe_usage = {key: value for key, value in usage.items() if key in PUBLIC_USAGE_FIELDS
                  and type(value) in {int, float} and 0 <= value <= MAX_PUBLIC_USAGE and math.isfinite(value)}
    request_id = proof.get("provider_request_id")
    public = {"schema_version": 1, "kind": "investigator_provider_receipt",
              "request_sha256": prepared.sha256, "response_sha256": _sha(response.body) if response is not None else None,
              "response_artifact_sha256": _sha(raw) if raw is not None else None,
              "proof_artifact_sha256": _sha(proof_blob), "route": prepared.route.name,
              "requested_model": prepared.route.model,
              "returned_model": prepared.route.model if reply is not None and reply.returned_model == prepared.route.model else None,
              "provider_request_id_sha256": _sha(request_id.encode()) if isinstance(request_id, str) else None,
              "outcome": reply.outcome if reply is not None else "uncertain", "usage": safe_usage,
              "continuation_format": prepared.route.continuation_format, "cost_status": "unsettled",
              "transport_qualified": False}
    return public, proof_blob, raw, reply


class InvestigatorStore:
    def __init__(self, runtime: Runtime):
        self.runtime = runtime

    @staticmethod
    def source_fingerprints():
        """Read candidate fingerprints for explicit review/registration, without installing them."""
        root = Path(__file__).resolve().parent
        return source_map(root, SOURCE_FILES)

    @staticmethod
    def _meta(connection, key):
        row = connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def _release(self, connection, release_id):
        release = self._meta(connection, RELEASE_PREFIX + _identifier(release_id))
        require(release is not None and type(release.get("schema_version")) is int
                and release["schema_version"] == SCHEMA_VERSION, "Investigator release must be explicitly installed")
        require(release["source_sha256"] == self.source_fingerprints(), "Investigator source release changed; no automatic migration or qualification")
        require(release["routes"] == {name: asdict(route) for name, route in ROUTES.items()}, "Installed continuation routes changed")
        return release

    def install_release(self, release_id: str, source_sha256: Mapping, *, expected_head=None, command_id=None):
        _identifier(release_id)
        source_sha256 = _plain(source_sha256)
        require(source_sha256 == self.source_fingerprints(), "Explicit investigator source fingerprints do not match this implementation")
        release = {"schema_version": 1, "release_id": release_id, "source_sha256": source_sha256,
                   "routes": {name: asdict(route) for name, route in ROUTES.items()}, "transport_qualified": False}
        def action(connection):
            key = RELEASE_PREFIX + release_id
            previous = self._meta(connection, key)
            require(previous is None or previous == release, "Release identities are immutable")
            connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (key, canonical_json(release).decode()))
            return {"release_id": release_id, "source_digest": digest(source_sha256), "transport_qualified": False}
        return self.runtime._mutate("investigator.release_installed", {"release": release}, action,
                                    expected_head=expected_head, command_id=command_id)

    def _replay(self, kind, payload, command_id):
        if not command_id:
            return None
        with self.runtime._read() as connection:
            row = connection.execute("SELECT request_hash,response FROM commands WHERE id=?", (command_id,)).fetchone()
        if row:
            if row["request_hash"] != digest({"kind": kind, "payload": payload}):
                raise Conflict("Command ID already belongs to a different investigator request")
            return json.loads(row["response"])
        return None

    def _registered(self, connection, sha256, *, visible=False, private=False):
        require_digest(sha256)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
        require(row is not None, "Investigator artifact must be coordinator-registered")
        if visible:
            require(row["visibility"] in {"evidence", "development"}, "Restricted bytes cannot enter visible investigator context")
        if private:
            require(row["visibility"] == "private_continuation" and row["purpose"] == "private_continuation",
                    "Provider/session state must retain private continuation scope")
        blob = self.runtime.artifacts.read(sha256)
        require(len(blob) == row["size_bytes"] and len(blob) <= MAX_PRIVATE_BYTES, "Investigator artifact exceeds a verified complete-content bound")
        return dict(row), blob

    def _evidence(self, connection, digests):
        require(type(digests) in {list, tuple} and len(set(digests)) == len(digests), "Evidence identities must be unique")
        result = []
        for sha256 in digests:
            metadata, blob = self._registered(connection, sha256, visible=True)
            try:
                content, encoding = blob.decode("utf-8"), "utf-8"
            except UnicodeDecodeError:
                content, encoding = base64.b64encode(blob).decode("ascii"), "base64"
            result.append({"sha256": sha256, "media_type": metadata["media_type"], "size_bytes": len(blob),
                           "encoding": encoding, "content": content})
        return result

    def _load(self, connection, session_id):
        key = SESSION_PREFIX + _identifier(session_id)
        head = self._meta(connection, key)
        require(head is not None and type(head.get("schema_version")) is int and head["schema_version"] == SCHEMA_VERSION
                and type(head.get("version")) is int and head["version"] > 0, "Unknown investigator session or schema")
        self._release(connection, head["release_id"])
        _, blob = self._registered(connection, head["artifact_sha256"], private=True)
        state = json.loads(blob)
        expected = {"schema_version", "session_id", "version", "release_id", "branch_id", "parent_session_id",
                    "conversation", "pending_provider", "tool_bindings", "tool_history", "observed_outcomes"}
        require(type(state) is dict and set(state) == expected and type(state["schema_version"]) is int
                and state["schema_version"] == SCHEMA_VERSION and state["session_id"] == session_id
                and type(state["version"]) is int and state["version"] == head["version"]
                and state["release_id"] == head["release_id"],
                "Private investigator state does not match its authoritative head")
        conversation = _conversation(state["conversation"])
        require(conversation.investigator_id == session_id and conversation.route_name == head["route_name"],
                "Investigator route/session binding mismatch")
        return state, head

    def load(self, session_id: str):
        """Return private state to the trusted coordinator; never an evidence/UI endpoint."""
        with self.runtime._read() as connection:
            state, head = self._load(connection, session_id)
            return {**state, "artifact_sha256": head["artifact_sha256"], "head": self.runtime._head(connection)}

    def summaries(self):
        with self.runtime._read() as connection:
            return [json.loads(row[0]) for row in connection.execute("SELECT value FROM meta WHERE key LIKE ? ORDER BY key", (SESSION_PREFIX + "%",))]

    def _state_at(self, session_id, expected_version):
        require(type(expected_version) is int and expected_version > 0, "Explicit investigator version is required")
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
        if state["version"] != expected_version:
            raise Conflict("Investigator version is stale")
        return state

    def _commit(self, kind, payload, state, expected_version, *, expected_head, command_id, validate=None):
        state = _plain(state)
        state["version"] = expected_version + 1
        blob = canonical_json(state)
        require(len(blob) <= MAX_PRIVATE_BYTES, "Complete investigator state exceeds retention bound; no truncation is permitted")
        sha256 = self.runtime.artifacts.put(blob)
        conversation = _conversation(state["conversation"])
        session_head = {"schema_version": 1, "session_id": state["session_id"], "version": state["version"],
                        "artifact_sha256": sha256, "release_id": state["release_id"], "route_name": conversation.route_name,
                        "branch_id": state["branch_id"], "parent_session_id": state["parent_session_id"],
                        "outcome": "awaiting_provider" if state["pending_provider"] else conversation.outcome,
                        "consumed_responses": conversation.consumed_responses, "allowance": conversation.allowance,
                        "pending_tool_count": len(conversation.pending)}
        if state["pending_provider"] and state["pending_provider"].get("uncertain"):
            session_head["outcome"] = "uncertain"
        def action(connection):
            old = self._meta(connection, SESSION_PREFIX + state["session_id"])
            actual_version = old["version"] if old else 0
            if actual_version != expected_version:
                raise Conflict("Investigator version changed before publication")
            self._release(connection, state["release_id"])
            if state["branch_id"] is not None:
                self.runtime._row(connection, "branches", state["branch_id"])
            if validate:
                validate(connection)
            existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
            if existing:
                require(existing["purpose"] == existing["visibility"] == "private_continuation"
                        and existing["media_type"] == "application/json", "Session bytes cannot be reclassified from another artifact role")
            require(self.runtime.artifacts.verify(sha256)["size_bytes"] == len(blob), "Private session bytes changed before commit")
            connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                               (sha256, len(blob), "application/json", "private_continuation", "private_continuation"))
            connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (SESSION_PREFIX + state["session_id"], canonical_json(session_head).decode()))
            return dict(session_head)
        return self.runtime._mutate(kind, payload, action, expected_head=expected_head, command_id=command_id)

    def start(self, session_id: str, route_name: str, question: str, *, release_id: str, evidence=(), allowance=24,
              branch_id=None, expected_head=None, command_id=None):
        _identifier(session_id); _identifier(release_id)
        require(route_name in ROUTES and isinstance(question, str) and question.strip(), "Supported route and question required")
        require(type(allowance) is int and 1 <= allowance <= 1024, "Invalid bounded response allowance")
        evidence = list(evidence)
        payload = {"session_id": session_id, "route_name": route_name, "question_sha256": _sha(question.encode()),
                   "release_id": release_id, "evidence": evidence, "allowance": allowance, "branch_id": branch_id}
        kind = "investigator.started"
        if previous := self._replay(kind, payload, command_id):
            return previous
        with self.runtime._read() as connection:
            self._release(connection, release_id)
            visible = self._evidence(connection, evidence)
        prompt = canonical_json({"question": question, "evidence": visible}).decode()
        conversation = Conversation.start(session_id, ROUTES[route_name], prompt, tuple(evidence), allowance)
        state = {"schema_version": 1, "session_id": session_id, "version": 0, "release_id": release_id,
                 "branch_id": branch_id, "parent_session_id": None, "conversation": asdict(conversation),
                 "pending_provider": None, "tool_bindings": {}, "tool_history": [], "observed_outcomes": []}
        return self._commit(kind, payload, state, 0, expected_head=expected_head, command_id=command_id,
                            validate=lambda c: self._evidence(c, evidence))

    def prepare_request(self, session_id: str, *, expected_version: int, max_output_tokens: int, tools=None, system=None):
        """Pure preparation. Returned bytes/spec grant no permission to send."""
        state = self._state_at(session_id, expected_version)
        with self.runtime._read() as connection:
            self._provider_history(connection, state)
        require(state["pending_provider"] is None, "A provider obligation already exists; reconcile it rather than preparing another send")
        conversation = _conversation(state["conversation"])
        route = ROUTES[conversation.route_name]
        prepared = ProviderAdapter(route).prepare(conversation.ready_messages(), max_output_tokens=max_output_tokens,
                                                  tools=tools, system=system)
        spec = {"kind": "investigator_provider", "session_id": session_id, "session_version": expected_version,
                "route": route.name, "model": route.model, "endpoint": route.endpoint,
                "continuation_format": route.continuation_format, "request_sha256": prepared.sha256,
                "release_id": state["release_id"], "release_source_digest": digest(self.source_fingerprints())}
        return {"request": prepared, "spec": spec, "dispatch_authorized": False, "transport_qualified": False}

    def _request_binding(self, connection, state, execution_id, attempt_id, request_sha256, *, queued):
        run = self.runtime._row(connection, "executions", execution_id)
        attempt = self.runtime._row(connection, "attempts", attempt_id)
        require(attempt["execution_id"] == execution_id and run["resource"] == "investigator"
                and run["investigator_id"] == state["session_id"], "Provider execution/attempt is not owned by this investigator")
        if queued:
            require(attempt["status"] == run["status"] == "queued", "Bind the request before any dispatch claim")
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        route = ROUTES[state["conversation"]["route_name"]]
        expected = {"kind": "investigator_provider", "session_id": state["session_id"], "session_version": state["version"],
                    "route": route.name, "model": route.model, "endpoint": route.endpoint,
                    "continuation_format": route.continuation_format, "request_sha256": request_sha256,
                    "release_id": state["release_id"], "release_source_digest": digest(self.source_fingerprints())}
        require(spec == expected, "Provider execution does not match the exact prepared session/version/route")
        _, request_blob = self._registered(connection, request_sha256, private=True)
        body = json.loads(request_blob)
        conversation = _conversation(state["conversation"])
        system = body.get("system")
        if route == KIMI and body.get("messages") and body["messages"][0].get("role") == "system":
            system = body["messages"][0].get("content")
        expected_request = ProviderAdapter(route).prepare(conversation.ready_messages(), max_output_tokens=body.get("max_tokens"),
                                                           tools=body.get("tools"), system=system)
        require(request_blob == expected_request.body, "Provider body is not the exact retained continuation")
        return run, attempt, PreparedRequest(route, request_blob)

    def bind_request(self, session_id: str, execution_id: str, attempt_id: str, request_sha256: str, *,
                     expected_version: int, expected_head=None, command_id=None):
        payload = dict(session_id=session_id, execution_id=execution_id, attempt_id=attempt_id,
                       request_sha256=request_sha256, expected_version=expected_version)
        kind = "investigator.request_bound"
        if previous := self._replay(kind, payload, command_id):
            return previous
        state = self._state_at(session_id, expected_version)
        require(state["pending_provider"] is None and not state["tool_bindings"], "Investigator already owns pending work")
        before = _plain(state)
        with self.runtime._read() as connection:
            self._provider_history(connection, before)
            self._request_binding(connection, before, execution_id, attempt_id, request_sha256, queued=True)
        state["pending_provider"] = {"execution_id": execution_id, "attempt_id": attempt_id,
                                     "request_sha256": request_sha256, "request_session_version": expected_version,
                                     "route_name": state["conversation"]["route_name"], "uncertain": False}
        def validate(connection):
            self._provider_history(connection, before)
            self._request_binding(connection, before, execution_id, attempt_id, request_sha256, queued=True)
        return self._commit(kind, payload, state, expected_version, expected_head=expected_head, command_id=command_id,
                            validate=validate)

    def ingest_response(self, session_id: str, execution_id: str, attempt_id: str, response: TransportResponse | None, *,
                        expected_version: int, actual_cost_nano_usd=None, expected_head=None, command_id=None):
        """Retain an already received response, then publish only a safe receipt.

        This is the trusted publication boundary, not a send/grant consumer. A
        None response records missing acknowledgement, never proof of no send.
        Publication does not consume the response or settle any reservation.
        """
        with self.runtime._read() as connection:
            run = self.runtime._row(connection, "executions", execution_id)
            attempt = self.runtime._row(connection, "attempts", attempt_id)
            require(run["investigator_id"] == session_id and run["resource"] == "investigator"
                    and attempt["execution_id"] == execution_id, "Provider receipt is not owned by this investigator")
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            require(spec.get("route") in ROUTES and spec.get("session_id") == session_id, "Unknown provider request route")
            _, request = self._registered(connection, spec["request_sha256"], private=True)
            prepared = PreparedRequest(ROUTES[spec["route"]], request)
        public, proof, raw, reply = _receipt_material(prepared, response)
        status = "uncertain" if reply is None or reply.outcome == "uncertain" else "refused" if reply.outcome == "refused" else "completed"
        blobs = {public["proof_artifact_sha256"]: proof}
        if raw is not None:
            blobs[public["response_artifact_sha256"]] = raw
        payload = dict(attempt_id=attempt_id, status=status, receipt=public, artifacts=list(blobs),
                       actual_cost_nano_usd=actual_cost_nano_usd)
        command_id = command_id or "investigator-ingest:" + digest(payload)
        def result_with_references(result):
            return {**result, "response_artifact_sha256": public["response_artifact_sha256"],
                    "proof_artifact_sha256": public["proof_artifact_sha256"], "receipt": public}
        if previous := self._replay("attempt.outcome_recorded", payload, command_id):
            return result_with_references(previous)
        state = self._state_at(session_id, expected_version)
        def validate(connection):
            current, _ = self._load(connection, session_id)
            if current != state:
                raise Conflict("Investigator changed before receipt publication")
            pending = current["pending_provider"]
            if pending is not None and pending["execution_id"] == execution_id and pending["attempt_id"] == attempt_id:
                original = {**current, "version": pending["request_session_version"]}
                self._request_binding(connection, original, execution_id, attempt_id, prepared.sha256, queued=False)
            else:
                # Late facts must remain publishable after first consumption.
                # They can restore ambiguity, but cannot consume another turn.
                owned = any(connection.execute("SELECT 1 FROM outcomes WHERE id=? AND attempt_id=? AND status IN ('completed','refused')",
                            (outcome_id, attempt_id)).fetchone() for outcome_id in current["observed_outcomes"])
                route = ROUTES[current["conversation"]["route_name"]]
                expected = {"kind": "investigator_provider", "session_id": session_id,
                            "session_version": spec.get("session_version"), "route": route.name, "model": route.model,
                            "endpoint": route.endpoint, "continuation_format": route.continuation_format,
                            "request_sha256": prepared.sha256, "release_id": current["release_id"],
                            "release_source_digest": digest(self.source_fingerprints())}
                require(owned and spec == expected and type(spec["session_version"]) is int
                        and 0 < spec["session_version"] < current["version"],
                        "Provider receipt does not belong to an exact pending or previously consumed request and attempt")
        with self.runtime._read() as connection:
            validate(connection)
            head = self.runtime._head(connection)
            if expected_head is not None and expected_head != head:
                raise Conflict("Expected coordinator head is stale")
        for sha256, blob in blobs.items():
            require(len(blob) <= MAX_PRIVATE_BYTES and self.runtime.artifacts.put(blob) == sha256, "Invalid private provider material")
        def retain(connection):
            validate(connection)
            for sha256, blob in blobs.items():
                existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
                if existing:
                    require(existing["purpose"] == existing["visibility"] == "private_continuation"
                            and existing["media_type"] == "application/json", "Provider bytes cannot be reclassified")
                require(self.runtime.artifacts.verify(sha256)["size_bytes"] == len(blob), "Private provider material changed")
                connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                                   (sha256, len(blob), "application/json", "private_continuation", "private_continuation"))
            return {"private_artifacts": list(blobs)}
        self.runtime._mutate("investigator.provider_material_retained",
                             {"session_id": session_id, "execution_id": execution_id, "attempt_id": attempt_id,
                              "private_artifacts": list(blobs)}, retain, expected_head=head, command_id=command_id + ":private")
        # A prior retention command can replay an old head after an interruption.
        # Re-read and validate current ownership, then CAS the public publication.
        with self.runtime._read() as connection:
            validate(connection)
            head = self.runtime._head(connection)
        result = self.runtime.record_outcome(attempt_id, status, receipt=public, artifacts=list(blobs),
                    actual_cost_nano_usd=actual_cost_nano_usd, expected_head=head, command_id=command_id)
        return result_with_references(result)

    def _receipt_reply(self, connection, run, attempt, row, prepared, response_artifact_sha256):
        require(row["attempt_id"] == attempt["id"] and not row["anomaly"] and not run["needs_reconciliation"],
                "Only noncompeting outcomes from the owned provider attempt may advance continuation")
        receipt = json.loads(row["receipt"])
        refs = json.loads(row["artifacts"])
        response = None
        if response_artifact_sha256 is not None:
            require(response_artifact_sha256 in refs, "Retained response is not referenced by this outcome")
            _, blob = self._registered(connection, response_artifact_sha256, private=True)
            envelope = json.loads(blob)
            require(type(envelope) is dict and set(envelope) == {"schema_version", "status", "headers", "body_base64"}
                    and type(envelope["schema_version"]) is int and envelope["schema_version"] == 1
                    and type(envelope["status"]) is int and type(envelope["headers"]) is dict, "Invalid retained transport envelope")
            try:
                body = base64.b64decode(envelope["body_base64"], validate=True)
            except (ValueError, TypeError) as exc:
                raise ContractError("Invalid retained provider body") from exc
            response = TransportResponse(envelope["status"], envelope["headers"], body)
        public, proof, _, reply = _receipt_material(prepared, response)
        require(receipt == public, "Provider receipt is not the exact safe public projection of retained response")
        require(public["proof_artifact_sha256"] in refs, "Full private provider proof is not referenced by this outcome")
        _, retained_proof = self._registered(connection, public["proof_artifact_sha256"], private=True)
        require(retained_proof == proof, "Retained private provider proof mismatch")
        if reply is None or reply.outcome == "uncertain":
            require(row["status"] == attempt["status"] == run["status"] == "uncertain" and not row["accepted"],
                    "Unverified provider output cannot be accepted completion")
            return None
        require(row["status"] == attempt["status"] == run["status"], "Consumed provider attempt state changed")
        if row["status"] == "completed":
            require(row["accepted"] and run["accepted_result_id"] == row["id"], "Continuation requires this execution's sole accepted response")
        else:
            require(reply.outcome == "refused" and row["status"] == "refused" and not run["accepted_result_id"],
                    "Provider terminal status mismatch")
        require(all(isinstance(call.get("id"), str) and 0 < len(call["id"]) <= 200 and isinstance(call.get("name"), str)
                    for call in reply.tool_calls), "Malformed owned tool identities")
        return reply

    def _observation(self, connection, state, execution_id, attempt_id, outcome_id, response_artifact_sha256):
        pending = state["pending_provider"]
        require(pending is not None and pending["execution_id"] == execution_id and pending["attempt_id"] == attempt_id,
                "Provider outcome does not belong to the exact pending request and attempt")
        original = {**state, "version": pending["request_session_version"]}
        run, attempt, prepared = self._request_binding(connection, original, execution_id, attempt_id, pending["request_sha256"], queued=False)
        row = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
        require(row is not None and row["attempt_id"] == attempt_id and not row["anomaly"] and not run["needs_reconciliation"],
                "Only noncompeting outcomes from the owned provider attempt may advance continuation")
        require(outcome_id not in state["observed_outcomes"], "Provider outcome was already consumed")
        return self._receipt_reply(connection, run, attempt, row, prepared, response_artifact_sha256)

    def _provider_history(self, connection, state, *, settled=False):
        """Fence consumed results against late ambiguity, recovery and corruption."""
        route = ROUTES[state["conversation"]["route_name"]]
        for outcome_id in state["observed_outcomes"]:
            row = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
            require(row is not None, "Consumed provider outcome is missing")
            if row["status"] == "uncertain":
                # This did not advance the Conversation. The obligation remains
                # pending until a later known outcome from the same attempt.
                continue
            attempt = self.runtime._row(connection, "attempts", row["attempt_id"])
            run = self.runtime._row(connection, "executions", attempt["execution_id"])
            require(run["investigator_id"] == state["session_id"] and run["resource"] == "investigator",
                    "Consumed provider history is not owned by this investigator")
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            receipt = json.loads(row["receipt"])
            expected = {"kind": "investigator_provider", "session_id": state["session_id"],
                        "session_version": spec.get("session_version"), "route": route.name, "model": route.model,
                        "endpoint": route.endpoint, "continuation_format": route.continuation_format,
                        "request_sha256": receipt.get("request_sha256"), "release_id": state["release_id"],
                        "release_source_digest": digest(self.source_fingerprints())}
            require(spec == expected and type(spec["session_version"]) is int and 0 < spec["session_version"] < state["version"],
                    "Consumed provider specification binding changed")
            _, request = self._registered(connection, spec["request_sha256"], private=True)
            reply = self._receipt_reply(connection, run, attempt, row, PreparedRequest(route, request),
                                        receipt.get("response_artifact_sha256"))
            require(reply is not None, "Consumed provider outcome is no longer known")
            if settled:
                self._financially_settled(connection, run)

    def receive(self, session_id: str, execution_id: str, attempt_id: str, outcome_id: str, *, response_artifact_sha256=None,
                expected_version: int, expected_head=None, command_id=None):
        payload = dict(session_id=session_id, execution_id=execution_id, attempt_id=attempt_id, outcome_id=outcome_id,
                       response_artifact_sha256=response_artifact_sha256, expected_version=expected_version)
        kind = "investigator.response_received"
        if previous := self._replay(kind, payload, command_id):
            return previous
        state = self._state_at(session_id, expected_version)
        before = _plain(state)
        with self.runtime._read() as connection:
            self._provider_history(connection, before)
            reply = self._observation(connection, before, execution_id, attempt_id, outcome_id, response_artifact_sha256)
        if reply is None:
            state["pending_provider"]["uncertain"] = True
        else:
            state["conversation"] = asdict(_conversation(state["conversation"]).receive(reply, ROUTES[state["conversation"]["route_name"]]))
            state["pending_provider"] = None
        state["observed_outcomes"].append(outcome_id)
        def validate(connection):
            self._provider_history(connection, before)
            self._observation(connection, before, execution_id, attempt_id, outcome_id, response_artifact_sha256)
        return self._commit(kind, payload, state, expected_version, expected_head=expected_head, command_id=command_id,
                            validate=validate)

    def _tool_bindings(self, connection, state, bindings):
        pending = {call["id"]: call for call in state["conversation"]["pending"]}
        require(set(bindings) <= pending.keys(), "Tool binding names an unowned call")
        result = dict(state["tool_bindings"])
        for call_id, execution_id in bindings.items():
            call = pending[call_id]
            require(call["name"] == "experiment_submit", "This release only binds experiment_submit executions; refuse unsupported tools explicitly")
            arguments = call["arguments"]
            spec = arguments.get("specification", arguments)
            run = self.runtime._row(connection, "executions", execution_id)
            require(run["spec_id"] == specification_id(spec), "Tool execution does not match its owned scientific specification")
            binding = {"execution_id": execution_id, "spec_id": run["spec_id"], "arguments_sha256": digest(arguments)}
            require(call_id not in result or result[call_id] == binding, "Owned tool execution cannot be silently replaced")
            result[call_id] = binding
        return result

    def bind_tools(self, session_id: str, bindings: Mapping[str, str], *, expected_version: int, expected_head=None, command_id=None):
        bindings = _plain(bindings)
        require(type(bindings) is dict and bindings, "Explicit owned tool bindings are required")
        payload = dict(session_id=session_id, bindings=bindings, expected_version=expected_version)
        kind = "investigator.tools_bound"
        if previous := self._replay(kind, payload, command_id):
            return previous
        state = self._state_at(session_id, expected_version)
        require(state["pending_provider"] is None and state["conversation"]["outcome"] == "awaiting_tools", "No owned tool batch is pending")
        before = _plain(state)
        with self.runtime._read() as connection:
            self._provider_history(connection, before)
            state["tool_bindings"] = self._tool_bindings(connection, before, bindings)
        def validate(connection):
            self._provider_history(connection, before)
            self._tool_bindings(connection, before, bindings)
        return self._commit(kind, payload, state, expected_version, expected_head=expected_head, command_id=command_id,
                            validate=validate)

    def _tool_results(self, connection, state, refusals):
        calls = {call["id"]: call for call in state["conversation"]["pending"]}
        require(set(refusals) <= calls.keys(), "Refusal names an unowned call")
        results = {}
        for call_id in calls:
            if call_id in refusals:
                require(call_id not in state["tool_bindings"], "A bound execution needs its truthful outcome, not a replacement refusal")
                require(isinstance(refusals[call_id], str) and refusals[call_id].strip(), "Explicit tool refusal reason required")
                results[call_id] = {"status": "refused", "content": {"reason": refusals[call_id], "retry_authorized": False,
                                                                        "scientific_claim": None}, "exposed_evidence": []}
                continue
            require(call_id in state["tool_bindings"], "Deliver every owned tool result; missing binding or refusal")
            binding = state["tool_bindings"][call_id]
            run = self.runtime._row(connection, "executions", binding["execution_id"])
            require(run["spec_id"] == binding["spec_id"], "Owned tool specification changed")
            status = "uncertain" if run["needs_reconciliation"] else run["status"]
            require(status in {"completed", "failed", "refused", "cancelled_unsent", "uncertain"}, "Tool execution has no complete or explicit uncertain result yet")
            if run["accepted_result_id"]:
                outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (run["accepted_result_id"],)).fetchone()
            else:
                outcome = connection.execute("SELECT o.* FROM outcomes o JOIN attempts a ON a.id=o.attempt_id WHERE a.execution_id=? ORDER BY o.created_at DESC,o.id DESC LIMIT 1", (run["id"],)).fetchone()
            require(outcome is not None, "Tool outcome receipt is missing")
            visible = []
            for sha256 in json.loads(outcome["artifacts"]):
                row = connection.execute("SELECT visibility FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
                require(row is not None, "Tool output artifact registration is missing")
                if row["visibility"] in {"evidence", "development"}:
                    visible.append(sha256)
            visible = list(dict.fromkeys(visible))
            content = {"execution_id": run["id"], "spec_id": run["spec_id"], "outcome_id": outcome["id"],
                       "artifacts": self._evidence(connection, visible), "retry_authorized": False, "scientific_claim": None}
            if status != "completed":
                content["reason"] = "Retained execution status is " + status + "; this does not establish a scientific negative result."
            results[call_id] = {"status": "refused" if status == "cancelled_unsent" else status,
                                "content": content, "exposed_evidence": visible}
        return results

    def deliver(self, session_id: str, *, expected_version: int, refusals=None, expected_head=None, command_id=None):
        refusals = _plain(refusals or {})
        require(type(refusals) is dict, "Tool refusal decisions must be an object")
        payload = dict(session_id=session_id, expected_version=expected_version, refusals_sha256=digest(refusals))
        kind = "investigator.tools_delivered"
        if previous := self._replay(kind, payload, command_id):
            return previous
        state = self._state_at(session_id, expected_version)
        require(state["pending_provider"] is None and state["conversation"]["outcome"] == "awaiting_tools", "No complete owned tool batch is deliverable")
        before = _plain(state)
        with self.runtime._read() as connection:
            self._provider_history(connection, before)
            results = self._tool_results(connection, before, refusals)
        state["conversation"] = asdict(_conversation(state["conversation"]).deliver(results))
        state["tool_history"].extend({"call_id": call_id, "execution_id": result["content"]["execution_id"],
                    "outcome_id": result["content"]["outcome_id"], "delivered_status": result["status"]}
                    for call_id, result in results.items() if "execution_id" in result["content"])
        state["tool_bindings"] = {}
        def validate(connection):
            self._provider_history(connection, before)
            require(self._tool_results(connection, before, refusals) == results, "Tool results changed before durable delivery")
        return self._commit(kind, payload, state, expected_version, expected_head=expected_head, command_id=command_id, validate=validate)

    def _settled_tools(self, connection, state):
        for execution_id in {item["execution_id"] for item in state["tool_history"]}:
            run = self.runtime._row(connection, "executions", execution_id)
            require(run["status"] in {"completed", "failed", "refused", "cancelled_unsent"}
                    and not run["needs_reconciliation"], "Unresolved retained tool work prevents a settled fork")
            self._financially_settled(connection, run)

    def _financially_settled(self, connection, run):
        require(run["settled_spend_nano_usd"] is not None and run["reservation_nano_usd"] == 0
                and self.runtime._ledger(connection)[run["id"]]["effective_hold"] == 0
                and not connection.execute("SELECT 1 FROM attempts WHERE execution_id=? AND settled=0", (run["id"],)).fetchone(),
                "Financial settlement with zero remaining reservation is required before a fork")

    def fork(self, session_id: str, new_session_id: str, route_name: str, context_artifact_sha256: str, *,
             expected_version: int, branch_id=None, expected_head=None, command_id=None):
        _identifier(new_session_id)
        require(route_name in ROUTES, "Unsupported fork route")
        payload = dict(session_id=session_id, new_session_id=new_session_id, route_name=route_name,
                       context_artifact_sha256=context_artifact_sha256, expected_version=expected_version, branch_id=branch_id)
        kind = "investigator.forked"
        if previous := self._replay(kind, payload, command_id):
            return previous
        source = self._state_at(session_id, expected_version)
        require(source["pending_provider"] is None, "An unresolved provider obligation prevents a settled fork")
        with self.runtime._read() as connection:
            visible = self._evidence(connection, [context_artifact_sha256])
            self._provider_history(connection, source, settled=True)
            self._settled_tools(connection, source)
        conversation = _conversation(source["conversation"]).fork(new_session_id, ROUTES[route_name], canonical_json({"visible_context": visible}).decode())
        conversation = replace(conversation, exposed_evidence=tuple(sorted(set(conversation.exposed_evidence) | {context_artifact_sha256})))
        state = {"schema_version": 1, "session_id": new_session_id, "version": 0, "release_id": source["release_id"],
                 "branch_id": branch_id, "parent_session_id": session_id, "conversation": asdict(conversation),
                 "pending_provider": None, "tool_bindings": {}, "tool_history": [], "observed_outcomes": []}
        def validate(connection):
            current, _ = self._load(connection, session_id)
            if current != source:
                raise Conflict("Source investigator changed before fork publication")
            self._evidence(connection, [context_artifact_sha256])
            self._provider_history(connection, source, settled=True)
            self._settled_tools(connection, source)
        return self._commit(kind, payload, state, 0, expected_head=expected_head, command_id=command_id, validate=validate)
