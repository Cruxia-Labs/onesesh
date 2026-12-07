"""Prospective canonical provider executor: explicit expiring-start v2 policy.

Select these bytes as research_lab/provider_execution.py only in a new, genuinely
source-enrolled graph. Historical v1 policies remain readable/collectable under
their original exact source rules; they are never authorized for a new send by
this successor. No old database, policy, claim or source map is migrated here.

No constructor/import reads credentials or contacts a provider. Injected transport
and credential callbacks are trusted capabilities, not a sandbox or attestation.
"""
from __future__ import annotations

import base64
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from .contracts import Conflict, ContractError, canonical_json, digest, require
from .investigators import InvestigatorStore, encode_transport_response
from .providers import ROUTES, PreparedRequest, ProviderAdapter, TransportResponse
from .runtime import Runtime
from .source_phase import source_map
from . import provider_start_boundary_v1 as start_boundary

START_BOUNDARY_RELEASE = "provider-execution-expiring-start/2262"

SOURCE_FILES = ("artifacts.py", "contracts.py", "conversation.py", "investigators.py",
                "providers.py", "runtime.py", "provider_execution.py", "source_phase.py",
                "finite_provider_submission_v1.py", "finite_provider_submission_v2.py", "request_context_v1.py",
                "provider_start_boundary_v1.py")
POLICY_PREFIX = "provider.policy:"
PREPARATION_PREFIX = "provider.preparation:"
EXECUTION_PREFIX = "provider.execution:"
RESPONSE_PREFIX = "provider.response:"
COLLECTION_PREFIX = "provider.collection:"


def _grant_binding(binding):
    return {key: binding[key] for key in ("execution_id", "attempt_id", "session_id", "bound_session_version",
                                          "request_sha256", "policy_sha256")}


class _ClaimRuntime(Runtime):
    """Per-call guard; never monkeypatch a shared Runtime instance."""
    def __init__(self, runtime, validate, binding):
        super().__init__(runtime.root)
        self._coordinator = runtime
        self.validate = validate
        self.binding = _grant_binding(binding)

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Guarded runtime may only claim")
        def guarded(connection):
            self.validate(connection)
            return {**action(connection), "provider_binding": self.binding}
        return self._coordinator._mutate(kind, {**payload, "provider_binding": self.binding}, guarded, **kwargs)


class ProviderExecutor:
    def __init__(self, runtime: Runtime, *, transport=None, credential_reader=None):
        self.runtime = runtime
        self.store = InvestigatorStore(runtime)
        self.transport = transport
        self.credential_reader = credential_reader

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return source_map(root, SOURCE_FILES)

    @staticmethod
    def _meta(connection, key):
        row = connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _put_meta(connection, key, value):
        connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))

    def install_policy(self, policy_id: str, *, route_name: str, source_sha256: dict,
                       reservation_nano_usd: int, max_request_bytes: int, max_output_tokens: int,
                       timeout_seconds: int, mode: str, qualification_evidence=(), expected_head=None, command_id=None,
                       transport_timeout_seconds=None):
        require(isinstance(policy_id, str) and 0 < len(policy_id) <= 120, "Explicit bounded policy identity required")
        require(route_name in ROUTES and mode in {"unqualified_live_smoke", "approved_production"}, "Unknown route or policy mode")
        require(source_sha256 == self.source_fingerprints(), "Explicit reviewed provider source map required")
        require(type(reservation_nano_usd) is int and 0 < reservation_nano_usd <= 10**15, "Positive trusted worst-case reservation required")
        require(type(max_request_bytes) is int and 1 <= max_request_bytes <= 4 * 1024 * 1024,
                "Bounded private request size required")
        require(type(max_output_tokens) is int and 1 <= max_output_tokens <= 65536, "Bounded output policy required")
        require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 7200, "Bounded timeout policy required")
        evidence = list(qualification_evidence)
        require(mode != "approved_production" or evidence, "Production approval requires explicit reviewed qualification evidence")
        policy = dict(schema_version=1, policy_id=policy_id, route=asdict(ROUTES[route_name]), source_sha256=source_sha256,
                      reservation_nano_usd=reservation_nano_usd, max_request_bytes=max_request_bytes,
                      max_output_tokens=max_output_tokens, timeout_seconds=timeout_seconds, mode=mode,
                      qualification_evidence=evidence, transport_self_qualified=False)
        if transport_timeout_seconds is not None:
            policy.update(schema_version=2, **start_boundary.policy_fields(transport_timeout_seconds))
            start_boundary.require_policy(policy)
        # Legacy installation remains available to historical fixture/read
        # producers. It cannot dispatch through this successor. New callers
        # must explicitly supply transport_timeout_seconds to select v2.
        def action(connection):
            self.store._evidence(connection, evidence)
            prior = self._meta(connection, POLICY_PREFIX + policy_id)
            require(prior is None or prior == policy, "Provider policies are immutable")
            if prior is None:
                self._put_meta(connection, POLICY_PREFIX + policy_id, policy)
            return {"policy_id": policy_id, "policy_sha256": digest(policy), "mode": mode, "transport_self_qualified": False}
        return self.runtime._mutate("provider.policy_installed", {"policy": policy}, action,
                                    expected_head=expected_head, command_id=command_id)

    def _policy(self, connection, policy_id, policy_sha256=None):
        policy = self._meta(connection, POLICY_PREFIX + policy_id)
        require(policy is not None and policy.get("schema_version") in (1, 2), "Explicit provider execution policy required")
        if policy["schema_version"] == 2:
            start_boundary.require_policy(policy)
        require(policy["source_sha256"] == self.source_fingerprints(), "Reviewed provider execution source changed")
        require(policy["route"] == asdict(ROUTES.get(policy["route"]["name"])), "Reviewed route changed")
        require(policy_sha256 is None or digest(policy) == policy_sha256, "Exact provider policy digest required")
        self.store._evidence(connection, policy["qualification_evidence"])
        return policy

    def _bound(self, connection, binding, *, queued=False):
        policy = self._policy(connection, binding["policy_id"], binding["policy_sha256"])
        state, _ = self.store._load(connection, binding["session_id"])
        self.store._provider_history(connection, state)
        pending = state["pending_provider"]
        require(pending is not None and pending["execution_id"] == binding["execution_id"]
                and pending["attempt_id"] == binding["attempt_id"] and pending["request_sha256"] == binding["request_sha256"]
                and pending["request_session_version"] == binding["request_session_version"], "Exact pending investigator binding required")
        original = {**state, "version": pending["request_session_version"]}
        run, attempt, prepared = self.store._request_binding(connection, original, binding["execution_id"],
                    binding["attempt_id"], binding["request_sha256"], queued=queued)
        require(run["original_reservation_nano_usd"] == policy["reservation_nano_usd"]
                and attempt["reservation_nano_usd"] == policy["reservation_nano_usd"], "Worst-case reservation does not match reviewed policy")
        require(prepared.route.name == policy["route"]["name"] and len(prepared.body) <= policy["max_request_bytes"]
                and json.loads(prepared.body)["max_tokens"] <= policy["max_output_tokens"], "Prepared request exceeds route policy")
        require(attempt["ordinal"] == 1, "Provider recovery binding is not implemented")
        from .request_context_v1 import validate_bound
        validate_bound(self, connection, binding, original, prepared)
        return policy, prepared

    def prepare(self, session_id: str, policy_id: str, *, expected_version: int, max_output_tokens: int,
                tools=None, system=None, expected_head=None, command_id=None):
        payload = dict(session_id=session_id, policy_id=policy_id, expected_version=expected_version,
                       max_output_tokens=max_output_tokens, tools_sha256=digest(tools), system_sha256=digest(system))
        command_id = command_id or "provider-prepare:" + digest(payload)
        if previous := self.store._replay("provider.prepared", payload, command_id):
            return previous
        key = PREPARATION_PREFIX + digest(command_id)
        with self.runtime._read() as connection:
            policy = self._policy(connection, policy_id)
            saved = self._meta(connection, key)
            head = self.runtime._head(connection)
            if expected_head is not None and expected_head != head:
                raise Conflict("Expected coordinator head is stale")
        if saved is None:
            candidate = self.store.prepare_request(session_id, expected_version=expected_version,
                            max_output_tokens=max_output_tokens, tools=tools, system=system)
            request = candidate["request"]
            from .request_context_v1 import capture, retain as retain_context
            with self.runtime._read() as connection:
                context_state, _ = self.store._load(connection, session_id)
                require(context_state["version"] == expected_version, "Context preparation version changed")
                context = capture(self.store, connection, context_state, request)
            require(request.route.name == policy["route"]["name"] and len(request.body) <= policy["max_request_bytes"]
                    and max_output_tokens <= policy["max_output_tokens"], "Request is outside reviewed route bounds")
            self.runtime.register_artifact(request.body, purpose="private_continuation", media_type="application/json",
                                            command_id=command_id + ":request")
            from .finite_provider_submission_v2 import submit as submit_provider
            job = submit_provider(self, candidate, policy, payload, command_id=command_id + ":submit")
            require("attempt_id" in job, "Existing execution cannot be silently adopted under another preparation policy")
            saved = dict(schema_version=1, preparation_payload=payload, session_id=session_id,
                         request_session_version=expected_version, policy_id=policy_id, policy_sha256=digest(policy),
                         request_sha256=request.sha256, execution_id=job["execution_id"], attempt_id=job["attempt_id"],
                         context_sha256=None if context is None else digest(context))
            def retain(connection):
                self._policy(connection, policy_id, digest(policy))
                state, _ = self.store._load(connection, session_id)
                require(state["version"] == expected_version, "Investigator changed during provider preparation")
                self.store._provider_history(connection, state)
                self.store._request_binding(connection, state, job["execution_id"], job["attempt_id"], request.sha256, queued=True)
                retain_context(self, connection, saved, context)
                self._put_meta(connection, key, saved)
                return {"execution_id": job["execution_id"], "attempt_id": job["attempt_id"]}
            self.runtime._mutate("provider.preparation_retained", {"binding": saved}, retain, command_id=command_id + ":retain")
        require(saved["preparation_payload"] == payload and saved["policy_sha256"] == digest(policy), "Preparation identity changed")
        bound = self.store.bind_request(session_id, saved["execution_id"], saved["attempt_id"], saved["request_sha256"],
                    expected_version=expected_version, command_id=command_id + ":bind")
        binding = {**saved, "bound_session_version": bound["version"]}
        def finish(connection):
            self._bound(connection, binding, queued=True)
            prior = self._meta(connection, EXECUTION_PREFIX + binding["execution_id"])
            require(prior is None or prior == binding, "Execution policy cannot be replaced")
            if prior is None:
                self._put_meta(connection, EXECUTION_PREFIX + binding["execution_id"], binding)
            return {"execution_id": binding["execution_id"], "attempt_id": binding["attempt_id"],
                    "request_sha256": binding["request_sha256"], "policy_sha256": binding["policy_sha256"],
                    "session_version": bound["version"], "reservation_nano_usd": policy["reservation_nano_usd"],
                    "dispatch_authorized": False, "transport_self_qualified": False}
        return self.runtime._mutate("provider.prepared", payload, finish, command_id=command_id)

    def status(self, execution_id):
        """Inert metadata only; no automatic collection or retry."""
        with self.runtime._read() as connection:
            binding = self._meta(connection, EXECUTION_PREFIX + execution_id)
            require(binding is not None, "Unknown provider execution")
            run = self.runtime._row(connection, "executions", execution_id)
            return {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "status": run["status"],
                    "needs_reconciliation": bool(run["needs_reconciliation"]),
                    "retained_response": self._meta(connection, RESPONSE_PREFIX + binding["attempt_id"]),
                    "collection": self._meta(connection, COLLECTION_PREFIX + binding["attempt_id"]),
                    "head": self.runtime._head(connection), "read_only": True, "transport_self_qualified": False}

    @staticmethod
    def _credential(value):
        require(isinstance(value, str) and 0 < len(value) <= 8192 and bool(value.strip())
                and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value),
                "Restricted credential callback did not supply a valid key")
        return value

    def _committed_grant(self, connection, binding):
        policy = self._policy(connection, binding["policy_id"], binding["policy_sha256"])
        row = connection.execute("SELECT * FROM commands WHERE id=?", ("provider-dispatch:" + binding["attempt_id"],)).fetchone()
        require(row is not None, "Durable provider dispatch grant is missing")
        expected = {"kind": "attempt.claimed", "payload": {"execution_id": binding["execution_id"],
                    "worker_id": "provider-executor-v1", "lease_seconds": policy["timeout_seconds"],
                    "provider_binding": _grant_binding(binding)}}
        grant = json.loads(row["response"])
        require(row["request_hash"] == digest(expected) and grant.get("dispatch_authorized") is True
                and grant.get("attempt_id") == binding["attempt_id"] and grant.get("execution_id") == binding["execution_id"]
                and grant.get("spec", {}).get("request_sha256") == binding["request_sha256"]
                and grant.get("provider_binding") == _grant_binding(binding), "Retained response has no exact committed grant")

    def _retain_response(self, binding, response):
        blob = canonical_json({"schema_version": 1, "execution_id": binding["execution_id"],
                "attempt_id": binding["attempt_id"], "request_sha256": binding["request_sha256"],
                "policy_sha256": binding["policy_sha256"], "response": json.loads(encode_transport_response(response))})
        sha256 = self.runtime.artifacts.put(blob)
        pointer = {"artifact_sha256": sha256, "request_sha256": binding["request_sha256"], "policy_sha256": binding["policy_sha256"]}
        def action(connection):
            self._committed_grant(connection, binding)
            prior = self._meta(connection, RESPONSE_PREFIX + binding["attempt_id"])
            require(prior is None or prior == pointer, "First retained provider acknowledgement is immutable")
            existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
            require(existing is None or (existing["visibility"] == existing["purpose"] == "private_continuation"
                                         and existing["media_type"] == "application/json"), "Provider acknowledgement cannot be reclassified")
            require(self.runtime.artifacts.verify(sha256)["size_bytes"] == len(blob), "Retained provider response changed")
            connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                               (sha256, len(blob), "application/json", "private_continuation", "private_continuation"))
            if prior is None:
                self._put_meta(connection, RESPONSE_PREFIX + binding["attempt_id"], pointer)
            return pointer
        return self.runtime._mutate("provider.response_retained", {"attempt_id": binding["attempt_id"], **pointer}, action,
                                    command_id="provider-retain:" + binding["attempt_id"])

    def collect(self, execution_id):
        """Adopt the durable acknowledgement without any credential or send path."""
        with self.runtime._read() as connection:
            binding = self._meta(connection, EXECUTION_PREFIX + execution_id)
            require(binding is not None, "Unknown provider execution")
            self._policy(connection, binding["policy_id"], binding["policy_sha256"])
            self._committed_grant(connection, binding)
            prior = self._meta(connection, COLLECTION_PREFIX + binding["attempt_id"])
            if prior is not None:
                run = self.runtime._row(connection, "executions", execution_id)
                return {**prior, "duplicate": True, "dispatch_authorized": False,
                        "current_execution_status": run["status"], "needs_reconciliation": bool(run["needs_reconciliation"])}
            pointer = self._meta(connection, RESPONSE_PREFIX + binding["attempt_id"])
            require(pointer is not None, "No durable acknowledgement; reconcile externally, never resend")
            _, blob = self.store._registered(connection, pointer["artifact_sha256"], private=True)
        outer = json.loads(blob)
        require(set(outer) == {"schema_version", "execution_id", "attempt_id", "request_sha256", "policy_sha256", "response"}
                and outer["schema_version"] == 1 and outer["execution_id"] == execution_id
                and outer["attempt_id"] == binding["attempt_id"] and outer["request_sha256"] == binding["request_sha256"]
                and outer["policy_sha256"] == binding["policy_sha256"], "Retained acknowledgement binding mismatch")
        envelope = outer["response"]
        response = TransportResponse(envelope["status"], envelope["headers"], base64.b64decode(envelope["body_base64"], validate=True))
        published = self.store.ingest_response(binding["session_id"], execution_id, binding["attempt_id"], response,
                    expected_version=binding["bound_session_version"], command_id="provider-ingest:" + binding["attempt_id"])
        received = self.store.receive(binding["session_id"], execution_id, binding["attempt_id"], published["outcome_id"],
                    response_artifact_sha256=published["response_artifact_sha256"], expected_version=binding["bound_session_version"],
                    command_id="provider-receive:" + binding["attempt_id"])
        result = {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "outcome_id": published["outcome_id"],
                  "provider_outcome": published["receipt"]["outcome"], "session_version": received["version"],
                  "session_outcome": received["outcome"], "settled": False, "transport_self_qualified": False}
        def finish(connection):
            state, _ = self.store._load(connection, binding["session_id"])
            self.store._provider_history(connection, state)
            require(published["outcome_id"] in state["observed_outcomes"], "Provider outcome has not been durably consumed")
            prior = self._meta(connection, COLLECTION_PREFIX + binding["attempt_id"])
            require(prior is None or prior == result, "Collected result changed")
            if prior is None:
                self._put_meta(connection, COLLECTION_PREFIX + binding["attempt_id"], result)
            return {**result, "dispatch_authorized": False}
        return self.runtime._mutate("provider.result_collected", result, finish,
                                    command_id="provider-collect:" + binding["attempt_id"])

    def dispatch(self, execution_id: str, *, policy_sha256: str, allow_send=False):
        require(allow_send is True, "Provider dispatch is default-deny; explicit send permission required")
        require(callable(self.transport) and callable(self.credential_reader), "Explicit trusted transport and restricted credential capabilities required")
        with self.runtime._read() as connection:
            binding = self._meta(connection, EXECUTION_PREFIX + execution_id)
            require(binding is not None, "Unknown provider execution")
            policy = self._policy(connection, binding["policy_id"], policy_sha256)
            require(binding["policy_sha256"] == policy_sha256, "Execution belongs to another policy")
            start_boundary.require_policy(policy)
        def validate(connection):
            current = self._meta(connection, EXECUTION_PREFIX + execution_id)
            require(current == binding, "Provider execution binding changed")
            self._bound(connection, binding, queued=True)
        guarded = _ClaimRuntime(self.runtime, validate, binding)
        grant = guarded.claim(execution_id, "provider-executor-v1", lease_seconds=policy["timeout_seconds"],
                    command_id="provider-dispatch:" + binding["attempt_id"])
        if not grant["dispatch_authorized"]:
            return {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "dispatch_authorized": False,
                    "status": "already_claimed", "retry_authorized": False, "transport_self_qualified": False}
        retained = None  # Unknown until a durable pointer is observed or committed.
        permit = None
        try:
            require(grant["attempt_id"] == binding["attempt_id"] and grant["spec"]["request_sha256"] == binding["request_sha256"],
                    "Committed grant does not match the staged provider request")
            with self.runtime._read() as connection:
                _, body = self.store._registered(connection, binding["request_sha256"], private=True)
            route = ROUTES[policy["route"]["name"]]
            # Capture the trusted capabilities before consumption. No replacement
            # transport is discovered after the permission decision.
            transport, credential_reader = self.transport, self.credential_reader
            permit = start_boundary.consume_start(self, binding, policy, body)
            permit.before_credentials()
            credential = self._credential(credential_reader(route.key_environment))
            try:
                response = ProviderAdapter(route, transport=permit.transport(transport)).send_once(
                    PreparedRequest(route, body), credential=credential,
                    timeout=policy["transport_timeout_seconds"])
            finally:
                credential = None  # Avoid retaining the reference; not a memory-erasure claim.
            self._retain_response(binding, response)
            retained = True
            return self.collect(execution_id)
        except Exception:
            # Never persist exception text: callback/HTTP exceptions can contain
            # keys or provider-private bodies. No automatic transport retry.
            attempt_status = None
            try:
                with self.runtime._read() as connection:
                    attempt_status = self.runtime._row(connection, "attempts", binding["attempt_id"])["status"]
                    retained = self._meta(connection, RESPONSE_PREFIX + binding["attempt_id"]) is not None
            except Exception:
                pass  # Storage inspection can fail too; unknown is not absent.
            if attempt_status in {"dispatching", "running", "uncertain"}:
                try:
                    self.store.ingest_response(binding["session_id"], execution_id, binding["attempt_id"], None,
                        expected_version=binding["bound_session_version"], command_id="provider-uncertain:" + binding["attempt_id"])
                except Exception:
                    pass  # The committed claim/hold still prohibits resend.
            return {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "status": "uncertain",
                    "retained_response": retained, "collection_required": retained, "retry_authorized": False,
                    "acknowledgement_status": "unknown" if retained is None else "retained" if retained else "not_retained",
                    "dispatch_authorized": False, "settled": False, "transport_self_qualified": False}
        finally:
            if permit is not None:
                permit.close()

    def record_known_cost(self, execution_id: str, *, actual_cost_nano_usd: int, billing_evidence_sha256: str,
                          expected_head=None, command_id=None):
        """Trusted billing fact only; no cost inference, charge or settlement.

        The caller owns verification of the private billing evidence and asserts
        an exact integer amount for this attempt. Provider usage is not billing.
        """
        require(type(actual_cost_nano_usd) is int and 0 <= actual_cost_nano_usd <= 10**15, "Exact bounded nanoUSD cost required")
        payload = dict(execution_id=execution_id, actual_cost_nano_usd=actual_cost_nano_usd,
                       billing_evidence_sha256=billing_evidence_sha256)
        command_id = command_id or "provider-cost:" + digest(payload)
        with self.runtime._read() as connection:
            binding = self._meta(connection, EXECUTION_PREFIX + execution_id)
            require(binding is not None, "Unknown provider execution")
            self._committed_grant(connection, binding)
            collection = self._meta(connection, COLLECTION_PREFIX + binding["attempt_id"])
            require(collection is not None, "Collect the retained provider receipt before recording billing")
            row = connection.execute("SELECT * FROM outcomes WHERE id=?", (collection["outcome_id"],)).fetchone()
            require(row is not None and row["attempt_id"] == binding["attempt_id"], "Known cost attempt binding changed")
            receipt, artifacts, status = json.loads(row["receipt"]), json.loads(row["artifacts"]), row["status"]
        def authorize(connection):
            self._committed_grant(connection, binding)
            self.store._registered(connection, billing_evidence_sha256, private=True)
            return {**payload, "attempt_id": binding["attempt_id"], "settlement_authorized": False}
        self.runtime._mutate("provider.billing_fact_authorized", payload, authorize, expected_head=expected_head,
                             command_id=command_id + ":authority")
        # Preserve the receipt/artifact identity exactly: billing enrichment must
        # not manufacture a second completion or an artificial competing result.
        return self.runtime.record_outcome(binding["attempt_id"], status, receipt=receipt, artifacts=artifacts,
                    actual_cost_nano_usd=actual_cost_nano_usd, command_id=command_id)

    def check_availability(self, policy_id: str, *, allow_lookup=False, credential=None):
        """Explicit catalogue GET only; never authorizes or qualifies dispatch.

        A separately supplied credential is required. This path never invokes the
        dispatch credential callback or reads an environment credential channel.
        """
        require(allow_lookup is True and callable(self.transport), "Explicit read-only catalogue lookup permission required")
        with self.runtime._read() as connection:
            policy = self._policy(connection, policy_id)
        result = ProviderAdapter(ROUTES[policy["route"]["name"]], transport=self.transport).check_availability(
                    credential=self._credential(credential), timeout=min(30, policy["timeout_seconds"]))
        return {**result, "read_only": True, "dispatch_authorized": False, "transport_self_qualified": False}

