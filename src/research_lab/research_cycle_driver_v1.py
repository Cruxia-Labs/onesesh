"""Private durable phase integration, NOT an autonomous research campaign.

One explicit operation invokes one original collaborator outside the writer.
Consumption precedes invocation. A lost return/crash never grants a retry, and
phase count/returned receipts never establish completed scientific cycles.
Startup, SDK-user custody, enrollment and operating authority remain external.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import threading
import time

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .coordinator_composition_v1 import CoordinatorComposition
from .runtime import Runtime, TERMINAL


PREFIX = "research.cycle.phase.v1:"
SEND = "research.cycle.provider-send.v1:"
MAX_BYTES = 1024 * 1024
MAX_PHASES = 4096
# Exact fixed APIs only. No supplied method name, factory, module or callback.
FIELDS = {
    "provider_prepare": {"session_id", "policy_id", "expected_version", "max_output_tokens", "system"},
    "provider_dispatch": {"execution_id", "policy_sha256"},
    "provider_collect": {"execution_id"},
    "tool_invoke": {"session_id", "call_id", "expected_version"},
    "tool_deliver": {"session_id", "expected_version"},
    "proposal_compile": {"session_id", "batch_version", "call_id", "receipt_sha256", "policy_id", "mode", "arm", "expected_version"},
    "training_prepare": {"compilation_id", "expected_version"},
    "remote_observe": {"role", "submission_id"},
    "remote_accept": {"role", "submission_id"},
    "checkpoint_adopt": {"acceptance_id", "parent_model_id", "checkpoint_name", "release_id"},
    "evaluation_adopt": {"acceptance_id", "model_id", "release_id"},
    "remote_bill_record": {"role", "acceptance_id", "authority_sha256"},
    "remote_settle": {"role", "acceptance_id"},
    "provider_bill_record": {"execution_id", "actual_cost_nano_usd", "billing_evidence_sha256"},
    "provider_settle": {"execution_id", "actual_cost_nano_usd"},
    "grant_model": {"session_id", "publication_id", "expected_version"},
    "grant_result": {"session_id", "publication_id", "expected_version"},
    "full_result_delivery": {"session_id", "grant_id"},
}
UNSUPPORTED = frozenset({"remote_enroll", "remote_claim", "remote_bind", "training_submit", "remote_send",
                         "evaluation_prepare", "evaluation_submit", "investigator_fork", "complete_cycle"})
# Explicit reconciliation calls may proceed while Runtime is paused. A local
# stop closes ALL admissions; drain() waits only, never performs these calls.
PAUSE_SAFE = frozenset({"provider_collect", "remote_observe", "remote_accept", "checkpoint_adopt",
                       "evaluation_adopt", "remote_bill_record", "remote_settle", "provider_bill_record",
                       "provider_settle", "full_result_delivery"})
LIMITATIONS = (
    "Explicit phase integration only: no scheduler, scientific cycle counter or autonomous campaign.",
    "Enrollment, remote send, evaluation preparation and investigator fork are unsupported in this version.",
    "Returned API results are not scientific success, financial settlement, full delivery or permission to resend.",
    "Local drain covers driver calls only, not SDK tickets, service handlers, remote workers or provider cancellation.",
    "Full result delivery proves current session manifest/page exposure, not understanding or semantic revision.",
)


def _identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", value), "Bounded explicit phase identity required")
    return value


def _plain(value):
    raw = canonical_json(value)
    require(0 < len(raw) <= MAX_BYTES, "Bounded complete private phase document required")
    return json.loads(raw)


def _key(cycle_id, phase_id):
    return PREFIX + digest([_identifier(cycle_id), _identifier(phase_id)])


def _arguments(operation, arguments):
    require(type(operation) is str and operation in FIELDS, "Unsupported research phase; no effect authorized")
    require(type(arguments) is dict and set(arguments) == FIELDS[operation], "Exact operation arguments required")
    value = _plain(arguments)
    for key, item in value.items():
        if key == "system":
            require(item is None or type(item) is str and len(item.encode()) <= 32768, "Bounded private system input required")
        elif key in {"expected_version", "batch_version", "max_output_tokens", "actual_cost_nano_usd"}:
            maximum = 65536 if key == "max_output_tokens" else 10**15 if key == "actual_cost_nano_usd" else 10**6
            require(type(item) is int and (0 if key == "actual_cost_nano_usd" else 1) <= item <= maximum,
                    "Bounded exact integer argument required")
        elif key.endswith("sha256"):
            require_digest(item)
        else:
            require(type(item) is str and 0 < len(item) <= (800 if key == "call_id" else 200)
                    and all(ord(c) >= 32 and ord(c) != 127 for c in item), "Bounded explicit argument required")
    if "role" in value: require(value["role"] in {"model", "evaluation"}, "Exact acceptance role required")
    if "mode" in value: require(value["mode"] in {"initialize", "continue", "fork_reset_optimizer"}, "Unsupported intervention mode")
    if "arm" in value: require(value["arm"] in {"dense", "residual"}, "Unsupported updater arm")
    return value


class CycleCollaborators:
    """Closed forwarding adapter over the existing same-Runtime object graph.

    Explicit execute permission is separate from construction. observe performs
    RPC; catalog adoption may execute the trusted verifier broker. There is no
    enrollment/sender/fork fallback and no installation of authority or releases.
    """
    def __init__(self, composition):
        require(type(composition) is CoordinatorComposition, "Exact coordinator composition required")
        self._graph = composition
        self.runtime = composition.runtime
        self._binding = _plain(composition.binding())

    def binding(self):
        require(type(self._graph) is CoordinatorComposition and self._graph.runtime is self.runtime
                and self._graph.binding() == self._binding, "Original composition binding changed")
        return _plain(self._binding)

    def invoke(self, operation, arguments, *, expected_head, command_id, allow_provider_send):
        """Private effect boundary; original methods retain all original guards."""
        self.binding()
        a = _arguments(operation, arguments)
        g = self._graph
        kw = dict(expected_head=expected_head, command_id=command_id)
        role = a.pop("role", None)
        acceptance = g.model_acceptance if role == "model" else g.evaluation_acceptance
        billing = g.model_billing if role == "model" else g.evaluation_billing
        match operation:
            case "provider_prepare":
                return g.provider.prepare(**a, tools=g.investigators.tools(a["session_id"]), **kw)
            case "provider_dispatch":
                require(allow_provider_send is True, "Explicit provider send permission required")
                return g.provider.dispatch(**a, allow_send=True)
            case "provider_collect": return g.provider.collect(**a)
            case "tool_invoke": return g.investigators.invoke(**a)
            case "tool_deliver": return g.investigators.deliver(**a, **kw)
            case "proposal_compile": return g.director.compile_draft(**a, **kw)
            case "training_prepare": return g.director.prepare(**a, **kw)
            case "remote_observe": return acceptance.observe(**a, **kw)
            case "remote_accept": return acceptance.accept(**a, **kw)
            case "checkpoint_adopt": return g.models.adopt_checkpoint(**a, **kw)
            case "evaluation_adopt": return g.evaluations.adopt_evaluation(**a, **kw)
            case "remote_bill_record": return billing.record_final_bill(**a, **kw)
            case "remote_settle": return billing.settle(**a, **kw)
            case "provider_bill_record": return g.provider.record_known_cost(**a, **kw)
            case "provider_settle":
                # Never infer a zero bill from missing cost. The original
                # executor owns validation of the trusted billing fact; this
                # phase must match its retained, collected attempt exactly.
                status = g.provider.status(a["execution_id"])
                require(type(status.get("collection")) is dict, "Collected provider billing required")
                with g.runtime._read() as connection:
                    row = connection.execute("SELECT * FROM outcomes WHERE id=?", (status["collection"]["outcome_id"],)).fetchone()
                    attempt = g.runtime._row(connection, "attempts", status["attempt_id"])
                    require(row is not None and row["attempt_id"] == attempt["id"] and row["anomaly"] == 0
                            and row["status"] in TERMINAL and row["status"] == attempt["status"]
                            and attempt["execution_id"] == a["execution_id"], "Exact collected terminal provider attempt required")
                    # Runtime appends billing enrichment; it deliberately does
                    # not mutate the originally collected outcome row.
                    billing_row = connection.execute("SELECT id FROM outcomes WHERE attempt_id=? AND status=? "
                        "AND receipt=? AND artifacts=? AND anomaly=0 AND actual_cost_nano_usd=? LIMIT 1",
                        (row["attempt_id"], row["status"], row["receipt"], row["artifacts"], a["actual_cost_nano_usd"])).fetchone()
                    require(billing_row is not None
                            and g.runtime._known_costs(connection).get(a["execution_id"]) == a["actual_cost_nano_usd"],
                            "Settlement must equal retained exact provider billing; no inferred zero")
                return g.runtime.settle(**a, **kw)
            case "grant_model": return g.investigators.grant_catalog_model(**a, **kw)
            case "grant_result": return g.investigators.grant_catalog_result(**a, **kw)
            case "full_result_delivery":
                result = g.investigators.output_coverage(**a)
                require(result["current_session_complete"] is True
                        and result["delivered_this_session"]["manifest_delivered"] is True,
                        "Full current-session manifest and every output page must already be delivered")
                return result
        raise ContractError("Unsupported phase; no effect authorized")


class ResearchCycleDriver:
    """One durable explicit phase at a time, with process-local stop custody.

    `cycle_id` is an opaque grouping label, NOT a verified scientific cycle.
    The operator supplies existing authenticated object capabilities and a
    separately reviewed driver digest. No client, credential or Runtime is made.
    """
    def __init__(self, runtime, *, collaborators, expected_driver_sha256):
        require(type(runtime) is Runtime and type(collaborators) is CycleCollaborators
                and collaborators.runtime is runtime, "Exact same-Runtime collaborators required")
        require_digest(expected_driver_sha256)
        require(self.source_sha256() == expected_driver_sha256, "Reviewed driver source differs")
        self.runtime, self._api, self._source = runtime, collaborators, expected_driver_sha256
        self._composition = digest(collaborators.binding())
        self._condition = threading.Condition()
        self._stopped, self._active = False, set()

    @staticmethod
    def source_sha256():
        return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    def _binding(self):
        require(self.source_sha256() == self._source and self._api.runtime is self.runtime
                and digest(self._api.binding()) == self._composition, "Driver or composition binding changed")

    @staticmethod
    def _register(connection, raw):
        sha = hashlib.sha256(raw).hexdigest()
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        expected = (sha, len(raw), "application/json", "private_continuation", "private_continuation")
        if row is None:
            connection.execute("INSERT INTO artifacts VALUES(?,?,?,?,?)", expected)
        else:
            require(tuple(row) == expected, "Phase artifact already has a different role")
        return sha

    def _document(self, connection, sha):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["purpose"] == row["visibility"] == "private_continuation"
                and row["media_type"] == "application/json" and 0 < row["size_bytes"] <= MAX_BYTES,
                "Private phase artifact required")
        raw = self.runtime.artifacts.read(sha)
        require(len(raw) == row["size_bytes"] and hashlib.sha256(raw).hexdigest() == sha, "Phase artifact changed")
        value = _plain(json.loads(raw))
        require(canonical_json(value) == raw, "Canonical phase artifact required")
        return value

    def _load(self, connection, cycle_id, phase_id):
        state = self.runtime._meta(connection, _key(cycle_id, phase_id))
        require(type(state) is dict and set(state) == {"intent_sha256", "state", "receipt_sha256", "claim_command_id"},
                "Known exact phase state required")
        require(state["state"] in {"prepared", "consumed", "returned", "unresolved"}, "Unknown phase state")
        intent = self._document(connection, state["intent_sha256"])
        require(type(intent) is dict and set(intent) == {"schema_version", "kind", "cycle_id", "phase_id", "operation",
                "arguments", "predecessor", "requested_head", "driver_source_sha256", "composition_sha256"}
                and type(intent["schema_version"]) is int and intent["schema_version"] == 1
                and intent["kind"] == "research_cycle_phase_v1", "Exact private phase intent required")
        require(intent["cycle_id"] == cycle_id and intent["phase_id"] == phase_id
                and intent["driver_source_sha256"] == self._source and intent["composition_sha256"] == self._composition,
                "Phase identity or original source binding changed")
        require_digest(intent["requested_head"])
        prior = intent["predecessor"]
        if prior is not None:
            require(type(prior) is dict and set(prior) == {"phase_id", "receipt_sha256"}, "Exact predecessor required")
            _identifier(prior["phase_id"]); require_digest(prior["receipt_sha256"])
        require(state["claim_command_id"] == (None if state["state"] == "prepared" else "cycle-consume:" + state["intent_sha256"]),
                "Original consumption binding required")
        require((state["receipt_sha256"] is None) == (state["state"] in {"prepared", "consumed"}), "Phase receipt state differs")
        if state["receipt_sha256"] is not None:
            receipt = self._document(connection, state["receipt_sha256"])
            require(type(receipt) is dict and set(receipt) == {"schema_version", "kind", "intent_sha256", "claim_command_id",
                    "invocation_returned", "result", "reason", "reconciliation_required", "scientific_cycle_complete",
                    "dispatch_authorized", "retry_authorized"} and type(receipt["schema_version"]) is int
                    and receipt["schema_version"] == 1 and receipt["kind"] == "research_cycle_phase_receipt_v1"
                    and receipt["intent_sha256"] == state["intent_sha256"] and receipt["claim_command_id"] == state["claim_command_id"]
                    and receipt["reconciliation_required"] is (state["state"] == "unresolved")
                    and receipt["scientific_cycle_complete"] is receipt["dispatch_authorized"] is receipt["retry_authorized"] is False,
                    "Exact retained phase receipt required")
            require((receipt["reason"] is None and receipt["invocation_returned"] is True and type(receipt["result"]) is dict)
                    or (receipt["reason"] == "invocation_failed_or_interrupted" and receipt["invocation_returned"] is False
                        and receipt["result"] is None and state["state"] == "unresolved"), "Retained invocation state differs")
        _arguments(intent["operation"], intent["arguments"])
        return state, intent

    @staticmethod
    def _summary(state, intent):
        return dict(cycle_id=intent["cycle_id"], phase_id=intent["phase_id"], operation=intent["operation"],
            state=state["state"], intent_sha256=state["intent_sha256"], receipt_sha256=state["receipt_sha256"],
            reconciliation_required=state["state"] in {"consumed", "unresolved"},
            dispatch_authorized=False, retry_authorized=False, scientific_cycle_complete=False)

    def phase(self, cycle_id, phase_id):
        """Read-only status; never repairs, claims, reconciles or invokes."""
        self._binding()
        with self.runtime._read() as connection:
            state, intent = self._load(connection, cycle_id, phase_id)
            return dict(self._summary(state, intent), head=self.runtime._head(connection), read_only=True)

    def receipt(self, cycle_id, phase_id):
        """PRIVATE full retained return, never a public HTTP/evidence projection."""
        self._binding()
        with self.runtime._read() as connection:
            state, intent = self._load(connection, cycle_id, phase_id)
            require(state["receipt_sha256"] is not None, "No retained phase receipt; do not repeat the call")
            receipt = self._document(connection, state["receipt_sha256"])
            require(receipt["intent_sha256"] == state["intent_sha256"], "Original receipt binding changed")
            return receipt

    def prepare_phase(self, cycle_id, phase_id, operation, arguments, *, predecessor_phase_id=None,
                      expected_head, command_id):
        self._binding(); _identifier(cycle_id); _identifier(phase_id); _identifier(command_id); require_digest(expected_head)
        arguments = _arguments(operation, arguments)
        predecessor = None
        with self.runtime._read() as connection:
            if predecessor_phase_id is not None:
                state, _ = self._load(connection, cycle_id, predecessor_phase_id)
                require(state["state"] == "returned", "Predecessor has not returned; reconcile without advancing the chain")
                predecessor = dict(phase_id=predecessor_phase_id, receipt_sha256=state["receipt_sha256"])
        intent = dict(schema_version=1, kind="research_cycle_phase_v1", cycle_id=cycle_id, phase_id=phase_id,
            operation=operation, arguments=arguments, predecessor=predecessor, requested_head=expected_head,
            driver_source_sha256=self._source, composition_sha256=self._composition)
        raw = canonical_json(_plain(intent)); sha = self.runtime.artifacts.put(raw)
        def action(connection):
            require(self.runtime._meta(connection, _key(cycle_id, phase_id)) is None, "Phase identity is already used")
            require(connection.execute("SELECT COUNT(*) FROM meta WHERE substr(key,1,?)=?", (len(PREFIX), PREFIX)).fetchone()[0] < MAX_PHASES,
                    "Driver phase ledger bound reached")
            if predecessor is not None:
                prior, _ = self._load(connection, cycle_id, predecessor["phase_id"])
                require(prior["state"] == "returned" and prior["receipt_sha256"] == predecessor["receipt_sha256"], "Predecessor changed")
            self._register(connection, raw)
            state = dict(intent_sha256=sha, state="prepared", receipt_sha256=None, claim_command_id=None)
            connection.execute("INSERT INTO meta VALUES(?,?)", (_key(cycle_id, phase_id), canonical_json(state).decode()))
            return self._summary(state, intent)
        # Only digest pointers and labels enter public event/command projections.
        return self.runtime._mutate("research.cycle.phase_prepared", dict(cycle_id=cycle_id, phase_id=phase_id, intent_sha256=sha),
                                    action, expected_head=expected_head, command_id=command_id)

    def _finish(self, key, intent, intent_sha, claim_id, result, reason):
        uncertain = reason is not None or (type(result) is dict and (result.get("status") in {"uncertain", "unknown", "already_claimed"}
                     or result.get("retry_authorized") is True or result.get("reconciliation_required") is True
                     or result.get("needs_reconciliation") is True))
        receipt = dict(schema_version=1, kind="research_cycle_phase_receipt_v1", intent_sha256=intent_sha,
            claim_command_id=claim_id, invocation_returned=reason is None, result=result, reason=reason,
            reconciliation_required=uncertain, scientific_cycle_complete=False, dispatch_authorized=False, retry_authorized=False)
        raw = canonical_json(_plain(receipt)); receipt_sha = self.runtime.artifacts.put(raw)
        def action(connection):
            state = self.runtime._meta(connection, key)
            require(state == dict(intent_sha256=intent_sha, state="consumed", receipt_sha256=None, claim_command_id=claim_id),
                    "Exact consumed phase required for receipt retention")
            self._register(connection, raw)
            state.update(state="unresolved" if uncertain else "returned", receipt_sha256=receipt_sha)
            connection.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(state).decode(), key))
            return self._summary(state, intent)
        # Downstream original API calls can advance the event head. This writer
        # CASes the exact consumed phase, not the obsolete pre-invocation head.
        return self.runtime._mutate("research.cycle.phase_returned", dict(intent_sha256=intent_sha, receipt_sha256=receipt_sha),
            action, command_id="cycle-return:" + intent_sha)

    def execute_phase(self, cycle_id, phase_id, *, expected_head, allow_provider_send=False):
        """Explicit admission; consumed/replayed phases return status without a call.

        Original API exceptions are normalized privately and remain unresolved.
        Control interruptions retain uncertainty best-effort then re-raise. A
        receipt-write failure leaves consumed custody; no compensating resend.
        """
        self._binding(); require_digest(expected_head)
        require(type(allow_provider_send) is bool, "Explicit send permission boolean required")
        key = _key(cycle_id, phase_id)
        with self._condition:
            require(not self._stopped, "Driver admissions are stopped")
            require(not self._active, "One explicit driver invocation at a time")
            self._active.add(key)
        try:
            with self.runtime._read() as connection:
                state, intent = self._load(connection, cycle_id, phase_id)
            if state["state"] != "prepared":
                return self.phase(cycle_id, phase_id)
            operation = intent["operation"]
            require(operation != "provider_dispatch" or allow_provider_send, "Explicit provider send permission required")
            require(operation == "provider_dispatch" or not allow_provider_send, "Send permission applies only to provider dispatch")
            claim_id = "cycle-consume:" + state["intent_sha256"]
            fresh = False
            def claim(connection):
                nonlocal fresh
                current, original = self._load(connection, cycle_id, phase_id)
                require(current == state and original == intent and current["state"] == "prepared", "Phase is already consumed")
                require(not self.runtime._meta(connection, "paused") or operation in PAUSE_SAFE, "Paused: new work is refused")
                with self._condition: require(not self._stopped, "Driver admissions are stopped")
                if operation == "provider_dispatch":
                    send_key = SEND + digest(intent["arguments"]["execution_id"])
                    require(self.runtime._meta(connection, send_key) is None, "Original provider send is already consumed")
                    connection.execute("INSERT INTO meta VALUES(?,?)", (send_key, canonical_json(state["intent_sha256"]).decode()))
                current.update(state="consumed", claim_command_id=claim_id)
                connection.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(current).decode(), key))
                fresh = True  # Never serialized as a replayable permission.
                return self._summary(current, original)
            consumed = self.runtime._mutate("research.cycle.phase_consumed", dict(intent_sha256=state["intent_sha256"]),
                claim, expected_head=expected_head, command_id=claim_id)
            if not fresh: return self.phase(cycle_id, phase_id)
            try:
                with self._condition: require(not self._stopped, "Stop after consumption; no call")
                self._binding()
                result = _plain(self._api.invoke(operation, intent["arguments"], expected_head=consumed["head"],
                    command_id="cycle-api:" + state["intent_sha256"], allow_provider_send=allow_provider_send))
                require(type(result) is dict, "Original API must return a complete object")
                self._binding()
            except BaseException as error:
                try:
                    retained = self._finish(key, intent, state["intent_sha256"], claim_id, None, "invocation_failed_or_interrupted")
                except BaseException as retention_error:
                    if not isinstance(error, Exception): raise error
                    if not isinstance(retention_error, Exception): raise
                    raise ContractError("Consumed phase receipt unavailable; reconcile, never resend") from None
                if not isinstance(error, Exception): raise
                return retained
            return self._finish(key, intent, state["intent_sha256"], claim_id, result, None)
        finally:
            with self._condition:
                self._active.discard(key)
                self._condition.notify_all()

    def request_stop(self):
        """Process-local admission stop, not remote cancellation or durable pause."""
        with self._condition:
            self._stopped = True
            self._condition.notify_all()

    def drain(self, timeout_seconds):
        require(type(timeout_seconds) in {int, float} and 0 <= timeout_seconds <= 60, "Bounded local drain wait required")
        deadline = time.monotonic() + timeout_seconds
        with self._condition:
            require(self._stopped, "Request stop before drain")
            while self._active:
                remaining = deadline - time.monotonic()
                if remaining <= 0: break
                self._condition.wait(remaining)
            return dict(driver_calls_drained=not self._active, active_calls=len(self._active), admissions_stopped=True,
                sdk_users_drained=False, service_handlers_drained=False, remote_workers_stopped=False,
                client_close_authorized=False, retry_authorized=False, scientific_cycle_complete=False)
