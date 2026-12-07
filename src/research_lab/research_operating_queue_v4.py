"""Fixed-role queue selector over genuine conversation and scientific APIs.

Explicit director input, not autonomous scientific judgment. Consumption is
durable before invocation; a lost return is held and never automatically resent.
This trusted-process boundary does not sandbox Python or authenticate JSON claims.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import threading
import time

from .contracts import Conflict, ContractError, canonical_json, digest, require, require_digest
from .onesesh_assembly_v1 import OneSeshAssembly
from .human_inbox_v1 import HumanInbox
from .human_initial_input_v1 import OWNER, INTENT
from .human_followups_v1 import OCCURRENCE
from .provider_execution import EXECUTION_PREFIX
from .runtime import Runtime
from .result_arrivals_v1 import ResultArrivalStore
from .investigator_remote_tools import GRANT
from .coordinator_composition_v1 import CoordinatorComposition
from .fixed_role_execution_owner_v1 import FixedRoleExecutionOwner
from .source_phase import NOFOLLOW, source_map
from .research_cycle_driver_v1 import ResearchCycleDriver, CycleCollaborators, FIELDS as PHASES, _arguments
from .fixed_role_scientific_worker_v1 import (FixedRoleScientificWorker, FIELDS as SCIENTIFIC_FIELDS,
    validate_arguments as scientific_arguments)

PREFIX = "research.operating.item.v4:"
MAX_BYTES = 1024 * 1024
CONVERSATION_FIELDS = {
    "discussion_prepare": {"session_id", "policy_id", "expected_version", "max_output_tokens", "system"},
    "worker_prepare": {"session_id", "policy_id", "expected_version", "max_output_tokens", "system",
                       "branch_id", "plan_digest", "expected_mode_version"},
    "onesesh_bind": {"item_id", "execution_id", "attempt_id"},
    "onesesh_append": {"item_id", "destination_id", "expected_destination_version"},
    "onesesh_dispatch": {"execution_id", "policy_sha256"},
    "onesesh_collect": {"execution_id"},
    "onesesh_ack": {"item_id", "outcome_id"},
}
LEGACY_RECONCILIATION = frozenset({"provider_collect", "checkpoint_adopt", "evaluation_adopt",
    "remote_bill_record", "remote_settle", "provider_bill_record", "provider_settle", "full_result_delivery"})
INVESTIGATOR_LOCAL = frozenset({"tool_invoke", "tool_deliver", "proposal_compile", "grant_model", "grant_result", "investigator_fork"})
TOOL_CONTINUATION = frozenset({"tool_invoke", "tool_deliver"})
NOTIFICATION_FIELDS = {"scientific_result_arrive": {"session_id", "grant_id"}}
WORKER_FIELDS = SCIENTIFIC_FIELDS
FORK_FIELDS = {"session_id", "new_session_id", "route_name", "context_artifact_sha256", "expected_version", "branch_id"}
FIELDS = {**{k: v for k, v in PHASES.items() if k in LEGACY_RECONCILIATION | INVESTIGATOR_LOCAL},
          **WORKER_FIELDS, **CONVERSATION_FIELDS, **NOTIFICATION_FIELDS, "investigator_fork": FORK_FIELDS}
IDENTITIES = frozenset({"execution_id", "attempt_id", "acceptance_id", "model_id", "publication_id", "grant_id",
    "submission_id", "binding_id", "stage_id", "policy_sha256", "receipt_sha256", "expected_version", "version",
    "session_id", "session_version", "outcome_id", "compilation_id", "followup_id", "fork_id"})
SENDS = frozenset({"onesesh_dispatch", "remote_send"})
RECONCILIATION = LEGACY_RECONCILIATION | {"onesesh_collect", "onesesh_ack", "scientific_result_arrive",
    "remote_observe", "remote_poll", "remote_accept", "remote_mark_unknown"}


class _PreparationRefusal(ContractError):
    """Caller-local resolved-argument error, never a source/custody failure."""


class _ArrivalRuntime(Runtime):
    """Fixed original notification action, guarded in its actual transaction."""
    def __init__(self, queue, arguments, proof, command_id):
        super().__init__(queue.runtime.root)
        self._queue, self._arguments, self._proof = queue, dict(arguments), proof
        self._command_id = command_id

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "human_session.result_arrived.v1"
                and payload == dict(session_id=self._proof["human_session_id"], outcome_id=self._proof["outcome_id"])
                and kwargs.get("command_id") == self._command_id,
                "Only the fixed original result-arrival action is supported")
        def guarded(c):
            require(self._queue._arrival_proof(c, self._arguments) == self._proof,
                    "Scientific result custody changed before notification")
            return action(c)
        return self._queue.runtime._mutate(kind, payload, guarded, **kwargs)


def _id(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", value), "Bounded exact queue identity required")
    return value


def _configuration(value, expected_sha256):
    require_digest(expected_sha256)
    require(type(value) is dict and set(value) == {"schema", "poll_interval_seconds", "max_items",
        "allow_provider_send", "allow_modal_send"} and value["schema"] == "research-operating-queue/4"
        and digest(value) == expected_sha256, "Exact pinned queue configuration required")
    require(type(value["poll_interval_seconds"]) in {int, float}
        and .05 <= value["poll_interval_seconds"] <= 60, "Bounded queue interval required")
    require(type(value["max_items"]) is int and 1 <= value["max_items"] <= 4096, "Bounded queue capacity required")
    require(type(value["allow_provider_send"]) is bool and type(value["allow_modal_send"]) is bool,
        "Explicit provider and fixed-role send gates required")
    return json.loads(canonical_json(value))


def _plain(value):
    raw = canonical_json(value); require(0 < len(raw) <= MAX_BYTES, "Bounded complete queue document required")
    return json.loads(raw)


def _director_document(document):
    """Private material only: registration never authenticates or authorizes it."""
    from .remote_billing import FACT_FIELDS, ReviewedRemoteBillingAuthority
    value = _plain(document)
    require(type(value) is dict, "Private director document must be an object")
    if set(value) == set(ReviewedRemoteBillingAuthority.__dataclass_fields__):
        ReviewedRemoteBillingAuthority(**value)
    elif set(value) == FACT_FIELDS:
        require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["claim"] == "exact_final_attempt_charge" and type(value["actual_cost_nano_usd"]) is int
            and 0 <= value["actual_cost_nano_usd"] <= 10**15, "Exact original final bill material required")
    else:
        require(set(value) == {"schema_version", "kind", "record_id", "source_type", "statement", "references"}
            and type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["kind"] == "director_review_source_v1"
            and value["source_type"] in {"allocation", "qualification", "billing", "authentication_review"}
            and type(value["statement"]) is str and 0 < len(value["statement"].encode()) <= 256 * 1024
            and type(value["references"]) is list and len(value["references"]) <= 64,
            "Unsupported director material; no deployment/renewal selector")
        _id(value["record_id"])
        for sha in value["references"]: require_digest(sha)
    for name, item in value.items():
        if name.endswith("sha256"): require_digest(item)
    return value


def source_fingerprints():
    result = dict(FixedRoleScientificWorker.source_fingerprints())
    maps = [OneSeshAssembly.source_fingerprints(), source_map(Path(__file__).parent, (
        "research_operating_queue_v4.py", "research_cycle_driver_v1.py", "result_arrivals_v1.py",
        "human_inbox_v1.py", "human_initial_input_v1.py", "human_followups_v1.py",
        "investigator_remote_tools.py", "coordinator_composition_v1.py", "service.py",
        "source_phase.py", "contracts.py", "runtime.py"), policy=NOFOLLOW)]
    for mapping in maps:
        for name, sha in mapping.items():
            name = name if name.startswith(("src/", "deploy/")) else "src/research_lab/" + name
            require(name not in result or result[name] == sha, "Conflicting queue source closure")
            result[name] = sha
    return result


def _template(operation, arguments, after):
    require(type(operation) is str and operation in FIELDS and type(arguments) is dict and set(arguments) == FIELDS[operation],
        "Closed queue operation and exact arguments required")
    require(type(after) in {list, tuple} and len(after) <= 16 and len(set(after)) == len(after), "Bounded unique dependencies required")
    for item in after: _id(item)
    for key, value in arguments.items():
        if type(value) is dict:
            require(set(value) == {"from_item", "identity"} and value["from_item"] in after and value["identity"] in IDENTITIES,
                "Exact typed scalar result reference required")
        elif operation in NOTIFICATION_FIELDS:
            _id(value)
        elif operation in CONVERSATION_FIELDS:
            if key in {"expected_version", "expected_destination_version", "expected_mode_version", "max_output_tokens"}:
                require(type(value) is int and 0 < value <= 10**6, "Bounded integer required")
            elif key == "system":
                require(value is None or type(value) is str and len(value.encode()) <= 32768, "Bounded private system input")
            elif key.endswith("sha256") or key == "plan_digest": require_digest(value)
            else: _id(value)
        elif operation in WORKER_FIELDS:
            if key in {"expected_version", "mode_version"}:
                require(type(value) is int and 0 < value <= 100000, "Bounded scientific version required")
            elif key == "plan_digest": require_digest(value)
            else:
                _id(value)
                if key == "role": require(value in {"model", "evaluation"}, "Exact worker role required")
        elif operation == "investigator_fork":
            if key == "expected_version": require(type(value) is int and 0 < value <= 10**6, "Exact parent version")
            elif key == "context_artifact_sha256": require_digest(value)
            elif key == "branch_id" and value is None: pass
            else: _id(value)
    if not any(type(v) is dict for v in arguments.values()) and operation in PHASES: _arguments(operation, arguments)
    if not any(type(v) is dict for v in arguments.values()) and operation in WORKER_FIELDS:
        scientific_arguments(operation, arguments)
    return _plain(arguments), list(after)


class ResearchOperatingQueueV4:
    """Exact same-Runtime controller; one actual worker thread and no retries."""
    def __init_subclass__(cls, **kwargs): raise TypeError("Queue subclasses are unsupported")

    def __init__(self, runtime, *, composition, assembly, owner, scientific_worker,
                 configuration, expected_configuration_sha256, expected_driver_sha256, expected_source_sha256):
        require(type(runtime) is Runtime and type(composition) is CoordinatorComposition and composition.runtime is runtime
            and type(owner) is FixedRoleExecutionOwner and owner.runtime is runtime
            and type(scientific_worker) is FixedRoleScientificWorker and scientific_worker.runtime is runtime
            and scientific_worker._graph is composition and scientific_worker._owner is owner,
            "Exact same-runtime fixed-role queue graph required")
        require(type(assembly) is OneSeshAssembly and assembly._graph is composition, "Exact same-graph assembly required")
        with runtime._read() as c: assembly._validated(c)
        self._assembly = assembly
        self._assembly_sha = assembly._configuration_sha256
        self._assembly_sources = assembly.source_fingerprints()
        self.runtime, self._graph, self._owner, self._worker = runtime, composition, owner, scientific_worker
        self._config = _configuration(configuration, expected_configuration_sha256)
        self._config_sha = expected_configuration_sha256
        self._driver = ResearchCycleDriver(runtime, collaborators=CycleCollaborators(composition), expected_driver_sha256=expected_driver_sha256)
        self._worker_binding = canonical_json(scientific_worker.binding())
        self._condition = threading.Condition(); self._thread = None; self._active = False; self._stopped = False
        self._fatal = False; self._activated = False; self._wake = threading.Event()
        self._sources = canonical_json(expected_source_sha256)
        require(json.loads(self._sources) == source_fingerprints(), "Reviewed queue source closure differs")
        self._source = self.source_sha256()
        self._composition = digest(composition.binding())
        self._binding()

    @staticmethod
    def source_sha256(): return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    source_fingerprints = staticmethod(source_fingerprints)

    def _binding(self):
        self._driver._binding()
        _configuration(self._config, self._config_sha)
        require(type(self._worker) is FixedRoleScientificWorker and self._worker.runtime is self.runtime
            and self._worker._graph is self._graph and self._worker._owner is self._owner
            and canonical_json(self._worker.binding()) == self._worker_binding, "Scientific selector changed")
        require(type(self._assembly) is OneSeshAssembly and self._assembly._graph is self._graph
                and self._assembly._configuration_sha256 == self._assembly_sha
                and self._assembly.source_fingerprints() == self._assembly_sources, "Assembly binding changed")
        with self.runtime._read() as c: self._assembly._validated(c)
        require(self._source == self.source_sha256() and json.loads(self._sources) == source_fingerprints()
            and digest(self._graph.binding()) == self._composition
            and type(self._owner) is FixedRoleExecutionOwner and self._owner.runtime is self.runtime,
            "Original queue source or composition changed")

    def _identity(self):
        return dict(configuration_sha256=self._config_sha, queue_source_sha256=self._source,
                    source_closure_sha256=digest(json.loads(self._sources)),
                    scientific_worker_binding_sha256=digest(json.loads(self._worker_binding)),
                    composition_sha256=self._composition,
                    assembly_configuration_sha256=self._assembly_sha, assembly_sources_sha256=digest(self._assembly_sources))

    def _head(self):
        with self.runtime._read() as c: return self.runtime._head(c)

    def _document(self, c, sha): return self._driver._document(c, sha)

    def _load(self, c, item_id):
        state = self.runtime._meta(c, PREFIX + _id(item_id))
        require(type(state) is dict and set(state) == {"intent_sha256", "state", "prepared_sha256", "receipt_sha256"}
            and state["state"] in {"queued", "prepared", "consumed", "returned", "pending", "held", "rejected"}, "Known exact queue item required")
        intent = self._document(c, state["intent_sha256"])
        require(type(intent) is dict and set(intent) == {"kind", "item_id", "operation", "arguments", "after", "binding"}
            and intent["kind"] == "research-operating-item/4" and intent["item_id"] == item_id
            and intent["binding"] == self._identity(), "Original queue item binding changed")
        _template(intent["operation"], intent["arguments"], intent["after"])
        require((state["prepared_sha256"] is None) == (state["state"] in {"queued", "rejected"}), "Prepared custody differs")
        require((state["receipt_sha256"] is not None) == (state["state"] in {"returned", "pending", "held", "rejected"}), "Return custody differs")
        return state, intent

    def _receipt(self, c, state, intent):
        require(state["receipt_sha256"] is not None, "No retained queue return; never resend")
        value = self._document(c, state["receipt_sha256"])
        require(set(value) == {"kind", "intent_sha256", "prepared_sha256", "state", "result", "reason", "elapsed_seconds"}
            and value["kind"] == "research-operating-return/4" and value["intent_sha256"] == state["intent_sha256"]
            and value["prepared_sha256"] == state["prepared_sha256"] and value["state"] == state["state"], "Exact original queue return required")
        return value

    @staticmethod
    def _identities(result):
        if type(result) is not dict: return {}
        return {key: value for key, value in result.items() if key in IDENTITIES and
            (type(value) is str and 0 < len(value) <= 200 or type(value) is int and 0 <= value <= 10**9)}

    def _summary(self, c, state, intent):
        result = None if state["receipt_sha256"] is None else self._receipt(c, state, intent)["result"]
        identities = self._identities(result)
        summary = dict(item_id=intent["item_id"], operation=intent["operation"], state=state["state"], identities=identities,
            intent_sha256=state["intent_sha256"], receipt_sha256=state["receipt_sha256"],
            reconciliation_required=state["state"] in {"consumed", "held"}, dispatch_authorized=False,
            retry_authorized=False, scientific_cycle_complete=False)
        return summary

    def status(self, item_id):
        self._binding()
        with self.runtime._read() as c:
            state, intent = self._load(c, item_id)
            return dict(self._summary(c, state, intent), head=self.runtime._head(c), read_only=True)

    def receipt(self, item_id):
        self._binding()
        with self.runtime._read() as c:
            state, intent = self._load(c, item_id)
            return self._receipt(c, state, intent)

    def snapshot(self):
        with self._condition:
            counts = dict(ready=self._activated and not self.stop_requested(), admissions_stopped=self._stopped,
                          active_calls=int(self._active), fatal=self._fatal, thread_alive=bool(self._thread and self._thread.is_alive()))
        with self.runtime._read() as c:
            rows = c.execute("SELECT value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT ?", (len(PREFIX), PREFIX, self._config["max_items"] + 1)).fetchall()
            require(len(rows) <= self._config["max_items"], "Queue capacity differs")
            states = [json.loads(row[0])["state"] for row in rows]
        return dict(counts, items=len(states), states={s: states.count(s) for s in sorted(set(states))},
                    read_only=True, retry_authorized=False, scientific_cycle_complete=False)

    def stop_requested(self):
        with self._condition: return self._stopped or self._owner.stop_requested()

    def enqueue(self, item_id, operation, arguments, *, after=(), expected_head, command_id):
        self._binding(); _id(item_id); _id(command_id); require_digest(expected_head)
        arguments, after = _template(operation, arguments, after)
        require(item_id not in after, "A queue item cannot depend on itself")
        require(operation != "onesesh_dispatch" or self._config["allow_provider_send"], "Provider sends are disabled")
        require(operation not in SENDS - {"onesesh_dispatch"} or self._config["allow_modal_send"], "Modal sends are disabled")
        intent = dict(kind="research-operating-item/4", item_id=item_id, operation=operation, arguments=arguments, after=after, binding=self._identity())
        raw = canonical_json(_plain(intent)); sha = self.runtime.artifacts.put(raw)
        def action(c):
            with self._condition: require(not self.stop_requested(), "Queue admission is stopped")
            require(self.runtime._meta(c, "onesesh.command_service.command.v1:" + digest(command_id)) is None,
                    "Command identity already belongs to owner lab journal")
            require(self.runtime._meta(c, PREFIX + item_id) is None, "Queue identity already exists")
            require(c.execute("SELECT COUNT(*) FROM meta WHERE substr(key,1,?)=?", (len(PREFIX), PREFIX)).fetchone()[0] < self._config["max_items"], "Queue is full")
            # Only existing earlier items may be dependencies: cycles and forward
            # references cannot deadlock the durable queue.
            for prior in after: self._load(c, prior)
            self._driver._register(c, raw)
            state = dict(intent_sha256=sha, state="queued", prepared_sha256=None, receipt_sha256=None)
            c.execute("INSERT INTO meta VALUES(?,?)", (PREFIX + item_id, canonical_json(state).decode()))
            return self._summary(c, state, intent)
        result = self.runtime._mutate("research.operating.v4.enqueued", dict(item_id=item_id, intent_sha256=sha), action,
            expected_head=expected_head, command_id=command_id)
        self._wake.set(); return result

    def command_receipt_for(self, command):
        from .service import CommandService
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"}
            and command["type"] in {"operating_enqueue", "operating_register_document"}, "Exact operating receipt request required")
        p = command["payload"]
        if command["type"] == "operating_register_document":
            require(type(p) is dict and set(p) == {"document"} and type(p["document"]) is dict, "Exact private document required")
            value = _director_document(p["document"])
            return CommandService(self.runtime).command_receipt(command["command_id"], digest(dict(kind="research.operating.v4.document_registered",
                payload=dict(sha256=digest(value)))))
        require(type(p) is dict and set(p) == {"item_id", "operation", "arguments", "after"}, "Exact queue payload required")
        arguments, after = _template(p["operation"], p["arguments"], p["after"]); _id(p["item_id"])
        intent = dict(kind="research-operating-item/4", item_id=p["item_id"], operation=p["operation"], arguments=arguments, after=after, binding=self._identity())
        return CommandService(self.runtime).command_receipt(command["command_id"], digest(dict(kind="research.operating.v4.enqueued",
            payload=dict(item_id=p["item_id"], intent_sha256=digest(intent)))))

    def register_document(self, document, *, expected_head, command_id):
        """Explicit director write-only artifact admission, NOT a release/grant."""
        self._binding(); require(type(document) is dict, "Private JSON object required")
        require_digest(expected_head); _id(command_id)
        raw = canonical_json(_director_document(document)); sha = self.runtime.artifacts.put(raw)
        def action(c):
            require(not self.stop_requested(), "Queue admission stopped")
            require(self.runtime._meta(c, "onesesh.command_service.command.v1:" + digest(command_id)) is None,
                    "Command identity already belongs to owner lab journal")
            self._driver._register(c, raw)
            return dict(sha256=sha, size_bytes=len(raw), visibility="private_continuation", authority_installed=False, dispatch_authorized=False)
        return self.runtime._mutate("research.operating.v4.document_registered", dict(sha256=sha), action,
            expected_head=expected_head, command_id=command_id)

    def _resolve(self, c, state, intent):
        dependencies = {}
        for item in intent["after"]:
            prior, original = self._load(c, item)
            if prior["state"] != "returned": return None
            dependencies[item] = self._identities(self._receipt(c, prior, original)["result"])
        args = {}
        for key, value in intent["arguments"].items():
            if type(value) is dict:
                values = dependencies[value["from_item"]]
                if value["identity"] not in values:
                    raise _PreparationRefusal("Original return does not supply typed identity")
                args[key] = values[value["identity"]]
            else: args[key] = value
        try:
            if intent["operation"] in PHASES: _arguments(intent["operation"], args)
            else: _template(intent["operation"], args, ())
        except ContractError:
            raise _PreparationRefusal("Resolved argument values are invalid") from None
        if intent["operation"] in INVESTIGATOR_LOCAL:
            self._local_actor(c, intent["operation"], args)
        if intent["operation"] in NOTIFICATION_FIELDS:
            self._arrival_proof(c, args)
        return dict(kind="research-operating-prepared/4", intent_sha256=state["intent_sha256"], arguments=args,
                    dependencies={key: self._load(c, key)[0]["receipt_sha256"] for key in dependencies})

    def _prepare(self, item_id):
        with self.runtime._read() as c:
            state, intent = self._load(c, item_id)
            if state["state"] != "queued": return state["state"]
            if self.runtime._meta(c, "paused") and intent["operation"] not in RECONCILIATION: return "paused"
            refusal = False
            try: value = self._resolve(c, state, intent)
            except _PreparationRefusal: value = None; refusal = True
            head = self.runtime._head(c)
        if refusal:
            self._reject_preparation(item_id, state, intent, head)
            return "rejected"
        if value is None: return "blocked"
        raw = canonical_json(value); sha = self.runtime.artifacts.put(raw)
        def action(c):
            current, original = self._load(c, item_id)
            require(current == state and original == intent and self._resolve(c, current, original) == value, "Preparation changed")
            self._driver._register(c, raw); current.update(state="prepared", prepared_sha256=sha)
            c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(current).decode(), PREFIX + item_id))
            return self._summary(c, current, original)
        self.runtime._mutate("research.operating.v4.prepared", dict(item_id=item_id, prepared_sha256=sha), action, expected_head=head)
        return "prepared"

    def _reject_preparation(self, item_id, state, intent, head):
        value = dict(kind="research-operating-return/4", intent_sha256=state["intent_sha256"], prepared_sha256=None,
            state="rejected", result=None, reason="invalid_resolved_arguments_no_invocation", elapsed_seconds=0)
        raw = canonical_json(value); sha = self.runtime.artifacts.put(raw)
        def action(c):
            current, original = self._load(c, item_id)
            require(current == state and original == intent and current["state"] == "queued", "Preparation refusal changed")
            try: self._resolve(c, current, original)
            except _PreparationRefusal: pass
            else: raise ContractError("Preparation refusal is no longer current")
            self._driver._register(c, raw); current.update(state="rejected", receipt_sha256=sha)
            c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(current).decode(), PREFIX + item_id))
            return self._summary(c, current, original)
        return self.runtime._mutate("research.operating.v4.preparation_rejected", dict(item_id=item_id, receipt_sha256=sha),
            action, expected_head=head, command_id="queue-v4-reject:" + state["intent_sha256"])

    def _finish(self, item_id, state, intent, result, reason, elapsed):
        disposition = "held" if reason is not None or (type(result) is dict and (result.get("status") in {"uncertain", "unknown", "already_claimed"} or result.get("state") == "unknown"
            or result.get("reconciliation_required") is True or result.get("needs_reconciliation") is True)) else (
            "pending" if type(result) is dict and result.get("status") == "pending" else "returned")
        value = dict(kind="research-operating-return/4", intent_sha256=state["intent_sha256"], prepared_sha256=state["prepared_sha256"],
            state=disposition, result=result, reason=reason, elapsed_seconds=elapsed)
        raw = canonical_json(_plain(value)); sha = self.runtime.artifacts.put(raw)
        def action(c):
            current, original = self._load(c, item_id)
            require(current == state and original == intent and current["state"] == "consumed", "Exact consumed queue item required")
            self._driver._register(c, raw); current.update(state=disposition, receipt_sha256=sha)
            c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(current).decode(), PREFIX + item_id))
            return self._summary(c, current, original)
        return self.runtime._mutate("research.operating.v4.returned", dict(item_id=item_id, receipt_sha256=sha), action,
            command_id="queue-v4-return:" + state["intent_sha256"])

    def _owned_item(self, c, item_id, destination=None):
        item = HumanInbox(self.runtime)._load(c, item_id)
        require(item["source"]["session_id"] == self._assembly.configuration()["human_session_id"],
                "Input belongs to another human session")
        if destination is None:
            source = self.runtime._meta(c, INTENT + item_id) or self.runtime._meta(c, OCCURRENCE + item_id)
            require(source is not None, "Input has no retained destination")
            destination = source["destination_id"]
        self._assembly._purpose(destination)
        return destination

    def _local_actor(self, c, operation, args):
        """Check immutable human/purpose custody again inside queue consumption.

        Original tools still enforce their exact pending-call, version, scope,
        publication and branch joins. These routes cannot claim scientific work
        or send a provider request. Discussion retains its read/notebook scope;
        proposal compilation and model/result grants belong to owned workers.
        """
        config = self._assembly._validated(c)
        session = args["session_id"]
        if session not in [config["discussion_session_id"], *config["worker_session_ids"]]:
            raise _PreparationRefusal("Investigator does not belong to this human assembly")
        purpose = self._assembly._purpose(session)
        if purpose != "worker" and operation not in TOOL_CONTINUATION:
            raise _PreparationRefusal("Scientific local operation requires an owned worker")
        state, _ = self._graph.investigators._load(c, session)
        if purpose == "worker":
            require(type(state["branch_id"]) is str, "Worker requires its retained investigation branch")
            self.runtime._row(c, "branches", state["branch_id"])
        return config, state

    def _arrival_proof(self, c, args):
        """No caller-selected human/outcome; derive from a current owned grant."""
        require(self._source == self.source_sha256(), "Queue source changed")
        config, state = self._local_actor(c, "scientific_result_arrive", args)
        store = self._graph.investigators
        selected = store._meta(c, GRANT + args["grant_id"])
        if selected is None:
            raise _PreparationRefusal("Unknown scientific result grant selection")
        if (type(selected) is dict and type(selected.get("session_id")) is str
                and selected["session_id"] != state["session_id"]):
            raise _PreparationRefusal("Scientific result grant belongs to another investigator")
        # Do not turn malformed owned records or failed catalog/source checks
        # into caller-local refusals. Original integrity checks remain decisive.
        grant, view = store._grant(c, state, store._scope(c, state), args["grant_id"])
        identity = view["identity"]
        if grant["schema_version"] != 1 or identity["branch_id"] != state["branch_id"]:
            raise _PreparationRefusal("Notification requires this worker's own same-branch publication")
        outcome, run, branch = ResultArrivalStore(self.runtime)._source(c, identity["outcome_id"])
        if run["investigator_id"] != state["session_id"]:
            raise _PreparationRefusal("Scientific result was produced by another investigator")
        require(run["id"] == identity["execution_id"] and outcome["attempt_id"] == identity["attempt_id"]
                and branch == identity["branch_id"]
                and outcome["status"] == "completed" and bool(outcome["accepted"])
                and not outcome["anomaly"] and run["accepted_result_id"] == outcome["id"]
                and not run["needs_reconciliation"],
                "Publication must retain its owned accepted uncontested outcome")
        return dict(human_session_id=config["human_session_id"], session_id=state["session_id"],
                    grant_id=grant["grant_id"], grant_sha256=digest(grant), **identity)

    def _invoke(self, item_id, intent, prepared):
        operation, args = intent["operation"], dict(prepared["arguments"])
        command = "queue-v4-api-" + digest(item_id)
        kw = dict(expected_head=self._head(), command_id=command)
        if operation == "scientific_result_arrive":
            with self.runtime._read() as c:
                proof = self._arrival_proof(c, args)
            arrival = ResultArrivalStore(_ArrivalRuntime(self, args, proof, command)).arrive(
                proof["human_session_id"], proof["outcome_id"], **kw)
            return dict(arrival=arrival, publication=proof, dispatch_authorized=False,
                        complete_output_delivery="not_established_by_notification",
                        scientific_agreement="not_asserted")
        if operation in CONVERSATION_FIELDS:
            a = self._assembly
            if operation == "discussion_prepare": return a.prepare_discussion(**args, **kw)
            if operation == "worker_prepare": return a.prepare_worker(**args, **kw)
            if operation == "onesesh_dispatch": return a.dispatch(**args, allow_send=self._config["allow_provider_send"])
            if operation == "onesesh_collect": return a.collect(**args)
            with self.runtime._read() as c:
                if operation == "onesesh_bind":
                    binding = self.runtime._meta(c, EXECUTION_PREFIX + args["execution_id"])
                    require(binding is not None, "Known execution required")
                    destination = self._owned_item(c, args["item_id"])
                    require(binding["session_id"] == destination, "Input/execution destination differs")
                elif operation == "onesesh_append":
                    self._owned_item(c, args["item_id"], args["destination_id"])
                else: self._owned_item(c, args["item_id"])
            method = {"onesesh_bind": a._conversation.bind, "onesesh_append": a._conversation.append,
                      "onesesh_ack": a._conversation.acknowledge}[operation]
            return method(**args, **kw)
        require(operation in LEGACY_RECONCILIATION | INVESTIGATOR_LOCAL or operation in WORKER_FIELDS,
                "Only explicit conversation/scientific/reconciliation operations are supported")
        if operation in INVESTIGATOR_LOCAL:
            with self.runtime._read() as c:
                self._local_actor(c, operation, args)
        if operation == "investigator_fork":
            # The original remote investigator validates settled provider/tool/
            # model/result lineage and full inherited output exposure. No child
            # is silently enrolled in this immutable assembly or finite root.
            return self._graph.investigators.fork(**args, **kw)
        if operation in {"proposal_compile", "grant_model", "grant_result"}:
            # Like QueueV1, retain the original closed collaborator router but
            # use an ID accepted by investigator/director grammars. The frozen
            # phase driver generates cycle-api: IDs, which these APIs reject.
            # This queue has already durably consumed this exact invocation.
            return self._driver._api.invoke(operation, args, expected_head=self._head(),
                command_id=command, allow_provider_send=False)
        if operation == "provider_collect":
            # Compatibility spelling, never a way around configured owner/purpose.
            return self._assembly.collect(**args)
        if operation in WORKER_FIELDS:
            return self._worker.invoke(operation, args, command)
        cycle = "operating-queue-v4"
        self._driver.prepare_phase(cycle, item_id, operation, args, expected_head=self._head(), command_id=command + ":phase")
        phase = self._driver.execute_phase(cycle, item_id, expected_head=self._head(), allow_provider_send=False)
        receipt = self._driver.receipt(cycle, item_id)
        if phase["state"] != "returned": return dict(status="unknown", phase=phase, result=receipt["result"])
        return receipt["result"]

    def advance_once(self):
        """One bounded scan/call, private operator/test API. Never called by HTTP."""
        self._binding()
        with self._condition:
            require(not self.stop_requested() and not self._active, "Queue stopped or another invocation is active")
            self._active = True
        try:
            with self.runtime._read() as c:
                rows = c.execute("SELECT key FROM meta WHERE substr(key,1,?)=? ORDER BY rowid LIMIT ?", (len(PREFIX), PREFIX, self._config["max_items"])).fetchall()
            for row in rows:
                item_id = row[0][len(PREFIX):]
                try: ready = self._prepare(item_id)
                except Conflict: return None  # No consumption committed.
                if ready != "prepared": continue
                fresh = False
                def consume(c):
                    nonlocal fresh
                    state, intent = self._load(c, item_id)
                    require(state["state"] == "prepared", "Queue item already consumed")
                    require(self._document(c, state["prepared_sha256"]) == self._resolve(c, state, intent),
                        "Prepared arguments or predecessor custody changed")
                    require(not self.runtime._meta(c, "paused") or intent["operation"] in RECONCILIATION, "Paused: no new work")
                    require(not self.stop_requested(), "Queue admission stopped")
                    state["state"] = "consumed"
                    c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(state).decode(), PREFIX + item_id))
                    fresh = True
                    return self._summary(c, state, intent)
                try: self.runtime._mutate("research.operating.v4.consumed", dict(item_id=item_id), consume,
                    expected_head=self._head(), command_id="queue-v4-consume:" + digest(item_id))
                except Conflict: return None
                if not fresh: return self.status(item_id)
                with self.runtime._read() as c:
                    state, intent = self._load(c, item_id); prepared = self._document(c, state["prepared_sha256"])
                started = time.monotonic()
                try:
                    require(not self.stop_requested(), "Stop after consumption; no call")
                    # FixedRoleExecutionOwner owns its actual ticket/lease.
                    result = _plain(self._invoke(item_id, intent, prepared))
                    require(type(result) is dict, "Complete original object return required")
                except BaseException as primary:
                    try: retained = self._finish(item_id, state, intent, None, "invocation_failed_or_interrupted", time.monotonic() - started)
                    except BaseException as cleanup:
                        if not isinstance(primary, Exception): raise primary
                        if not isinstance(cleanup, Exception): raise
                        raise ContractError("Consumed queue return unavailable; do not resend") from None
                    if not isinstance(primary, Exception): raise
                    return retained
                return self._finish(item_id, state, intent, result, None, time.monotonic() - started)
            return None
        finally:
            with self._condition: self._active = False; self._condition.notify_all()

    def activate(self):
        # Never acquire the Runtime lock while holding the lifecycle condition:
        # enqueue's writer action legitimately checks that same condition.
        self._binding()
        with self._condition:
            require(not self._activated and not self.stop_requested(), "One queue activation required")
            self._activated = True
            self._thread = threading.Thread(target=self._run, name="research-operating-queue", daemon=False)
            try: self._thread.start()
            except BaseException:
                self._stopped = True; self._wake.set(); raise

    _activate = activate

    def _run(self):
        try:
            while not self.stop_requested():
                result = self.advance_once()
                if result is None:
                    self._wake.wait(self._config["poll_interval_seconds"]); self._wake.clear()
        except BaseException:
            # Do not expose private exception text or restart an effect thread.
            with self._condition: self._fatal = True
            self.request_stop()
        finally:
            with self._condition: self._condition.notify_all()

    def request_stop(self):
        with self._condition: self._stopped = True; self._condition.notify_all()
        self._wake.set()
        # An already admitted worker may need original driver APIs before it
        # finishes. Only close driver admission after that actual call exits.

    def drain(self, *, timeout_seconds):
        require(type(timeout_seconds) in {int, float} and 0 < timeout_seconds <= 60, "Bounded queue drain required")
        self.request_stop(); deadline = time.monotonic() + timeout_seconds
        thread = self._thread
        if thread is not None:
            require(thread is not threading.current_thread(), "Queue cannot drain itself")
            thread.join(max(0, deadline - time.monotonic()))
            require(not thread.is_alive(), "Queue thread remains live; retain client/callback custody")
        with self._condition:
            while self._active:
                remaining = deadline - time.monotonic(); require(remaining > 0, "Admitted queue call remains live")
                self._condition.wait(remaining)
        self._driver.request_stop()
        receipt = self._driver.drain(max(0, deadline - time.monotonic()))
        require(receipt["driver_calls_drained"] is True and receipt["active_calls"] == 0, "Actual driver calls remain live")
        return receipt

