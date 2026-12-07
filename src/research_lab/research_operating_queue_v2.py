"""Versioned copy of the v1 durable kernel with closed 1sesh routing.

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
from contextlib import nullcontext
from .onesesh_assembly_v1 import OneSeshAssembly
from .human_inbox_v1 import HumanInbox
from .human_initial_input_v1 import OWNER, INTENT
from .human_followups_v1 import OCCURRENCE
from .provider_execution import EXECUTION_PREFIX
from .runtime import Runtime
from .coordinator_composition_v1 import CoordinatorComposition
from .modal_coordinator_lifecycle_v3 import ModalCoordinatorLifecycleV3
from .modal_serial_renewal_v1 import ModalSerialRenewal
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects
from .remote_evaluation_followup_v1 import RemoteEvaluationFollowup
from .remote_tls_transport import FixedTLSWorkerClient
from .research_cycle_driver_v1 import ResearchCycleDriver, CycleCollaborators, FIELDS as PHASES, PAUSE_SAFE, _arguments
from .research_operating_worker_v1 import OperatingWorker, FIELDS as WORKER_FIELDS

PREFIX = "research.operating.item.v2:"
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
LEGACY_RECONCILIATION = frozenset({"provider_collect", "remote_observe", "remote_accept", "checkpoint_adopt", "evaluation_adopt",
    "remote_bill_record", "remote_settle", "provider_bill_record", "provider_settle", "full_result_delivery",
    "remote_poll", "bootstrap_readback", "bootstrap_finalize", "renewal_readback", "renewal_finalize"})
FIELDS = {**{k: v for k, v in PHASES.items() if k in LEGACY_RECONCILIATION},
          **{k: v for k, v in WORKER_FIELDS.items() if k in LEGACY_RECONCILIATION}, **CONVERSATION_FIELDS}
IDENTITIES = frozenset({"execution_id", "attempt_id", "acceptance_id", "model_id", "publication_id", "grant_id",
    "submission_id", "renewal_id", "policy_sha256", "receipt_sha256", "expected_version", "version",
    "session_id", "session_version", "outcome_id"})
SENDS = frozenset({"onesesh_dispatch"})
RECONCILIATION = LEGACY_RECONCILIATION | {"onesesh_collect", "onesesh_ack"}
SDK_OPERATIONS = frozenset({"remote_observe", "remote_poll", "bootstrap_readback", "bootstrap_finalize",
                             "renewal_readback", "renewal_finalize"})


class _PreparationRefusal(ContractError):
    """Caller-local resolved-argument error, never a source/custody failure."""


def _id(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", value), "Bounded exact queue identity required")
    return value


def _configuration(value, expected_sha256):
    require_digest(expected_sha256)
    require(type(value) is dict and set(value) == {"schema", "poll_interval_seconds", "max_items", "allow_provider_send",
        "allow_modal_send", "worker_id", "lease_seconds", "binding_lifetime_seconds", "endpoint"}
        and value["schema"] == "research-operating-queue/2" and digest(value) == expected_sha256, "Exact pinned queue configuration required")
    require(type(value["poll_interval_seconds"]) in {int, float} and .05 <= value["poll_interval_seconds"] <= 60,
        "Bounded queue polling interval required")
    require(type(value["max_items"]) is int and 1 <= value["max_items"] <= 4096, "Bounded queue capacity required")
    require(type(value["allow_provider_send"]) is bool and value["allow_modal_send"] is False,
        "Modal claims/deployments disabled until mode-qualified; explicit provider gate required")
    _id(value["worker_id"])
    require(type(value["lease_seconds"]) is int and 60 <= value["lease_seconds"] <= 3600
        and type(value["binding_lifetime_seconds"]) is int and 1 <= value["binding_lifetime_seconds"] <= value["lease_seconds"],
        "Bounded explicit claim/binding lifetimes required")
    endpoint = value["endpoint"]
    require(type(endpoint) is dict and set(endpoint) == {"host", "port", "ca_pem", "ca_sha256", "timeout_seconds"}
        and type(endpoint["ca_pem"]) is str, "Exact private TLS endpoint required")
    FixedTLSWorkerClient(host=endpoint["host"], port=endpoint["port"], ca_pem=endpoint["ca_pem"].encode(),
        expected_ca_sha256=endpoint["ca_sha256"], timeout_seconds=endpoint["timeout_seconds"],
        binding_id="radm_" + "0" * 64, token="0" * 64, remote_job_id="configuration", remote_invocation_id="configuration")
    return json.loads(canonical_json(value))


def _plain(value):
    raw = canonical_json(value); require(0 < len(raw) <= MAX_BYTES, "Bounded complete queue document required")
    return json.loads(raw)


def _review_target(target, *, renewal=False):
    """Closed nonsecret projection, including every nested object boundary."""
    from .modal_renewal_readback_v1 import validate_expected
    fields = ({"renewal_id", "intent_sha256", "readback_sha256", "readback_facts_sha256", "deployment", "expected"}
              if renewal else {"kind", "submission_id", "deployment", "expected"})
    require(type(target) is dict and set(target) == fields, "Exact deployment review target required")
    binding = target["deployment"]
    require(type(binding) is dict and set(binding) == {"schema_version", "execution_id", "attempt_id", "spec_id",
        "release_id", "release_sha256", "target_sha256"} and type(binding["schema_version"]) is int
        and binding["schema_version"] == 1, "Exact public deployment binding required")
    for key in ("execution_id", "attempt_id", "spec_id", "release_id"): _id(binding[key])
    for key in ("release_sha256", "target_sha256"): require_digest(binding[key])
    projected = {"deployment": dict(binding), "expected": validate_expected(target["expected"])}
    if renewal:
        _id(target["renewal_id"])
        for key in ("intent_sha256", "readback_sha256", "readback_facts_sha256"): require_digest(target[key])
        projected.update({k: target[k] for k in fields - {"deployment", "expected"}})
    else:
        require(target["kind"] == "initial_phase_b_bootstrap/v1", "Exact bootstrap review target required")
        projected.update(kind=target["kind"], submission_id=_id(target["submission_id"]))
    return projected


def _director_document(document):
    """Finite write-only director material; parsing is not authentication/proof."""
    from .modal_deployment_effects import DECLARATION_KEYS, CONFIG_KEYS
    from .modal_serial_renewal_v1 import AUTH_FIELDS
    from .modal_renewal_readback_v1 import ReviewedRenewalEvidence
    require(type(document) is dict, "Exact director document required")
    value = _plain(document); keys = set(value); kind = value.get("kind")
    if keys == DECLARATION_KEYS:
        require(value["phase"] in {"A", "B"} and type(value["config"]) is dict and set(value["config"]) == CONFIG_KEYS,
                "Exact original deployment declaration required")
    elif keys == AUTH_FIELDS:
        require(value["role"] in {"model", "evaluation"}, "Exact renewal role required")
    elif keys == set(ReviewedRenewalEvidence.__dataclass_fields__):
        ReviewedRenewalEvidence(**value)
    elif keys == {"session_id", "route_name", "question", "release_id", "capabilities", "branch_id", "evidence", "allowance"}:
        _id(value["session_id"]); require(type(value["capabilities"]) is dict, "Original session scope required")
    else:
        shapes = {
            "trusted_root_modal_deployment_permission_v1": {"schema_version", "kind", "declaration_sha256", "evidence_sha256"},
            "trusted_root_modal_image_qualification_v1": {"schema_version", "kind", "account_scope_sha256", "modal_image_id", "oci_image", "evidence_sha256"},
            "trusted_root_modal_phase_a_qualification_v1": {"schema_version", "kind", "account_scope_sha256", "environment_name", "app_name", "app_id", "function_id", "modal_image_id", "evidence_sha256", "execution_id", "attempt_id", "outcome_id", "manifest_sha256", "phase_a_release_sha256"},
            "privileged_reviewed_previous_deployment_v1": {"schema_version", "kind", "execution_id", "manifest_sha256", "actual_cost_nano_usd", "source_record_sha256", "authentication_review_sha256"},
            "director_review_source_v1": {"schema_version", "kind", "record_id", "source_type", "statement", "references"},
        }
        if kind in shapes:
            require(keys == shapes[kind] and type(value["schema_version"]) is int and value["schema_version"] == 1,
                    "Exact director source envelope required")
            if kind == "director_review_source_v1":
                _id(value["record_id"])
                require(value["source_type"] in {"allocation", "qualification", "billing", "authentication_review"}
                    and type(value["statement"]) is str and 0 < len(value["statement"].encode()) <= 256 * 1024
                    and type(value["references"]) is list and len(value["references"]) <= 64, "Bounded explicit director source required")
                for sha in value["references"]: require_digest(sha)
        else:
            common = {"schema_version", "authority_id", "identity", "claim", "source_sha256", "authentication_review_sha256"}
            expected = common | ({"actual_cost_nano_usd"} if value.get("claim") == "exact_final_deployment_charge" else set())
            require(keys == expected and type(value["schema_version"]) is int and value["schema_version"] == 1
                and value["claim"] in {"exact_current_phase_b_enrollment", "exact_final_deployment_charge"}
                and type(value["identity"]) is dict, "Unsupported director document schema")
    for key, item in value.items():
        if key.endswith("sha256") and item is not None and not (key == "source_sha256" and type(item) is dict):
            require_digest(item)
    if "actual_cost_nano_usd" in value:
        require(type(value["actual_cost_nano_usd"]) is int and 0 <= value["actual_cost_nano_usd"] <= 10**15,
                "Exact known final charge required")
    if "identity" in value:
        _review_target(value["identity"], renewal="renewal_id" in value["identity"])
    return value


def _template(operation, arguments, after):
    require(type(operation) is str and operation in FIELDS and type(arguments) is dict and set(arguments) == FIELDS[operation],
        "Closed queue operation and exact arguments required")
    require(type(after) in {list, tuple} and len(after) <= 16 and len(set(after)) == len(after), "Bounded unique dependencies required")
    for item in after: _id(item)
    for key, value in arguments.items():
        if type(value) is dict:
            require(set(value) == {"from_item", "identity"} and value["from_item"] in after and value["identity"] in IDENTITIES,
                "Exact typed scalar result reference required")
        elif operation in CONVERSATION_FIELDS:
            if key in {"expected_version", "expected_destination_version", "expected_mode_version", "max_output_tokens"}:
                require(type(value) is int and 0 < value <= 10**6, "Bounded integer required")
            elif key == "system":
                require(value is None or type(value) is str and len(value.encode()) <= 32768, "Bounded private system input")
            elif key.endswith("sha256") or key == "plan_digest": require_digest(value)
            else: _id(value)
        elif operation in WORKER_FIELDS:
            require(type(value) is str and 0 < len(value) <= 200, "Explicit worker identity required")
            if key.endswith("sha256"): require_digest(value)
            if key == "role": require(value in {"model", "evaluation"}, "Exact worker role required")
        elif operation == "investigator_start": require_digest(value)
        elif operation == "tool_batch":
            if key == "session_id": _id(value)
            else: require(type(value) is int and 1 <= value <= 10**6, "Exact tool batch version required")
    if not any(type(v) is dict for v in arguments.values()) and operation in PHASES: _arguments(operation, arguments)
    return _plain(arguments), list(after)


class ResearchOperatingQueueV2:
    """Exact same-Runtime controller; one actual worker thread and no retries."""
    def __init_subclass__(cls, **kwargs): raise TypeError("Queue subclasses are unsupported")

    def __init__(self, runtime, *, composition, assembly, owner, followups, renewals, deployment_effects,
                 configuration, expected_configuration_sha256, expected_driver_sha256):
        require(type(runtime) is Runtime and type(composition) is CoordinatorComposition and composition.runtime is runtime
            and type(owner) is ModalCoordinatorLifecycleV3 and owner._runtime is runtime
            and type(followups) is RemoteEvaluationFollowup and followups.runtime is runtime
            and followups.investigators is composition.investigators and followups.models is composition.models
            and followups.evaluations is composition.evaluations
            and type(renewals) is ModalSerialRenewal and renewals.runtime is runtime and renewals.followups is followups
            and renewals.models is composition.models and renewals.evaluations is composition.evaluations
            and type(deployment_effects) is InstalledModalDeploymentEffects and deployment_effects.runtime is runtime
            and renewals.effects is deployment_effects and owner._journal is renewals, "Exact same-owner queue graph required")
        require(type(assembly) is OneSeshAssembly and assembly._graph is composition, "Exact same-graph assembly required")
        with runtime._read() as c: assembly._validated(c)
        self._assembly = assembly
        self._assembly_sha = assembly._configuration_sha256
        self._assembly_sources = assembly.source_fingerprints()
        self.runtime, self._graph, self._owner = runtime, composition, owner
        self._config = _configuration(configuration, expected_configuration_sha256)
        self._config_sha = expected_configuration_sha256
        self._driver = ResearchCycleDriver(runtime, collaborators=CycleCollaborators(composition), expected_driver_sha256=expected_driver_sha256)
        self._worker = OperatingWorker(composition, owner, followups, renewals, deployment_effects, self._config)
        self._condition = threading.Condition(); self._thread = None; self._active = False; self._stopped = False
        self._fatal = False; self._activated = False; self._wake = threading.Event()
        self._source = self.source_sha256(); self._worker_source = hashlib.sha256(Path(__file__).with_name("research_operating_worker_v1.py").read_bytes()).hexdigest()
        self._composition = digest(composition.binding())

    @staticmethod
    def source_sha256(): return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    def _binding(self):
        self._driver._binding()
        require(type(self._assembly) is OneSeshAssembly and self._assembly._graph is self._graph
                and self._assembly._configuration_sha256 == self._assembly_sha
                and self._assembly.source_fingerprints() == self._assembly_sources, "Assembly binding changed")
        with self.runtime._read() as c: self._assembly._validated(c)
        require(self._source == self.source_sha256() and self._worker_source == hashlib.sha256(
            Path(__file__).with_name("research_operating_worker_v1.py").read_bytes()).hexdigest()
            and digest(self._graph.binding()) == self._composition and self._owner._runtime is self.runtime,
            "Original queue source or composition changed")

    def _identity(self):
        return dict(configuration_sha256=self._config_sha, queue_source_sha256=self._source,
                    worker_source_sha256=self._worker_source, composition_sha256=self._composition,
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
            and intent["kind"] == "research-operating-item/2" and intent["item_id"] == item_id
            and intent["binding"] == self._identity(), "Original queue item binding changed")
        _template(intent["operation"], intent["arguments"], intent["after"])
        require((state["prepared_sha256"] is None) == (state["state"] in {"queued", "rejected"}), "Prepared custody differs")
        require((state["receipt_sha256"] is not None) == (state["state"] in {"returned", "pending", "held", "rejected"}), "Return custody differs")
        return state, intent

    def _receipt(self, c, state, intent):
        require(state["receipt_sha256"] is not None, "No retained queue return; never resend")
        value = self._document(c, state["receipt_sha256"])
        require(set(value) == {"kind", "intent_sha256", "prepared_sha256", "state", "result", "reason", "elapsed_seconds"}
            and value["kind"] == "research-operating-return/2" and value["intent_sha256"] == state["intent_sha256"]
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
        # Fixed non-secret target needed to author exact reviewed evidence. No
        # raw SDK response, enrollment contents, token or model bytes are exposed.
        if intent["operation"] in {"bootstrap_readback", "renewal_readback"} and state["state"] == "returned" and type(result) is dict:
            summary["review_target"] = _review_target(result["identity"], renewal=intent["operation"] == "renewal_readback")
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
        with self._condition: return self._stopped or self._owner.stop_event.is_set()

    def enqueue(self, item_id, operation, arguments, *, after=(), expected_head, command_id):
        self._binding(); _id(item_id); _id(command_id); require_digest(expected_head)
        arguments, after = _template(operation, arguments, after)
        require(item_id not in after, "A queue item cannot depend on itself")
        require(operation != "onesesh_dispatch" or self._config["allow_provider_send"], "Provider sends are disabled")
        require(operation not in SENDS - {"onesesh_dispatch"} or self._config["allow_modal_send"], "Modal sends are disabled")
        intent = dict(kind="research-operating-item/2", item_id=item_id, operation=operation, arguments=arguments, after=after, binding=self._identity())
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
        result = self.runtime._mutate("research.operating.v2.enqueued", dict(item_id=item_id, intent_sha256=sha), action,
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
            return CommandService(self.runtime).command_receipt(command["command_id"], digest(dict(kind="research.operating.v2.document_registered",
                payload=dict(sha256=digest(value)))))
        require(type(p) is dict and set(p) == {"item_id", "operation", "arguments", "after"}, "Exact queue payload required")
        arguments, after = _template(p["operation"], p["arguments"], p["after"]); _id(p["item_id"])
        intent = dict(kind="research-operating-item/2", item_id=p["item_id"], operation=p["operation"], arguments=arguments, after=after, binding=self._identity())
        return CommandService(self.runtime).command_receipt(command["command_id"], digest(dict(kind="research.operating.v2.enqueued",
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
        return self.runtime._mutate("research.operating.v2.document_registered", dict(sha256=sha), action,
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
        return dict(kind="research-operating-prepared/2", intent_sha256=state["intent_sha256"], arguments=args,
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
        self.runtime._mutate("research.operating.v2.prepared", dict(item_id=item_id, prepared_sha256=sha), action, expected_head=head)
        return "prepared"

    def _reject_preparation(self, item_id, state, intent, head):
        value = dict(kind="research-operating-return/2", intent_sha256=state["intent_sha256"], prepared_sha256=None,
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
        return self.runtime._mutate("research.operating.v2.preparation_rejected", dict(item_id=item_id, receipt_sha256=sha),
            action, expected_head=head, command_id="queue-v2-reject:" + state["intent_sha256"])

    def _finish(self, item_id, state, intent, result, reason, elapsed):
        disposition = "held" if reason is not None or (type(result) is dict and (result.get("status") in {"uncertain", "unknown", "already_claimed"}
            or result.get("reconciliation_required") is True or result.get("needs_reconciliation") is True)) else (
            "pending" if type(result) is dict and result.get("status") == "pending" else "returned")
        value = dict(kind="research-operating-return/2", intent_sha256=state["intent_sha256"], prepared_sha256=state["prepared_sha256"],
            state=disposition, result=result, reason=reason, elapsed_seconds=elapsed)
        raw = canonical_json(_plain(value)); sha = self.runtime.artifacts.put(raw)
        def action(c):
            current, original = self._load(c, item_id)
            require(current == state and original == intent and current["state"] == "consumed", "Exact consumed queue item required")
            self._driver._register(c, raw); current.update(state=disposition, receipt_sha256=sha)
            c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(current).decode(), PREFIX + item_id))
            return self._summary(c, current, original)
        return self.runtime._mutate("research.operating.v2.returned", dict(item_id=item_id, receipt_sha256=sha), action,
            command_id="queue-v2-return:" + state["intent_sha256"])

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

    def _invoke(self, item_id, intent, prepared):
        operation, args = intent["operation"], dict(prepared["arguments"])
        command = "queue-v2-api-" + digest(item_id)
        kw = dict(expected_head=self._head(), command_id=command)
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
        require(operation in LEGACY_RECONCILIATION, "New scientific claims remain unqualified")
        if operation == "provider_collect":
            # Compatibility spelling, never a way around configured owner/purpose.
            return self._assembly.collect(**args)
        if operation in WORKER_FIELDS: return self._worker.invoke(operation, args, command)
        cycle = "operating-queue-v2"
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
                try: self.runtime._mutate("research.operating.v2.consumed", dict(item_id=item_id), consume,
                    expected_head=self._head(), command_id="queue-v2-consume:" + digest(item_id))
                except Conflict: return None
                if not fresh: return self.status(item_id)
                with self.runtime._read() as c:
                    state, intent = self._load(c, item_id); prepared = self._document(c, state["prepared_sha256"])
                started = time.monotonic()
                try:
                    require(not self.stop_requested(), "Stop after consumption; no call")
                    scope = self._owner.client_user() if intent["operation"] in SDK_OPERATIONS else nullcontext()
                    with scope: result = _plain(self._invoke(item_id, intent, prepared))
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

