"""Explicit v2 typed investigator tools; no implicit grants, sends or migration.

The storage envelope remains the reviewed v1 shape. An immutable v2 capability
record and an expanded release fingerprint fence the different interface.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path

from .contracts import ContractError, canonical_json, digest, require, require_digest, specification_id
from .conversation import Conversation
from .investigators import InvestigatorStore, _conversation, _identifier, _plain
from .provider_execution import ProviderExecutor
from .providers import ROUTES
from .runtime import Runtime

SCOPE = "investigator.v2.scope:"
RECEIPT = "investigator.v2.receipt:"
RECORD_OWNER = "investigator.v2.record:"
TOOLS = frozenset({"evidence_lookup", "model_describe", "notebook_read", "notebook_append",
                   "training_propose", "run_status", "run_result", "experiment_result"})
MAX_RESULT_BYTES = 256 * 1024


def _fields(value, required, optional=()):
    require(type(value) is dict and set(required) <= set(value) <= set(required) | set(optional),
            "Unexpected typed tool fields")


def _text(value, limit=8192):
    require(isinstance(value, str) and bool(value.strip()) and len(value.encode()) <= limit,
            "Bounded nonempty text required")
    return value


def _identity(session_id, version, call_id):
    return dict(session_id=session_id, batch_version=version, call_id=call_id)


class _CommandRuntime(Runtime):
    """Compose a notebook command and its typed receipt in one writer transaction."""
    def __init__(self, runtime, identity, validate, retain):
        super().__init__(runtime.root)
        self._coordinator = runtime
        self.identity, self.validate, self.retain = identity, validate, retain

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "record.published", "Typed command runtime only publishes a scoped notebook record")
        def guarded(connection):
            self.validate(connection)
            return self.retain(connection, action(connection))
        return self._coordinator._mutate(kind, {**payload, "tool_identity": self.identity}, guarded, **kwargs)


class InvestigatorToolsV2(InvestigatorStore):
    """Trusted coordinator interface. Scope installation is explicit and immutable."""
    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**ProviderExecutor.source_fingerprints(),
                "investigator_tools.py": hashlib.sha256((root / "investigator_tools.py").read_bytes()).hexdigest()}

    def _scope(self, connection, state):
        scope = self._meta(connection, SCOPE + state["session_id"])
        require(scope is not None and scope["schema_version"] == 2
                and scope["session_id"] == state["session_id"] and scope["branch_id"] == state["branch_id"]
                and scope["release_id"] == state["release_id"], "Explicit immutable v2 capability scope required")
        return scope

    def _load(self, connection, session_id):
        state, head = super()._load(connection, session_id)
        self._scope(connection, state)
        return state, head

    def _validate_scope(self, connection, session_id, branch_id, release_id, capabilities):
        _fields(capabilities, {"evidence_ids", "model_ids", "run_ids", "record_ids", "approved_specifications", "tools"},
                {"max_result_bytes"})
        scope = {"schema_version": 2, "session_id": session_id, "branch_id": branch_id,
                 "release_id": release_id, **_plain(capabilities)}
        scope.setdefault("max_result_bytes", MAX_RESULT_BYTES)
        require(type(scope["max_result_bytes"]) is int and 4096 <= scope["max_result_bytes"] <= MAX_RESULT_BYTES,
                "Bounded complete tool result policy required")
        self.runtime._row(connection, "branches", branch_id)
        for field in ("evidence_ids", "model_ids", "run_ids", "record_ids", "tools"):
            values = scope[field]
            require(type(values) is list and len(values) <= 128 and all(isinstance(v, str) for v in values)
                    and len(set(values)) == len(values), "Unique bounded capability identities required")
        require(set(scope["tools"]) <= TOOLS, "Unsupported capability name")
        for sha in scope["evidence_ids"]:
            require_digest(sha)
            row = connection.execute("SELECT visibility FROM artifacts WHERE sha256=?", (sha,)).fetchone()
            require(row is not None and row["visibility"] in {"evidence", "development"}, "Capability cannot grant restricted bytes")
        for model_id in scope["model_ids"]:
            self.runtime._row(connection, "models", model_id)
        for execution_id in scope["run_ids"]:
            run = self.runtime._row(connection, "executions", execution_id)
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            require(spec.get("branch_id") == branch_id, "Run capability must explicitly belong to the scoped branch")
        for record_id in scope["record_ids"]:
            require(self.runtime._row(connection, "records", record_id)["branch_id"] == branch_id,
                    "Notebook capability must stay in its branch")
        specs = scope["approved_specifications"]
        require(type(specs) is list and len(specs) <= 32 and all(type(s) is dict for s in specs),
                "Bounded exact predeclared specifications required")
        require(len({specification_id(s) for s in specs}) == len(specs), "Duplicate approved specification")
        require(all(s.get("branch_id") == branch_id for s in specs), "Approved experiment must name the scoped branch")
        require(len(canonical_json(scope)) <= MAX_RESULT_BYTES, "Capability scope exceeds bound")
        return scope

    def start(self, session_id, route_name, question, *, release_id, capabilities, branch_id,
              evidence=(), allowance=24, expected_head=None, command_id=None):
        _identifier(session_id); _identifier(release_id)
        require(route_name in ROUTES and type(allowance) is int and 1 <= allowance <= 1024,
                "Supported route and bounded allowance required")
        _text(question, 32768)
        payload = dict(session_id=session_id, route_name=route_name, release_id=release_id, branch_id=branch_id,
                       capabilities_sha256=digest(capabilities), question_sha256=digest(question), evidence=list(evidence), allowance=allowance)
        command_id = command_id or "v2-start:" + digest(payload)
        if prior := self._replay("investigator.v2.started", payload, command_id):
            return prior
        with self.runtime._read() as connection:
            self._release(connection, release_id)
            scope = self._validate_scope(connection, session_id, branch_id, release_id, capabilities)
            require(set(evidence) <= set(scope["evidence_ids"]), "Initial evidence exceeds immutable scope")
            visible = self._visible(connection, scope, list(evidence))
        prompt = canonical_json({"question": question, "evidence": visible, "tool_interface": 2,
                                 "capabilities": capabilities, "branch_id": branch_id,
                                 "limitations": "Read receipts are observations; notebook text is model-authored; training proposals never queue or dispatch."}).decode()
        conversation = Conversation.start(session_id, ROUTES[route_name], prompt, tuple(evidence), allowance)
        state = self._new_state(session_id, branch_id, release_id, conversation)
        def validate(connection):
            require(self._validate_scope(connection, session_id, branch_id, release_id, capabilities) == scope,
                    "Scope changed before session creation")
            self._evidence(connection, list(evidence))
            connection.execute("INSERT INTO meta VALUES(?,?)", (SCOPE + session_id, canonical_json(scope).decode()))
        return self._commit("investigator.v2.started", payload, state, 0, expected_head=expected_head,
                            command_id=command_id, validate=validate)

    @staticmethod
    def _new_state(session_id, branch_id, release_id, conversation, parent=None):
        return dict(schema_version=1, session_id=session_id, version=0, release_id=release_id,
                    branch_id=branch_id, parent_session_id=parent, conversation=asdict(conversation),
                    pending_provider=None, tool_bindings={}, tool_history=[], observed_outcomes=[])

    def tools(self, session_id):
        """Inert route-native tool definitions for this immutable scope."""
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            scope = self._scope(connection, state)
        return self._tool_definitions(scope, state["conversation"]["route_name"])

    @staticmethod
    def _tool_definitions(scope, route_name):
        """Pure rendering shared with exact historical request qualification."""
        string = {"type": "string"}
        strings = {"type": "array", "items": string, "maxItems": 32}
        def obj(properties):
            return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}
        schemas = {
            "evidence_lookup": obj({"sha256": string}),
            "model_describe": obj({"model_id": string}),
            "notebook_read": obj({"record_ids": strings}),
            "notebook_append": obj({"kind": {"type": "string", "enum": ["observation", "hypothesis", "interpretation"]},
                                    "statement": string, "evidence_ids": strings}),
            "training_propose": obj({"parent_model_id": string, "hypothesis": string,
                "training": obj({"updates": {"type": "integer", "minimum": 1, "maximum": 1000000},
                                 "learning_rate": {"type": "number", "exclusiveMinimum": 0, "maximum": 1},
                                 "trainable_scope": strings})}),
            "run_status": obj({"execution_id": string}), "run_result": obj({"execution_id": string}),
            "experiment_result": obj({"execution_id": string,
                "specification": {"type": "object", "enum": scope["approved_specifications"]}}),
        }
        descriptions = {
            "evidence_lookup": "Read complete permitted visible evidence, never private/model/confirmation bytes.",
            "model_describe": "Read scoped model metadata; no model payload access.",
            "notebook_read": "Read explicitly scoped records or records authored by this session.",
            "notebook_append": "Publish a model-authored scoped notebook entry; this does not verify a scientific claim.",
            "training_propose": "Retain a typed training draft only. No execution is queued, dispatched, or approved.",
            "run_status": "Observe an explicitly permitted run's status at the receipt's source head.",
            "run_result": "Read permitted complete evidence for an explicitly permitted run; preserve uncertainty.",
            "experiment_result": "Read an explicitly permitted existing execution only when its exact scientific spec is preapproved; never dispatch.",
        }
        result = []
        for name in sorted(scope["tools"]):
            if name == "experiment_result" and not scope["approved_specifications"]:
                continue
            if route_name == "anthropic_direct":
                result.append({"name": name, "description": descriptions[name], "input_schema": schemas[name]})
            else:
                result.append({"type": "function", "function": {"name": name, "description": descriptions[name], "parameters": schemas[name]}})
        return result

    def prepare_request(self, session_id, *, expected_version, max_output_tokens, tools=None, system=None):
        scoped = self.tools(session_id)
        require(tools is None or tools == scoped, "V2 only advertises its exact scoped typed tool definitions")
        return super().prepare_request(session_id, expected_version=expected_version, max_output_tokens=max_output_tokens,
                                       tools=scoped, system=system)

    def _owned(self, connection, identity):
        state, _ = self._load(connection, identity["session_id"])
        require(state["version"] == identity["batch_version"], "Owned tool batch version is stale")
        require(state["pending_provider"] is None and state["conversation"]["outcome"] == "awaiting_tools",
                "No provider-owned tool batch is pending")
        self._provider_history(connection, state)
        calls = [c for c in state["conversation"]["pending"] if c["id"] == identity["call_id"]]
        require(len(calls) == 1, "Tool call is not uniquely owned by this provider response")
        return state, self._scope(connection, state), calls[0]

    def _receipt(self, connection, identity):
        pointer = self._meta(connection, RECEIPT + digest(identity))
        if pointer is None:
            return None
        _, raw = self._registered(connection, pointer["sha256"], private=True)
        result = json.loads(raw)
        require(result["identity"] == identity and result["schema_version"] == 2, "Typed receipt identity mismatch")
        return pointer, result

    def _retain(self, connection, identity, scope, call, status, kind, data, *, evidence=(), dependencies=()):
        # Full names remain in the retained provider state. A digest binds even
        # a hostile oversized name without making its refusal oversized too.
        tool_name = call["name"] if len(canonical_json(call["name"])) <= 256 else None
        result = {"schema_version": 2, "identity": identity, "tool": tool_name, "tool_sha256": digest(call["name"]),
                  "arguments_sha256": digest(call["arguments"]), "scope_sha256": digest(scope),
                  "source_head": self.runtime._head(connection), "branch_id": scope["branch_id"],
                  "status": status, "result_kind": kind, "data": data,
                  "exposed_evidence": list(evidence), "dependencies": list(dependencies), "scientific_claim": None}
        raw = canonical_json(result)
        require(len(raw) <= scope["max_result_bytes"], "Complete typed result exceeds bound; no truncation")
        sha = self.runtime.artifacts.put(raw)
        existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(existing is None or (existing["visibility"] == existing["purpose"] == "private_continuation"
                and existing["media_type"] == "application/json"), "Typed receipt cannot be reclassified")
        connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                           (sha, len(raw), "application/json", "private_continuation", "private_continuation"))
        pointer = dict(sha256=sha, status=status, result_kind=kind)
        connection.execute("INSERT INTO meta VALUES(?,?)", (RECEIPT + digest(identity), canonical_json(pointer).decode()))
        return {"receipt_sha256": sha, "status": status, "result_kind": kind, "dispatch_authorized": False}

    def inspect_receipt(self, session_id, batch_version, call_id):
        """Inert trusted-coordinator read; not a public evidence endpoint."""
        with self.runtime._read() as connection:
            state, _ = self._load(connection, session_id)
            value = self._receipt(connection, _identity(session_id, batch_version, call_id))
            require(value is not None and value[1]["scope_sha256"] == digest(self._scope(connection, state)),
                    "No owned typed receipt")
            return {**value[1], "read_only": True}

    def invoke(self, session_id, call_id, *, expected_version):
        """Explicit auditable action. Uses only the exact retained provider call."""
        require(type(expected_version) is int and expected_version > 0, "Explicit batch version required")
        identity = _identity(_identifier(session_id), expected_version, _text(call_id, 800))
        command_id = "v2-tool:" + digest(identity)
        with self.runtime._read() as connection:
            self._load(connection, session_id)
            if previous := self._receipt(connection, identity):
                return {"receipt_sha256": previous[0]["sha256"], "status": previous[0]["status"],
                        "result_kind": previous[0]["result_kind"], "duplicate": True, "dispatch_authorized": False}
            state, scope, call = self._owned(connection, identity)
        payload = {**identity, "tool_sha256": digest(call["name"]), "arguments_sha256": digest(call["arguments"])}
        def validate(connection):
            current, current_scope, current_call = self._owned(connection, identity)
            require(current == state and current_scope == scope and current_call == call, "Owned invocation changed")
        def refuse(connection):
            validate(connection)
            return self._retain(connection, identity, scope, call, "refused", "refusal",
                                {"reason": "Unsupported, out-of-scope, invalid, or over-bound request; no substitute was executed."})
        try:
            require(call["name"] in scope["tools"], "Tool capability not granted")
            if call["name"] == "notebook_append":
                with self.runtime._read() as connection:
                    record = self._notebook_record(connection, scope, call["arguments"])
                def retain_command(connection, written):
                    connection.execute("INSERT INTO meta VALUES(?,?)", (RECORD_OWNER + written["record_id"],
                        canonical_json({"session_id": session_id, "scope_sha256": digest(scope)}).decode()))
                    return self._retain(connection, identity, scope, call, "completed", "notebook_command",
                        {"record_id": written["record_id"], "record_kind": record["kind"], "published": True,
                         "claim_validation": "not independently verified"}, evidence=[r["sha256"] for r in record["evidence"]])
                guarded = _CommandRuntime(self.runtime, payload, validate, retain_command)
                return guarded.publish_record(record, command_id=command_id)
            def action(connection):
                validate(connection)
                status, kind, data, evidence, dependencies = self._operation(connection, scope, call)
                return self._retain(connection, identity, scope, call, status, kind, data,
                                    evidence=evidence, dependencies=dependencies)
            return self.runtime._mutate("investigator.v2.tool_invoked", payload, action, command_id=command_id)
        except ContractError:
            # Ownership/history failures also fail this validator; they cannot
            # become a fabricated refusal for a no-longer-owned call.
            return self.runtime._mutate("investigator.v2.tool_refused", payload, refuse, command_id=command_id)

    def _visible(self, connection, scope, digests):
        require(type(digests) is list and all(isinstance(d, str) for d in digests)
                and set(digests) <= set(scope["evidence_ids"]), "Evidence exceeds scope")
        total = 0
        for sha in digests:
            row = connection.execute("SELECT visibility,size_bytes FROM artifacts WHERE sha256=?", (sha,)).fetchone()
            require(row is not None and row["visibility"] in {"evidence", "development"}, "Restricted artifact cannot be read")
            total += row["size_bytes"]
        require(total <= scope["max_result_bytes"] - 2048, "Complete evidence exceeds byte policy before reading")
        result = self._evidence(connection, digests)
        require(len(canonical_json(result)) <= scope["max_result_bytes"] - 2048, "Complete evidence exceeds bound")
        return result

    def _record_permitted(self, connection, scope, record_id):
        owner = self._meta(connection, RECORD_OWNER + record_id)
        require(record_id in scope["record_ids"] or owner == {"session_id": scope["session_id"], "scope_sha256": digest(scope)},
                "Notebook record is not scoped or a product of this session")
        row = self.runtime._row(connection, "records", record_id)
        require(row["branch_id"] == scope["branch_id"], "Notebook branch mismatch")
        return row

    def _notebook_record(self, connection, scope, args):
        _fields(args, {"kind", "statement", "evidence_ids"})
        require(isinstance(args["kind"], str) and args["kind"] in {"observation", "hypothesis", "interpretation"},
                "Notebook tool cannot revise existing records")
        _text(args["statement"])
        self._visible(connection, scope, args["evidence_ids"])
        refs = []
        for sha in args["evidence_ids"]:
            metadata, _ = self._registered(connection, sha, visible=True)
            refs.append({k: metadata[k] for k in ("sha256", "size_bytes", "media_type", "visibility")})
        return dict(kind=args["kind"], branch_id=scope["branch_id"], statement=args["statement"], evidence=refs)

    def _run(self, connection, scope, execution_id, *, result=False):
        require(execution_id in scope["run_ids"], "Execution exceeds immutable capability scope")
        run = self.runtime._row(connection, "executions", execution_id)
        data = {"execution_id": execution_id, "status": run["status"], "needs_reconciliation": bool(run["needs_reconciliation"]),
                "settled_spend_nano_usd": run["settled_spend_nano_usd"], "scientific_result_supplied": False}
        deps, evidence = [{"execution_id": execution_id}], []
        status = "uncertain" if run["needs_reconciliation"] or run["status"] == "uncertain" else "completed"
        if result:
            require(run["status"] in {"completed", "failed", "refused", "cancelled_unsent", "uncertain"},
                    "Execution result is not ready")
            row = connection.execute("SELECT o.* FROM outcomes o JOIN attempts a ON a.id=o.attempt_id WHERE a.execution_id=? ORDER BY o.created_at DESC,o.id DESC LIMIT 1", (execution_id,)).fetchone()
            require(row is not None, "Outcome receipt missing")
            data["outcome_id"] = row["id"]
            if status != "uncertain":
                require(not row["anomaly"], "Competing result cannot enter context")
                if run["status"] == "completed":
                    row = connection.execute("SELECT * FROM outcomes WHERE id=?", (run["accepted_result_id"],)).fetchone()
                    require(row is not None and row["accepted"] and not row["anomaly"], "Accepted result binding missing")
                    data["outcome_id"] = row["id"]
                deps[0].update(outcome_id=row["id"], status=run["status"], accepted_result_id=run["accepted_result_id"])
                refs = json.loads(row["artifacts"])
                evidence = [sha for sha in refs if sha in scope["evidence_ids"]]
                data["artifacts"] = self._visible(connection, scope, evidence)
                data["scientific_result_supplied"] = bool(evidence)
            else:
                data["artifacts"] = []
                data["limitation"] = "Current ambiguity prohibits treating any retained result as confirmed."
            if run["status"] != "completed":
                data["limitation"] = "Operational status is not a scientific negative result."
        return status, data, evidence, deps

    def _operation(self, connection, scope, call):
        name, args = call["name"], call["arguments"]
        if name == "evidence_lookup":
            _fields(args, {"sha256"})
            return "completed", "evidence_observation", {"artifacts": self._visible(connection, scope, [args["sha256"]])}, [args["sha256"]], []
        if name == "model_describe":
            _fields(args, {"model_id"})
            permitted = self._model_ids(connection, scope)
            require(args["model_id"] in permitted, "Model exceeds scope")
            model = json.loads(self.runtime._row(connection, "models", args["model_id"])["body"])
            data = {"model_id": args["model_id"], "backend": model["backend"],
                    "parents": [p for p in model["parents"] if p in permitted],
                    "trainable_scope": model["trainable_scope"], "load_status": "verified" if model["verified_load_receipt"] else "unverified",
                    "payload_access": "not granted", "metadata_only": True}
            return "completed", "model_metadata", data, [], []
        if name == "notebook_read":
            _fields(args, {"record_ids"})
            require(type(args["record_ids"]) is list and len(args["record_ids"]) <= 32
                    and all(isinstance(v, str) for v in args["record_ids"]), "Bounded notebook selection required")
            records, evidence = [], []
            for record_id in args["record_ids"]:
                row = self._record_permitted(connection, scope, record_id)
                body = json.loads(row["body"])
                refs = [r["sha256"] for r in body["evidence"] if r["sha256"] in scope["evidence_ids"]]
                evidence.extend(refs)
                records.append({"record_id": record_id, "kind": body["kind"], "statement": body["statement"],
                                "needs_reassessment": bool(row["needs_reassessment"]), "artifacts": self._visible(connection, scope, refs)})
            return "completed", "notebook_observation", {"records": records}, sorted(set(evidence)), []
        if name == "training_propose":
            _fields(args, {"parent_model_id", "hypothesis", "training"})
            require(args["parent_model_id"] in self._model_ids(connection, scope), "Proposal parent model exceeds scope")
            _text(args["hypothesis"])
            training = args["training"]
            _fields(training, {"updates", "learning_rate", "trainable_scope"})
            require(type(training["updates"]) is int and 1 <= training["updates"] <= 1000000,
                    "Bounded training draft updates required")
            rate = training["learning_rate"]
            require(type(rate) in {int, float} and 0 < rate <= 1 and math.isfinite(rate), "Finite draft learning rate required")
            require(type(training["trainable_scope"]) is list and 1 <= len(training["trainable_scope"]) <= 32
                    and all(isinstance(s, str) and 0 < len(s) <= 120 for s in training["trainable_scope"]), "Typed trainable scope required")
            return "completed", "training_proposal", {"proposal": args, "approval": "not reviewed", "execution_queued": False,
                    "dispatch_authorized": False, "limitation": "Draft only; director compilation and scientific approval are separate."}, [], []
        if name in {"run_status", "run_result", "experiment_result"}:
            _fields(args, {"execution_id", "specification"} if name == "experiment_result" else {"execution_id"})
            if name == "experiment_result":
                spec = args["specification"]
                require(spec in scope["approved_specifications"], "Exact predeclared experiment is not approved")
                require(args["execution_id"] in scope["run_ids"], "Experiment execution exceeds scope")
                run = self.runtime._row(connection, "executions", args["execution_id"])
                require(run["spec_id"] == specification_id(spec), "Experiment does not match the exact owned scientific request")
            status, data, evidence, deps = self._run(connection, scope, args["execution_id"], result=name != "run_status")
            if name == "experiment_result":
                data["specification_id"] = specification_id(args["specification"])
                data["binding"] = "explicit predeclared specification and permitted existing execution; not a new dispatch"
            return status, "experiment_result" if name == "experiment_result" else "run_observation", data, evidence, deps
        raise ContractError("Unsupported typed tool")

    def _model_ids(self, connection, scope):
        """Default immutable permission hook; never modifies the original scope."""
        return scope["model_ids"]

    def _tool_bindings(self, *args, **kwargs):
        raise ContractError("V2 uses explicit typed invocations; arbitrary execution bindings are unavailable")

    def _check_receipt(self, connection, state, scope, result):
        require(result["scope_sha256"] == digest(scope) and result["branch_id"] == scope["branch_id"], "Receipt scope changed")
        self._visible(connection, scope, result["exposed_evidence"])
        for dependency in result["dependencies"]:
            require(dependency["execution_id"] in scope["run_ids"], "History dependency exceeds immutable run scope")
            run = self.runtime._row(connection, "executions", dependency["execution_id"])
            if "outcome_id" in dependency:
                row = connection.execute("SELECT * FROM outcomes WHERE id=?", (dependency["outcome_id"],)).fetchone()
                require(row is not None and not row["anomaly"] and not run["needs_reconciliation"]
                        and run["status"] == dependency["status"] and run["accepted_result_id"] == dependency["accepted_result_id"],
                        "Delivered typed result has late ambiguity or changed ownership")
                attempt = self.runtime._row(connection, "attempts", row["attempt_id"])
                require(attempt["execution_id"] == run["id"]
                        and (run["status"] != "completed" or bool(row["accepted"])), "Typed outcome ownership changed")

    def _provider_history(self, connection, state, *, settled=False):
        super()._provider_history(connection, state, settled=settled)
        scope = self._scope(connection, state)
        for item in state["tool_history"]:
            require(item.get("interface_version") == 2, "No automatic v1 tool-history migration")
            pointer, result = self._receipt(connection, item["identity"])
            require(pointer["sha256"] == item["receipt_sha256"], "Typed tool history identity changed")
            self._check_receipt(connection, state, scope, result)

    def deliver(self, session_id, *, expected_version, expected_head=None, command_id=None):
        payload = dict(session_id=session_id, expected_version=expected_version, interface_version=2)
        command_id = command_id or "v2-deliver:" + digest(payload)
        if prior := self._replay("investigator.v2.tools_delivered", payload, command_id):
            return prior
        state = self._state_at(session_id, expected_version)
        before = _plain(state)
        def batch(connection):
            current, _ = self._load(connection, session_id)
            require(current == before and current["pending_provider"] is None
                    and current["conversation"]["outcome"] == "awaiting_tools", "Owned complete batch changed")
            self._provider_history(connection, current)
            scope, results, history = self._scope(connection, current), {}, []
            for call in current["conversation"]["pending"]:
                identity = _identity(session_id, expected_version, call["id"])
                retained = self._receipt(connection, identity)
                require(retained is not None, "Every owned call needs a complete typed result or explicit refusal")
                pointer, result = retained
                require(result["tool_sha256"] == digest(call["name"]) and result["arguments_sha256"] == digest(call["arguments"]),
                        "Typed receipt does not match the exact provider-owned call")
                self._check_receipt(connection, current, scope, result)
                results[call["id"]] = {"status": result["status"], "content": result, "exposed_evidence": result["exposed_evidence"]}
                history.append({"interface_version": 2, "identity": identity, "receipt_sha256": pointer["sha256"]})
            require(len(results) == len(current["conversation"]["pending"]), "Duplicate provider call identities")
            return results, history
        with self.runtime._read() as connection:
            results, history = batch(connection)
        state["conversation"] = asdict(_conversation(state["conversation"]).deliver(results))
        state["tool_history"].extend(history)
        def validate(connection):
            require(batch(connection) == (results, history), "Typed batch changed before publication")
        return self._commit("investigator.v2.tools_delivered", payload, state, expected_version,
                            expected_head=expected_head, command_id=command_id, validate=validate)

    def _settled_tools(self, connection, state):
        self._provider_history(connection, state)
        for item in state["tool_history"]:
            _, result = self._receipt(connection, item["identity"])
            for dependency in result["dependencies"]:
                run = self.runtime._row(connection, "executions", dependency["execution_id"])
                require(run["status"] in {"completed", "failed", "refused", "cancelled_unsent"}
                        and not run["needs_reconciliation"], "Unresolved typed tool execution prevents a settled fork")
                self._financially_settled(connection, run)

    def fork(self, session_id, new_session_id, route_name, context_artifact_sha256, *, expected_version,
             branch_id=None, expected_head=None, command_id=None):
        _identifier(new_session_id)
        require(route_name in ROUTES, "Unsupported fork route")
        source = self._state_at(session_id, expected_version)
        branch_id = source["branch_id"] if branch_id is None else branch_id
        require(branch_id == source["branch_id"], "V2 fork preserves the immutable branch capability")
        payload = dict(session_id=session_id, new_session_id=new_session_id, route_name=route_name,
                       context_artifact_sha256=context_artifact_sha256, expected_version=expected_version, branch_id=branch_id)
        command_id = command_id or "v2-fork:" + digest(payload)
        if prior := self._replay("investigator.v2.forked", payload, command_id):
            return prior
        def checked(connection):
            current, _ = self._load(connection, session_id)
            require(current == source and current["pending_provider"] is None, "Source changed or provider work remains")
            self._provider_history(connection, current, settled=True)
            self._settled_tools(connection, current)
            scope = self._scope(connection, current)
            visible = self._visible(connection, scope, [context_artifact_sha256])
            return scope, visible
        with self.runtime._read() as connection:
            scope, visible = checked(connection)
        child_scope = {**scope, "session_id": new_session_id}
        conversation = _conversation(source["conversation"]).fork(new_session_id, ROUTES[route_name],
                                                                   canonical_json({"visible_context": visible}).decode())
        conversation = Conversation(**{**asdict(conversation), "exposed_evidence": tuple(sorted(set(conversation.exposed_evidence) | {context_artifact_sha256}))})
        state = self._new_state(new_session_id, branch_id, source["release_id"], conversation, session_id)
        def validate(connection):
            require(checked(connection) == (scope, visible), "Fork scope changed")
            connection.execute("INSERT INTO meta VALUES(?,?)", (SCOPE + new_session_id, canonical_json(child_scope).decode()))
        return self._commit("investigator.v2.forked", payload, state, 0, expected_head=expected_head,
                            command_id=command_id, validate=validate)


class TypedProviderExecutor(ProviderExecutor):
    """Explicit v2 consumer; inherited one-shot grant and ACK mechanics are unchanged."""
    def __init__(self, runtime, *, transport=None, credential_reader=None):
        super().__init__(runtime, transport=transport, credential_reader=credential_reader)
        self.store = InvestigatorToolsV2(runtime)

    @staticmethod
    def source_fingerprints():
        return InvestigatorToolsV2.source_fingerprints()
