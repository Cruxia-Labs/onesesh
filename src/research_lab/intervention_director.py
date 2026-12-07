"""Explicit compile/prepare bridge; no claim, launch, provider or cloud method.

The installed policy is coordinator authority. Investigator drafts/receipts
cannot install policies, select verifier code, or authorize themselves.
"""
from __future__ import annotations

import hashlib
import json
from functools import wraps
from pathlib import Path

from .contracts import Conflict, ContractError, canonical_json, digest, require, require_digest
from .intervention_compiler import compile_training_proposal, _release as validate_compiler_release
from .investigator_tools import InvestigatorToolsV2, _identity
from .investigators import _identifier
from .learning_catalog import LearningCatalog, _provenance_value
from .local_execution import LocalExecutor, MAX_FILE_BYTES
from .runtime import Runtime

POLICY = "intervention.director.policy:"
COMPILATION = "intervention.director.compilation:"
PREPARED = "intervention.director.prepared:"
MAX_PRIVATE = 1024 * 1024


def _plain(value):
    raw = canonical_json(value)
    require(len(raw) <= MAX_PRIVATE, "Director metadata exceeds bound")
    return json.loads(raw)


def _fields(value, keys):
    require(type(value) is dict and set(value) == set(keys), "Unexpected director fields")


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _public(method):
    @wraps(method)
    def guarded(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except ContractError as exc:
            raise exc from None
        except Exception:
            raise ContractError("Director operation unavailable or invalid; no dispatch granted") from None
    return guarded


class _PreparationRuntime(Runtime):
    def __init__(self, root, director, compilation_id, envelope, expected_spec):
        super().__init__(root)
        self.director, self.compilation_id = director, compilation_id
        self.envelope, self.expected_spec = envelope, expected_spec

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind in {"artifact.registered", "execution.submitted"}, "Director runtime only permits request registration/submission")
        scoped_payload = {**payload, "director_compilation_id": self.compilation_id}
        def guarded(connection):
            self.director._validate_envelope(connection, self.envelope)
            if kind == "artifact.registered":
                require(payload["purpose"] == "private_continuation"
                        and payload["artifact"]["sha256"] == self.envelope["compiled"]["request_sha256"],
                        "Prepared request differs from compiled bytes")
            else:
                require(not self._meta(connection, "paused") and self._budget(connection)["available_nano_usd"] >= 0,
                        "Coordinator is paused or financially overcommitted")
                require(_same(payload, self.director._submission_payload(self.expected_spec, self.envelope)),
                        "Actual prepared release/request/input model differs from compilation")
            result = action(connection)
            if kind == "execution.submitted":
                pointer = {"schema_version": 1, "compilation_id": self.compilation_id,
                           "execution_id": result["execution_id"], "spec_id": result["spec_id"],
                           "request_sha256": self.envelope["compiled"]["request_sha256"], "dispatch_authorized": False}
                prior = InvestigatorToolsV2._meta(connection, PREPARED + self.compilation_id)
                require(prior is None or prior == pointer, "Compilation preparation identity changed")
                connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (PREPARED + self.compilation_id, canonical_json(pointer).decode()))
                return {**result, **pointer}
            return result
        return super()._mutate(kind, scoped_payload, guarded, **kwargs)


class InterventionDirector:
    def __init__(self, runtime: Runtime, *, _checkpoint_verifier=None, _executor_factory=None):
        """Private trusted test seams cannot be selected by policy/draft content."""
        self.runtime = runtime
        self.store = InvestigatorToolsV2(runtime)
        self.catalog = LearningCatalog(runtime)
        self._verifier = _checkpoint_verifier or LocalExecutor._inspect_model
        self._executor_factory = _executor_factory or (lambda runtime: LocalExecutor(runtime, development=True))

    @staticmethod
    def source_fingerprints():
        """Explicit read for release review; not installation or qualification."""
        root = Path(__file__).resolve().parent
        names = set(InvestigatorToolsV2.source_fingerprints()) | {
            "intervention_compiler.py", "intervention_director.py", "local_execution.py", "learning_catalog.py",
            "__init__.py", "backends/__init__.py", "backends/tiny_worker.py", "backends/tiny_revision.py", "backends/tiny_data.py"}
        return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in sorted(names)}

    def _policy(self, connection, policy_id):
        policy = self.store._meta(connection, POLICY + _identifier(policy_id))
        require(policy is not None and policy["schema_version"] == 1, "Explicit director policy is required")
        require(policy["source_sha256"] == self.source_fingerprints(), "Director/source release changed")
        return policy

    @_public
    def install_policy(self, policy_id, configuration, *, expected_head, command_id):
        """Trusted owner/coordinator command, never an investigator capability."""
        _identifier(policy_id); _identifier(command_id); require_digest(expected_head)
        configuration = _plain(configuration)
        _fields(configuration, {"source_sha256", "branch_id", "parent_model_ids", "modes", "arms", "release",
                                "training", "evaluation", "evidence_ids", "objective", "resources"})
        require(configuration["source_sha256"] == self.source_fingerprints(), "Exact reviewed director fingerprints required")
        for key, allowed in (("modes", {"initialize", "continue", "fork_reset_optimizer"}), ("arms", {"dense", "residual"})):
            values = configuration[key]
            require(type(values) is list and values and all(type(v) is str and v in allowed for v in values)
                    and len(values) == len(set(values)), "Exact bounded director capability required")
        parents, evidence = configuration["parent_model_ids"], configuration["evidence_ids"]
        require(type(parents) is list and 1 <= len(parents) <= 128 and all(type(v) is str for v in parents)
                and len(set(parents)) == len(parents), "Exact approved parent model IDs required")
        require(type(evidence) is list and 1 <= len(evidence) <= 32 and all(type(v) is str for v in evidence)
                and len(set(evidence)) == len(evidence), "Exact evidence IDs required")
        try:
            for mode in configuration["modes"]:
                validate_compiler_release(configuration["release"], {"initialize": "initialize", "continue": "train", "fork_reset_optimizer": "fork"}[mode], configuration["resources"])
        except Exception:
            raise ContractError("Invalid fixed local compiler release/resources") from None
        release = configuration["release"]
        require(all(configuration["source_sha256"].get(name) == sha for name, sha in release["source_sha256"].items()),
                "Released worker capsule differs from reviewed director sources")
        _fields(configuration["training"], {"sha256", "identity"})
        require_digest(configuration["training"]["identity"])
        _fields(configuration["evaluation"], {"specification_id", "specification"})
        evaluation = configuration["evaluation"]["specification"]
        _fields(evaluation, {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_digest"})
        require(configuration["evaluation"]["specification_id"] == "spec_" + digest(evaluation)
                and evaluation["evaluation_name"] == "dev", "Exact development evaluation specification required")
        policy = {"schema_version": 1, "policy_id": policy_id, **configuration}
        def action(connection):
            require(configuration["source_sha256"] == self.source_fingerprints(), "Director source changed during policy installation")
            self.runtime._row(connection, "branches", configuration["branch_id"])
            for model_id in parents:
                self.runtime._row(connection, "models", model_id)
            self._metadata(connection, configuration["training"]["sha256"], {"training"}, {"training"})
            self._metadata(connection, evaluation["data_sha256"], {"development"}, {"development"})
            for sha in evidence:
                self._metadata(connection, sha, {"evidence", "development"}, {"evidence", "development"})
            prior = self.store._meta(connection, POLICY + policy_id)
            require(prior is None or prior == policy, "Director policies are immutable")
            connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (POLICY + policy_id, canonical_json(policy).decode()))
            return {"policy_id": policy_id, "policy_sha256": digest(policy), "dispatch_authorized": False}
        return self.runtime._mutate("intervention.director.policy_installed", {"policy": policy}, action,
                                    expected_head=expected_head, command_id=command_id)

    def _metadata(self, connection, sha, purposes=None, visibility=None):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and (purposes is None or row["purpose"] in purposes)
                and (visibility is None or row["visibility"] in visibility), "Artifact classification is not permitted")
        require(type(row["size_bytes"]) is int and 0 <= row["size_bytes"] <= MAX_FILE_BYTES, "Artifact exceeds director bound")
        return dict(row)

    def _catalog_history(self, connection, model, binding, policy):
        """Authenticate catalog claims against accepted settled local collection."""
        if not model["parents"]:
            require(binding is None and "catalog:tiny-parent-import-v1" in model["provenance"], "Verified imported root is required")
            return
        execution = _provenance_value(model, "execution:")
        attempt_id, outcome_id = _provenance_value(model, "attempt:"), _provenance_value(model, "outcome:")
        run = self.runtime._row(connection, "executions", execution)
        attempt = self.runtime._row(connection, "attempts", attempt_id)
        outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
        require(outcome is not None and attempt["execution_id"] == execution and outcome["attempt_id"] == attempt_id
                and run["status"] == attempt["status"] == outcome["status"] == "completed"
                and run["accepted_result_id"] == outcome_id and outcome["accepted"] == 1 and not outcome["anomaly"]
                and not run["needs_reconciliation"] and run["resource"] == "cpu"
                and run["original_reservation_nano_usd"] == 0 and run["settled_spend_nano_usd"] == 0,
                "Catalog source is not accepted settled local work")
        self.store._financially_settled(connection, run)
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        release = policy["release"]
        for key, expected in (("backend", release["backend"]), ("local_worker", release["worker_module"]),
                              ("execution_boundary", release["execution_boundary"]),
                              ("worker_source_sha256", release["worker_source_sha256"]),
                              ("source_sha256", release["source_sha256"]), ("runtime_environment", release["runtime_environment"]),
                              ("expected_runtime_digest", release["expected_runtime_digest"])):
            require(spec.get(key) == expected, "Catalog producer is not in the installed local release")
        require(_provenance_value(model, "request:") == spec["request_sha256"]
                and _provenance_value(model, "worker_source:") == release["worker_source_sha256"]
                and _provenance_value(model, "source_bundle:") == digest(release["source_sha256"])
                and _provenance_value(model, "runtime_environment:") == digest(release["runtime_environment"]),
                "Catalog provenance differs from its producer")
        manifest_sha = _provenance_value(model, "manifest:")
        receipt = json.loads(outcome["receipt"])
        require(receipt.get("manifest_sha256") == manifest_sha, "Catalog manifest differs from accepted outcome")
        for suffix, key, expected in (("outcome:" + manifest_sha, "outcome_id", outcome_id), ("settle:" + manifest_sha, "execution_id", execution)):
            row = connection.execute("SELECT response FROM commands WHERE id=?", (f"local:{attempt_id}:{suffix}",)).fetchone()
            require(row is not None and json.loads(row[0]).get(key) == expected, "Missing trusted local collection command")
        _, blob = self.store._registered(connection, manifest_sha, private=True)
        manifest = json.loads(blob)
        require(manifest.get("complete") is True and manifest.get("request_sha256") == spec["request_sha256"]
                and manifest.get("worker_source_sha256") == release["worker_source_sha256"], "Catalog completion binding changed")
        boundary = _provenance_value(model, "completed_updates:")
        outputs = {item["name"]: item["sha256"] for item in manifest["outputs"]}
        require(outputs.get("checkpoint_" + boundary) == model["payload"]["sha256"]
                and outputs.get("load_receipt_" + boundary) == model["verified_load_receipt"]["sha256"]
                and outputs.get("binding") == _provenance_value(model, "binding:") == digest(binding),
                "Catalog model does not match collected output identities")
        accepted = set(json.loads(outcome["artifacts"]))
        require({manifest_sha, model["payload"]["sha256"], model["verified_load_receipt"]["sha256"], digest(binding)} <= accepted,
                "Catalog outputs are not accepted artifacts")

    def _snapshot(self, connection, identity, receipt_sha, policy_id, expected_version, mode, arm):
        policy = self._policy(connection, policy_id)
        state, session_head = self.store._load(connection, identity["session_id"])
        scope = self.store._scope(connection, state)
        require(state["version"] == expected_version, "Investigator version changed")
        require(state["pending_provider"] is None and state["conversation"]["outcome"] == "ready"
                and not state["conversation"]["pending"], "Director requires a settled ready conversation boundary")
        self.store._provider_history(connection, state, settled=True)
        self.store._settled_tools(connection, state)
        require(scope["branch_id"] == policy["branch_id"] and "training_propose" in scope["tools"], "Director policy exceeds session capability")
        require(mode in policy["modes"] and arm in policy["arms"], "Requested mode/arm is not released")
        require(set(policy["evidence_ids"]) <= set(scope["evidence_ids"])
                and set(policy["evidence_ids"]) <= set(state["conversation"]["exposed_evidence"]), "Evidence must be scoped and already exposed")
        value = self.store._receipt(connection, identity)
        require(value is not None, "Owned draft receipt is missing")
        pointer, receipt = value
        require(pointer["sha256"] == receipt_sha and receipt["scope_sha256"] == digest(scope)
                and receipt["branch_id"] == policy["branch_id"] and receipt["status"] == "completed"
                and receipt["result_kind"] == "training_proposal" and receipt["tool"] == "training_propose"
                and receipt["tool_sha256"] == digest("training_propose"), "Exact completed owned training draft required")
        require(sum(item.get("identity") == identity and item.get("receipt_sha256") == receipt_sha
                    for item in state["tool_history"]) == 1, "Draft must belong to a completely delivered owned batch")
        proposal = receipt["data"]["proposal"]
        require(receipt["arguments_sha256"] == digest(proposal)
                and receipt["data"]["approval"] == "not reviewed"
                and receipt["data"]["execution_queued"] is False and receipt["data"]["dispatch_authorized"] is False,
                "Draft receipt is not approval or dispatch authority")
        require(proposal["parent_model_id"] in scope["model_ids"] and proposal["parent_model_id"] in policy["parent_model_ids"],
                "Draft parent is outside explicit model scope")
        command = connection.execute("SELECT request_hash,response FROM commands WHERE id=?", ("v2-tool:" + digest(identity),)).fetchone()
        invocation = {**identity, "tool_sha256": digest("training_propose"), "arguments_sha256": digest(proposal)}
        require(command is not None and command["request_hash"] == digest({"kind": "investigator.v2.tool_invoked", "payload": invocation})
                and json.loads(command["response"]).get("receipt_sha256") == receipt_sha, "Draft lacks its durable owned invocation")
        models, bindings, registry = {}, {}, {}
        def visit(model_id):
            if model_id in models:
                return
            require(len(models) < 64, "Model lineage exceeds bound")
            parent, binding = self.catalog._parent(connection, model_id)
            body = {k: v for k, v in parent.items() if k != "id"}
            require(model_id == "model_" + digest(body), "Catalog model identity changed")
            models[model_id], bindings[model_id] = body, binding
            self._catalog_history(connection, body, binding, policy)
            for ref in (body["payload"], body["verified_load_receipt"]):
                registry[ref["sha256"]] = self._metadata(connection, ref["sha256"])
            if binding is not None:
                sha = _provenance_value(body, "binding:")
                registry[sha] = self._metadata(connection, sha, {"model"}, {"model"})
            else:
                sha = _provenance_value(body, "parent_manifest:")
                registry[sha] = self._metadata(connection, sha, {"evidence", "model"}, {"evidence", "model"})
            for ancestor in body["parents"]:
                visit(ancestor)
        visit(proposal["parent_model_id"])
        selected, binding = models[proposal["parent_model_id"]], bindings[proposal["parent_model_id"]]
        for sha in [policy["training"]["sha256"], policy["evaluation"]["specification"]["data_sha256"], *policy["evidence_ids"]]:
            registry[sha] = self._metadata(connection, sha)
        _, load_blob = self.store._registered(connection, selected["verified_load_receipt"]["sha256"], visible=True)
        checkpoint = dict(payload_sha256=selected["payload"]["sha256"], tensor_digest=selected["tensor_digest"],
            runtime_digest=selected["runtime_digest"], completed_updates=int(_provenance_value(selected, "completed_updates:")) if binding else 2000,
            sampler_cursor=binding["sampler_start_cursor"] + int(_provenance_value(selected, "completed_updates:")) * 64 if binding else 0,
            binding=binding, load_receipt=json.loads(load_blob))
        context = dict(schema_version=1, coordinator_head=self.runtime._head(connection), proposal_sha256=digest(proposal),
            mode=mode, arm=arm, models=models, checkpoint=checkpoint, artifacts=registry, training=policy["training"],
            evaluation=policy["evaluation"], evidence=policy["evidence_ids"], objective=policy["objective"],
            resources=policy["resources"], release=policy["release"])
        anchor = {"session_artifact_sha256": session_head["artifact_sha256"], "scope_sha256": digest(scope),
                  "policy_sha256": digest(policy), "context_sha256": digest({k: v for k, v in context.items() if k != "coordinator_head"})}
        return proposal, context, anchor

    def _inspect_checkpoint(self, context):
        source = context["checkpoint"]
        role = "checkpoint" if source["binding"] is not None else "parent_checkpoint"
        inputs = {role: self.runtime.artifacts.read(source["payload_sha256"])}
        require(len(inputs[role]) == context["artifacts"][source["payload_sha256"]]["size_bytes"], "Checkpoint bytes changed")
        if role == "parent_checkpoint":
            model = next(m for m in context["models"].values() if m["payload"]["sha256"] == source["payload_sha256"])
            sha = _provenance_value(model, "parent_manifest:")
            inputs["parent_manifest"] = self.runtime.artifacts.read(sha)
        parameters = {"training_identity": context["training"]["identity"]}
        if source["binding"] is not None:
            parameters["expected_binding"] = source["binding"]
        inspected = self._verifier({"parameters": parameters}, inputs, context["release"]["expected_runtime_digest"])
        expected = {"source": role, "sha256": source["payload_sha256"], "tensor_digest": source["tensor_digest"],
                    "completed_updates": source["completed_updates"], "sampler_cursor": source["sampler_cursor"], "binding": source["binding"]}
        require(_same(inspected, expected), "Trusted checkpoint inspection disagrees with catalog metadata")
        return expected

    def _retain(self, connection, sha, raw, purpose):
        require(self.runtime.artifacts.verify(sha)["size_bytes"] == len(raw), "Director publication bytes changed")
        previous = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(previous is None or (previous["purpose"] == purpose and previous["visibility"] == purpose
                and previous["media_type"] == "application/json"), "Director artifact cannot be reclassified")
        connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)", (sha, len(raw), "application/json", purpose, purpose))

    @_public
    def compile_draft(self, session_id, batch_version, call_id, *, receipt_sha256, policy_id, mode, arm,
                      expected_version, expected_head, command_id):
        _identifier(command_id); require_digest(expected_head); require_digest(receipt_sha256)
        # Owned provider IDs are opaque JSON values, not internal IDs or paths.
        require(isinstance(call_id, str) and 0 < len(call_id) <= 200, "Bounded provider tool call ID required")
        identity = _identity(_identifier(session_id), batch_version, call_id)
        require(type(batch_version) is int and batch_version > 0 and type(expected_version) is int and expected_version > batch_version,
                "Delivered batch and current session versions are required")
        payload = dict(identity=identity, receipt_sha256=receipt_sha256, policy_id=policy_id, mode=mode, arm=arm,
                       expected_version=expected_version)
        if prior := self.store._replay("intervention.director.compiled", payload, command_id):
            return {**prior, "command_replayed": True, "dispatch_authorized": False}
        with self.runtime._read() as connection:
            require(self.runtime._head(connection) == expected_head, "Expected event head is stale")
            proposal, context, anchor = self._snapshot(connection, identity, receipt_sha256, policy_id, expected_version, mode, arm)
        try:
            inspected = self._inspect_checkpoint(context)
        except Exception:
            raise ContractError("Trusted checkpoint inspection unavailable or inconsistent; nothing compiled") from None
        compiled = compile_training_proposal(proposal, trusted_context=context)
        compilation_id = "compilation_" + digest({**payload, "anchor": anchor})
        envelope = {"schema_version": 1, "compilation_id": compilation_id, "command": payload, "anchor": anchor,
                    "context": context, "compiled": compiled, "input_model": inspected}
        raw = canonical_json(envelope)
        require(len(raw) <= MAX_PRIVATE, "Complete compilation exceeds retention bound")
        private_sha = self.runtime.artifacts.put(raw)
        summary = {"schema_version": 1, "kind": "intervention_compilation_status", "compilation_id": compilation_id,
                   "status": compiled["status"], "reason": compiled["reason"], "dispatch_authorized": False,
                   "execution_queued": False, "scientific_approval": "not granted", "scientific_claim": None}
        status_raw = canonical_json(summary)
        status_sha = self.runtime.artifacts.put(status_raw)
        def action(connection):
            self._validate_envelope(connection, envelope)
            self._retain(connection, private_sha, raw, "private_continuation")
            self._retain(connection, status_sha, status_raw, "evidence")
            pointer = {"schema_version": 1, "private_sha256": private_sha, "status_sha256": status_sha}
            previous = self.store._meta(connection, COMPILATION + compilation_id)
            require(previous is None or previous == pointer, "Compilation identity changed")
            connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (COMPILATION + compilation_id, canonical_json(pointer).decode()))
            return {**summary, "status_sha256": status_sha, "command_replayed": False}
        return self.runtime._mutate("intervention.director.compiled", payload, action, expected_head=expected_head, command_id=command_id)

    def _validate_envelope(self, connection, envelope):
        command = envelope["command"]
        _, _, anchor = self._snapshot(connection, command["identity"], command["receipt_sha256"], command["policy_id"],
                                      command["expected_version"], command["mode"], command["arm"])
        require(anchor == envelope["anchor"], "Owned draft, model, history or policy changed since compilation")

    def _load_compilation(self, connection, compilation_id):
        _identifier(compilation_id)
        pointer = self.store._meta(connection, COMPILATION + compilation_id)
        require(pointer is not None and pointer["schema_version"] == 1, "Unknown compilation")
        _, raw = self.store._registered(connection, pointer["private_sha256"], private=True)
        require(len(raw) <= MAX_PRIVATE, "Compiled plan exceeds bound")
        envelope = json.loads(raw)
        require(envelope["schema_version"] == 1 and envelope["compilation_id"] == compilation_id, "Compilation pointer changed")
        return pointer, envelope

    @_public
    def status(self, compilation_id):
        """Inert bounded public status; never verifies or loads checkpoint tensors."""
        with self.runtime._read() as connection:
            pointer = self.store._meta(connection, COMPILATION + _identifier(compilation_id))
            require(pointer is not None and pointer["schema_version"] == 1, "Unknown compilation")
            metadata, raw = self.store._registered(connection, pointer["status_sha256"], visible=True)
            require(metadata["purpose"] == "evidence" and len(raw) <= 4096, "Invalid compilation status projection")
            return {**json.loads(raw), "head": self.runtime._head(connection), "read_only": True}

    @staticmethod
    def _expected_spec(envelope):
        compiled, release = envelope["compiled"], envelope["context"]["release"]
        return dict(backend=release["backend"], operation=compiled["request"]["operation"], local_worker=release["worker_module"],
            request_sha256=compiled["request_sha256"], worker_source_sha256=release["worker_source_sha256"],
            source_sha256=release["source_sha256"], runtime_environment=release["runtime_environment"],
            expected_runtime_digest=release["expected_runtime_digest"], input_model=envelope["input_model"],
            timeout_seconds=envelope["context"]["resources"]["timeout_seconds"], execution_boundary=release["execution_boundary"],
            branch_id=None)

    @staticmethod
    def _submission_payload(spec, envelope):
        return dict(spec=spec, resource="cpu", reservation_nano_usd=0, replication=False,
                    investigator_id=envelope["command"]["identity"]["session_id"], tool_call_id=None)

    @_public
    def prepare(self, compilation_id, *, expected_head, command_id):
        """Register/submit only. One-shot claim and execution remain separate."""
        _identifier(command_id); require_digest(expected_head)
        with self.runtime._read() as connection:
            _, envelope = self._load_compilation(connection, compilation_id)
            require(envelope["compiled"]["status"] == "compiled", "Unsupported/refused plans cannot be prepared")
            policy = self._policy(connection, envelope["command"]["policy_id"])
            spec = self._expected_spec(envelope)
            spec["branch_id"] = policy["branch_id"]
        payload = {**self._submission_payload(spec, envelope), "director_compilation_id": compilation_id}
        if prior := self.store._replay("execution.submitted", payload, command_id):
            return {**prior, "request_sha256": spec["request_sha256"], "command_replayed": True, "dispatch_authorized": False}
        with self.runtime._read() as connection:
            require(self.runtime._head(connection) == expected_head, "Expected event head is stale")
            self._validate_envelope(connection, envelope)
            require(not self.runtime._meta(connection, "paused"), "Coordinator is paused")
            require(self.runtime._budget(connection)["available_nano_usd"] >= 0, "Unresolved obligations exceed released authority")
        guarded = _PreparationRuntime(self.runtime.root, self, compilation_id, envelope, spec)
        executor = self._executor_factory(guarded)
        actual_sources = {name: hashlib.sha256(blob).hexdigest() for name, blob in executor._sources().items()}
        actual_environment, actual_runtime = executor._runtime_pin()
        require(actual_sources == spec["source_sha256"] and actual_environment == spec["runtime_environment"]
                and actual_runtime == spec["expected_runtime_digest"], "Installed local executor release differs from compiled policy")
        args = envelope["compiled"]["prepare"]
        result = executor.prepare(**args, branch_id=policy["branch_id"],
            investigator_id=envelope["command"]["identity"]["session_id"], expected_head=expected_head, command_id=command_id)
        require(result.get("compilation_id") == compilation_id and result["spec_id"] == "spec_" + digest(spec),
                "Prepared result differs from the compiled specification")
        return {**result, "compilation_id": compilation_id, "command_replayed": False, "dispatch_authorized": False}
