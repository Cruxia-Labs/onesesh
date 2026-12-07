"""Closed owned-proposal compilation and atomic remote-work preparation.

Preparation reserves one new execution; it never claims, dispatches, retries,
accepts an external effect or publishes a model. Historical compilation and
preparation facts are separate from freshly checked current readiness.
"""
from __future__ import annotations

import json
import time
from functools import wraps

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .investigator_remote_tools import InvestigatorRemoteTools
from .investigators import _identifier
from .remote_catalog import RemoteCatalog
from .remote_intervention_compiler import compile_remote_training_proposal
from .remote_intervention_readset import ReadSet
from . import remote_intervention_records as records
from .runtime import Runtime

_SUBMIT = Runtime.submit
_OWNED = InvestigatorRemoteTools._owned_training_proposal
_PERMITTED_MODELS = InvestigatorRemoteTools._permitted_model_ids
_MODEL = RemoteCatalog.require_evaluation_model
MAX_ENVELOPE = 4 * 1024 * 1024


def _same(left, right):
    return canonical_json(left) == canonical_json(right)


def _public(method):
    @wraps(method)
    def guarded(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except ContractError:
            raise
        except Exception:
            raise ContractError("Remote intervention unavailable; no dispatch granted") from None
    return guarded


class _SubmissionRuntime(Runtime):
    """Reuse only Runtime.submit's fixed action in the existing transaction."""

    def __init__(self, runtime, connection, expected_payload):
        super().__init__(runtime.root)
        self._connection, self._expected_payload = connection, expected_payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "execution.submitted" and _same(payload, self._expected_payload),
                "Only the exact compiled new submission may join preparation")
        return action(self._connection)


class RemoteInterventionDirector:
    __slots__ = ("runtime", "investigators", "models")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote intervention director does not support subclasses")

    def __setattr__(self, name, value):
        raise AttributeError("Remote intervention collaborators are immutable")

    def __init__(self, runtime, *, investigators, models):
        require(type(self) is RemoteInterventionDirector and type(runtime) is Runtime
                and type(investigators) is InvestigatorRemoteTools and type(models) is RemoteCatalog
                and investigators.runtime is models.runtime is runtime and investigators.catalog.models is models,
                "Exact same-runtime remote investigator and catalog required")
        object.__setattr__(self, "runtime", runtime)
        object.__setattr__(self, "investigators", investigators)
        object.__setattr__(self, "models", models)

    @staticmethod
    def source_fingerprints():
        return records.source_fingerprints()

    def _closed(self):
        require(Runtime.submit is _SUBMIT and InvestigatorRemoteTools._owned_training_proposal is _OWNED
                and InvestigatorRemoteTools._permitted_model_ids is _PERMITTED_MODELS
                and RemoteCatalog.require_evaluation_model is _MODEL,
                "Closed implementation bindings changed")

    def _policy(self, connection, policy_id):
        value = self.runtime._meta(connection, records.POLICY + _identifier(policy_id))
        require(value is not None, "Explicit remote intervention policy required")
        policy = records.validate_policy(value)
        require(_same(policy["source_sha256"], self.source_fingerprints()), "Director source release changed")
        return policy

    @staticmethod
    def _insert(connection, key, value):
        raw = canonical_json(value).decode()
        prior = connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        require(prior is None or prior[0] == raw, "Immutable intervention record changed")
        connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (key, raw))

    def _metadata(self, connection, sha):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and type(row["size_bytes"]) is int and 0 < row["size_bytes"] <= 32 * 1024 * 1024,
                "Bounded registered artifact metadata required")
        return dict(row)

    def _policy_rows(self, connection, policy, *, allow_new_evaluation=False):
        self.runtime._row(connection, "branches", policy["branch_id"])
        for model_id in policy["parent_model_ids"]:
            self.runtime._row(connection, "models", model_id)
        selected = self.runtime._row(connection, "records", policy["hypothesis_id"])
        require(json.loads(selected["body"]).get("kind") in {"hypothesis", "revision"},
                "Retained hypothesis or revision declaration required")
        evaluation = policy["evaluation"]
        require(type(evaluation) is dict and set(evaluation) == {"specification_id", "specification"},
                "Exact evaluation declaration required")
        body = evaluation["specification"]
        require(type(body) is dict and set(body) == {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_policy_sha256"}
                and body["backend"] == "tiny_revision_v1" and body["evaluation_name"] == "dev"
                and evaluation["specification_id"] == "spec_" + digest(body), "Exact development-only evaluation identity required")
        for key in ("evaluation_identity", "data_sha256", "checker_policy_sha256"):
            require_digest(body[key])
        row = connection.execute("SELECT body FROM specifications WHERE id=?", (evaluation["specification_id"],)).fetchone()
        require(row is None and allow_new_evaluation or row is not None and _same(json.loads(row[0]), body),
                "Exact retained development evaluation declaration required")
        for sha in [policy["training"]["sha256"], evaluation["specification"]["data_sha256"], *policy["evidence_ids"]]:
            self._metadata(connection, sha)

    @_public
    def install_policy(self, policy_id, configuration, *, expected_head, command_id):
        """Trusted coordinator command, never an investigator capability."""
        self._closed(); _identifier(policy_id); _identifier(command_id); require_digest(expected_head)
        require(type(configuration) is dict and "policy_id" not in configuration and "schema_version" not in configuration,
                "Policy configuration must not supply envelope identities")
        policy = records.validate_policy(dict(schema_version=1, policy_id=policy_id, **configuration))
        require(_same(policy["source_sha256"], self.source_fingerprints()), "Exact reviewed source pins required")
        payload = dict(policy=policy)
        prior = self.investigators._replay("remote.intervention.policy_installed", payload, command_id)
        if prior is not None:
            with self.runtime._read() as connection:
                require(_same(self._policy(connection, policy_id), policy), "Policy replay changed")
            return dict(prior, command_replayed=True, dispatch_authorized=False)
        with self.runtime._read() as connection, ReadSet(connection) as reads:
            require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
            self._policy_rows(reads, policy, allow_new_evaluation=True)
            require(self.runtime._meta(reads, records.POLICY + policy_id) is None, "Policy ID already installed")
        def action(connection):
            self._closed(); reads.verify_current(connection)
            require(_same(policy["source_sha256"], self.source_fingerprints()), "Policy sources changed before commit")
            evaluation = policy["evaluation"]
            connection.execute("INSERT OR IGNORE INTO specifications VALUES(?,?)",
                               (evaluation["specification_id"], canonical_json(evaluation["specification"]).decode()))
            self._insert(connection, records.POLICY + policy_id, policy)
            return dict(policy_id=policy_id, policy_sha256=digest(policy), dispatch_authorized=False)
        return self.runtime._mutate("remote.intervention.policy_installed", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _snapshot(self, connection, command, expected_version):
        """Fresh, expensive ownership/model/financial checks outside writer."""
        self._closed()
        policy = self._policy(connection, command["policy_id"])
        identity = command["identity"]
        owned = _OWNED(self.investigators, connection, identity, command["receipt_sha256"], expected_version=expected_version)
        require(owned["current_projection"]["ready_boundary"], "Ready delivered proposal boundary required")
        owned = {key: owned[key] for key in ("proposal", "origin", "delivered_basis")}
        state, _ = self.investigators._load(connection, identity["session_id"])
        scope = self.investigators._scope(connection, state)
        require(scope["branch_id"] == policy["branch_id"] and command["mode"] in policy["modes"]
                and command["arm"] in policy["arms"], "Selected branch, mode or arm is not released")
        require(owned["proposal"]["parent_model_id"] in policy["parent_model_ids"], "Parent is outside director policy")
        self.investigators._provider_history(connection, state, settled=True)
        self.investigators._settled_tool_dependencies(connection, state)
        # These are deliberately additional to ordinary settled tool history.
        # That helper excludes scientific result/model obligations by design.
        for grant_id in self.investigators._grants(connection, state["session_id"]):
            _, view = self.investigators._grant(connection, state, scope, grant_id)
            self.investigators._settled_grant(connection, view)
        # Effective access is an append-only, historically bound grant, never
        # a rewritten scope. It is still separate from this policy's allowlist.
        for model_id in _PERMITTED_MODELS(self.investigators, connection, state, scope):
            self.investigators._settled_model_lineage(connection, model_id)
        require(not connection.execute("SELECT id FROM executions WHERE investigator_id=? AND status IN ('queued','dispatching','running','uncertain')",
                                       (state["session_id"],)).fetchone(), "Investigator has an outstanding execution")
        require(not self.runtime._meta(connection, "paused"), "Coordinator is paused")
        require(self.runtime._budget(connection)["available_nano_usd"] >= 0, "Unresolved financial obligations exceed authority")
        self._policy_rows(connection, policy)
        basis = owned["delivered_basis"]
        actual = {item["sha256"] for item in basis["actual_content_artifacts"]}
        require(set(policy["evidence_ids"]) <= actual, "Operator evidence was not delivered before the producing request")
        hypotheses = [item for item in basis["notebook_content"] if item["record_id"] == policy["hypothesis_id"]]
        require(hypotheses, "Operator hypothesis was not authored/read before the producing request")
        declaration = self.investigators._record_permitted(connection, scope, policy["hypothesis_id"])
        require(not declaration["needs_reassessment"], "Selected hypothesis requires reassessment")
        require(all(item["body_sha256"] == digest(json.loads(declaration["body"])) for item in hypotheses),
                "Original hypothesis content changed")
        parent = _MODEL(self.models, connection, owned["proposal"]["parent_model_id"])
        model, binding = parent["model"], parent["binding"]
        _, blob = self.investigators._registered(connection, model["verified_load_receipt"]["sha256"], visible=True)
        load = json.loads(blob)
        source = None
        if binding is not None:
            spec_id = "spec_" + load["scientific_association"]["scientific_spec_sha256"]
            row = connection.execute("SELECT body FROM specifications WHERE id=?", (spec_id,)).fetchone()
            require(row is not None, "Accepted producing scientific specification missing")
            source = json.loads(row[0])
            require(spec_id == "spec_" + digest(source), "Producing specification changed")
        identities = {model["payload"]["sha256"], model["verified_load_receipt"]["sha256"], policy["training"]["sha256"],
                      policy["evaluation"]["specification"]["data_sha256"], *policy["evidence_ids"]}
        if source is not None:
            identities.add(digest(binding))
            identities.update(ref["sha256"] for ref in source["inputs"])
            identities.update(ref["sha256"] for ref in source["intervention"]["evidence"])
            identities.add(source["intervention"]["training_data"]["sha256"])
        else:
            manifests = [value.split(":", 1)[1] for value in model["provenance"] if value.startswith("parent_manifest:")]
            require(len(manifests) == 1, "Imported parent manifest identity required")
            identities.add(manifests[0])
        registry = {sha: self._metadata(connection, sha) for sha in sorted(identities)}
        context = dict(schema_version=1, branch_id=policy["branch_id"], proposal_origin=owned["origin"],
            mode=command["mode"], arm=command["arm"],
            parent=dict(model=model, binding=binding, load_receipt=load, source_specification=source),
            artifacts=registry, training=policy["training"], evaluation=policy["evaluation"],
            hypothesis_id=policy["hypothesis_id"], evidence=policy["evidence_ids"], resources=policy["resources"],
            worker_release=policy["worker_release"], producer_policy=policy["producer_policy"])
        return policy, owned, context

    def _retain(self, connection, sha, raw, purpose):
        require(self.runtime.artifacts.verify(sha)["size_bytes"] == len(raw), "Compilation artifact bytes changed")
        prior = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        expected = dict(sha256=sha, size_bytes=len(raw), media_type="application/json", visibility=purpose, purpose=purpose)
        require(prior is None or dict(prior) == expected, "Compilation artifact cannot be reclassified")
        connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)", (sha, len(raw), "application/json", purpose, purpose))

    def _current(self, connection, retained):
        envelope = retained["envelope"]
        try:
            require(envelope["compiled"]["status"] == "compiled", "Refused or unsupported compilation cannot prepare")
            state, _ = self.investigators._load(connection, envelope["command"]["identity"]["session_id"])
            policy, owned, context = self._snapshot(connection, envelope["command"], state["version"])
            require(digest(policy) == envelope["policy_sha256"] and _same(owned, envelope["owned"])
                    and _same(context, envelope["context"]), "Compilation dependencies changed")
            self._preparation_gates(connection, envelope)
            ready = True
        except ContractError:
            ready = False
        return dict(current_preparable=ready, dispatch_authorized=False)

    def _preparation_gates(self, connection, envelope):
        """Finite current queue gates shared by status and preparation capture."""
        compiled = envelope["compiled"]
        require(compiled["status"] == "compiled", "Refused or unsupported compilation cannot prepare")
        require(self.runtime._meta(connection, records.PREPARED + envelope["compilation_id"]) is None
                and self.runtime._meta(connection, records.WORK + compiled["semantic_work_sha256"]) is None,
                "Numerical work is already prepared; no automatic replication")
        require(not connection.execute("SELECT id FROM executions WHERE spec_id=?", (compiled["scientific_spec_id"],)).fetchone(),
                "Existing specification execution cannot acquire new ownership")
        existing = connection.execute("SELECT body FROM specifications WHERE id=?", (compiled["scientific_spec_id"],)).fetchone()
        require(existing is None or _same(json.loads(existing[0]), compiled["scientific_spec"]), "Scientific specification changed")
        reservation = envelope["context"]["resources"]["max_cost_nusd"]
        require(type(reservation) is int and reservation > 0, "Positive worst-case reservation required")
        self._released_reservation(connection, reservation)
        return reservation

    def _released_reservation(self, connection, reservation):
        authority = self.runtime._meta(connection, "authority")
        require(not self.runtime._meta(connection, "paused") and type(authority) is dict
                and authority.get("released") is True and self.runtime._budget(connection)["available_nano_usd"] >= reservation,
                "Paused or insufficient released preparation authority")

    @_public
    def compile_draft(self, session_id, batch_version, call_id, *, receipt_sha256, policy_id, mode, arm,
                      expected_version, expected_head, command_id):
        self._closed(); _identifier(session_id); _identifier(policy_id); _identifier(command_id)
        require_digest(receipt_sha256); require_digest(expected_head)
        require(type(batch_version) is int and 0 < batch_version < expected_version <= 100000
                and type(expected_version) is int and type(call_id) is str and 0 < len(call_id) <= 800,
                "Exact delivered batch and current version required")
        command = dict(identity=dict(session_id=session_id, batch_version=batch_version, call_id=call_id),
                       receipt_sha256=receipt_sha256, policy_id=policy_id, mode=mode, arm=arm, expected_version=expected_version)
        prior = self.investigators._replay("remote.intervention.compiled", command, command_id)
        if prior is not None:
            with self.runtime._read() as connection:
                retained = records.require_compilation(self.runtime, connection, prior["compilation_id"])
                current = self._current(connection, retained)
            return dict(prior, command_replayed=True, current_readiness=current)
        with self.runtime.artifacts.capture_reads() as artifact_reads:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
                policy, owned, context = self._snapshot(reads, command, expected_version)
        compiled = compile_remote_training_proposal(owned["proposal"], trusted_context=context)
        base = dict(schema_version=1, kind="remote_intervention_compilation_v1", command=command,
                    policy_sha256=digest(policy), owned=owned, context=context, compiled=compiled)
        envelope = dict(base, compilation_id=records.compilation_id(base))
        records.validate_envelope(envelope)
        raw = canonical_json(envelope)
        require(len(raw) <= MAX_ENVELOPE, "Complete compilation exceeds retention bound")
        envelope_sha = self.runtime.artifacts.put(raw)
        status = records.compilation_status(envelope)
        status_raw = canonical_json(status)
        status_sha = self.runtime.artifacts.put(status_raw)
        pointer = dict(schema_version=1, envelope_sha256=envelope_sha, status_sha256=status_sha, compile_command_id=command_id)
        metrics = {}
        def action(connection):
            action_started = time.perf_counter()
            self._closed()
            started = time.perf_counter(); reads.verify_current(connection)
            metrics["sql_revalidation_seconds"] = time.perf_counter() - started
            verified = artifact_reads.verify_current()
            metrics["artifact_rehash_seconds"] = verified["wall_seconds"]
            require(_same(policy["source_sha256"], self.source_fingerprints()), "Compilation source changed before commit")
            self._retain(connection, envelope_sha, raw, "private_continuation")
            self._retain(connection, status_sha, status_raw, "evidence")
            self._insert(connection, records.COMPILATION + envelope["compilation_id"], pointer)
            metrics["action_body_seconds"] = time.perf_counter() - action_started
            return dict(status, status_sha256=status_sha)
        started = time.perf_counter()
        result = self.runtime._mutate("remote.intervention.compiled", command, action,
                                      expected_head=expected_head, command_id=command_id)
        metrics["total_mutate_including_lock_wait_seconds"] = time.perf_counter() - started
        return dict(result, command_replayed=False, operation_metrics=metrics)

    @_public
    def status(self, compilation_id):
        """No repair, execution or mutation; current readiness is not a grant."""
        self._closed()
        with self.runtime._read() as connection:
            retained = records.require_compilation(self.runtime, connection, compilation_id)
            prepared = self.runtime._meta(connection, records.PREPARED + compilation_id)
            return dict(retained["status"], prepared=prepared, current_readiness=self._current(connection, retained),
                        read_only=True, head=self.runtime._head(connection))

    @_public
    def prepare(self, compilation_id, *, expected_version, expected_head, command_id):
        """Atomic semantic claim, v2 execution and positive hold; never send."""
        self._closed(); _identifier(command_id); require_digest(expected_head)
        require(type(expected_version) is int and 0 < expected_version <= 100000, "Current session version required")
        payload = dict(compilation_id=compilation_id, expected_version=expected_version)
        prior = self.investigators._replay("remote.intervention.prepared", payload, command_id)
        if prior is not None:
            with self.runtime._read() as connection:
                retained = records.require_compilation(self.runtime, connection, compilation_id)
                pointer = self.runtime._meta(connection, records.PREPARED + compilation_id)
                require(pointer is not None and all(_same(prior[key], value) for key, value in pointer.items()),
                        "Preparation replay pointer changed")
                current = self._current(connection, retained)
                run = self.runtime._row(connection, "executions", pointer["execution_id"])
            return dict(prior, command_replayed=True, current_readiness=current, current_execution_status=run["status"],
                        dispatch_authorized=False)
        with self.runtime.artifacts.capture_reads() as artifact_reads:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
                retained = records.require_compilation(self.runtime, reads, compilation_id)
                envelope, policy = retained["envelope"], retained["policy"]
                compiled = envelope["compiled"]
                require(compiled["status"] == "compiled", "Refused or unsupported compilation cannot prepare")
                current_policy, owned, context = self._snapshot(reads, envelope["command"], expected_version)
                require(_same(policy, current_policy) and _same(owned, envelope["owned"])
                        and _same(context, envelope["context"]), "Compilation dependencies changed")
                reservation = self._preparation_gates(reads, envelope)
        metrics = {}
        def action(connection):
            action_started = time.perf_counter()
            self._closed()
            started = time.perf_counter(); reads.verify_current(connection)
            metrics["sql_revalidation_seconds"] = time.perf_counter() - started
            verified = artifact_reads.verify_current()
            metrics["artifact_rehash_seconds"] = verified["wall_seconds"]
            require(_same(policy["source_sha256"], self.source_fingerprints()), "Preparation source changed before commit")
            self._released_reservation(connection, reservation)
            submission = dict(spec=compiled["scientific_spec"], resource="cpu", reservation_nano_usd=reservation,
                              replication=False, investigator_id=owned["origin"]["session_id"], tool_call_id=None)
            joined = _SubmissionRuntime(self.runtime, connection, submission)
            result = _SUBMIT(joined, **submission)
            require(result.get("deduplicated") is False and result.get("attempt_id") is not None
                    and result["status"] == "queued", "An old execution cannot acquire a new preparation identity")
            pointer = dict(schema_version=1, compilation_id=compilation_id,
                envelope_sha256=retained["pointer"]["envelope_sha256"], policy_sha256=envelope["policy_sha256"],
                branch_id=owned["origin"]["branch_id"], session_id=owned["origin"]["session_id"],
                origin_sha256=digest(owned["origin"]), delivered_basis_sha256=digest(owned["delivered_basis"]),
                scientific_spec_id=compiled["scientific_spec_id"], scientific_spec_sha256=digest(compiled["scientific_spec"]),
                semantic_work_sha256=compiled["semantic_work_sha256"], worker_spec_sha256=compiled["worker_spec_sha256"],
                execution_id=result["execution_id"], attempt_id=result["attempt_id"], reservation_nano_usd=reservation,
                prepare_command_id=command_id)
            self._insert(connection, records.PREPARED + compilation_id, pointer)
            self._insert(connection, records.WORK + compiled["semantic_work_sha256"], pointer)
            self._insert(connection, records.SPEC + compiled["scientific_spec_id"], compilation_id)
            self._insert(connection, records.EXECUTION + result["execution_id"], compilation_id)
            metrics["action_body_seconds"] = time.perf_counter() - action_started
            return dict(pointer, status="queued", deduplicated=False, dispatch_authorized=False, execution_queued=True)
        started = time.perf_counter()
        result = self.runtime._mutate("remote.intervention.prepared", payload, action,
                                      expected_head=expected_head, command_id=command_id)
        metrics["total_mutate_including_lock_wait_seconds"] = time.perf_counter() - started
        return dict(result, command_replayed=False, operation_metrics=metrics)
