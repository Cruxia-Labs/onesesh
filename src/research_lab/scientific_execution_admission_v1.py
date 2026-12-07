"""Atomic accepted-plan admission for the original scientific preparations.

The two preparation bodies below transparently preserve the frozen originals'
readset, artifact, semantic-work, pointer and event contracts. This extension
does not authorize claims, dispatch, recovery, or scientific capability.
"""
from pathlib import Path
import time

from .contracts import canonical_json, digest, require, require_digest, specification_id
from .investigators import _identifier
from .runtime import Runtime
from .source_phase import source_map
from .remote_intervention_readset import ReadSet
from . import remote_intervention_records as records
from .remote_intervention_director import RemoteInterventionDirector, _SubmissionRuntime
from .remote_evaluation_followup_v1 import (
    RemoteEvaluationFollowup, _Submission, _insert, _same,
    PREPARED, SPEC, EVENT, FALSE_FLAGS, SOURCE_FILES as FOLLOWUP_SOURCES)
from .investigation_modes_v1 import _state, _get, _put, _plan, _check_scope

_SUBMIT = Runtime.submit
RELEASE = "scientific.execution.release.v1:"
ADMISSION = "scientific.execution.admission.v1:"
SOURCE_FILES = tuple(sorted(set(FOLLOWUP_SOURCES) | {
    "scientific_execution_admission_v1.py", "investigation_modes_v1.py", "investigator_plan_admission_v1.py",
    "coordinator_composition_v1.py"}))


class ScientificExecutionAdmission:
    __slots__ = ("runtime", "director", "followup")
    def __init_subclass__(cls, **kwargs):
        raise TypeError("Scientific admission cannot be subclassed")

    def __setattr__(self, name, value):
        raise AttributeError("Scientific admission graph is immutable")

    def __delattr__(self, name):
        raise AttributeError("Scientific admission graph is immutable")

    def __init__(self, director, followup):
        require(type(director) is RemoteInterventionDirector
                and type(followup) is RemoteEvaluationFollowup,
                "Exact scientific preparation collaborators required")
        require(type(director.runtime) is Runtime
                and director.runtime is followup.runtime
                and director.models is followup.models
                and director.investigators is followup.investigators,
                "One genuine scientific collaborator graph required")
        object.__setattr__(self, "runtime", director.runtime)
        object.__setattr__(self, "director", director)
        object.__setattr__(self, "followup", followup)

    @classmethod
    def from_composition(cls, graph, followup):
        from .coordinator_composition_v1 import CoordinatorComposition
        require(type(graph) is CoordinatorComposition, "Exact coordinator composition required")
        return cls(graph.director, followup)

    def source_fingerprints(self):
        return source_map(Path(__file__).parent, SOURCE_FILES)

    def install_release(self, release_id, *, expected_head, command_id):
        _identifier(release_id)
        body = dict(schema_version=1, release_id=release_id,
                    source_sha256=self.source_fingerprints())
        def action(c):
            self.director._closed(); self.followup._closed()
            require(body["source_sha256"] == self.source_fingerprints(), "Admission source changed")
            _insert(c, RELEASE + release_id, body)
            return body
        return self.runtime._mutate("scientific.execution.release.installed.v1", body, action,
                                    expected_head=expected_head, command_id=command_id)

    def _arguments(self, branch_id, plan_digest, mode_version, release_id):
        _identifier(branch_id); _identifier(release_id); require_digest(plan_digest)
        require(type(mode_version) is int and mode_version > 0, "Exact mode version required")
        return dict(branch_id=branch_id, plan_digest=plan_digest,
                    mode_version=mode_version, release_id=release_id)

    def _gate(self, c, gate, spec, resource, reservation, actual_branch):
        self.director._closed(); self.followup._closed()
        release = self.runtime._meta(c, RELEASE + gate["release_id"])
        require(type(release) is dict and release == dict(schema_version=1,
                release_id=gate["release_id"], source_sha256=self.source_fingerprints()),
                "Current installed scientific admission release required")
        require(actual_branch == gate["branch_id"] and spec.get("branch_id") == actual_branch,
                "Scientific branch differs from accepted plan")
        state = _state(c, actual_branch)
        require(state["mode"] == "Execution" and state["version"] == gate["mode_version"]
                and state["plan_digest"] == gate["plan_digest"], "Exact Execution mode and accepted plan required")
        plan = _get(c, "plan:" + gate["plan_digest"])
        require(plan is not None and _plan(plan)[1] == gate["plan_digest"], "Accepted plan changed")
        require(specification_id(spec) in plan["allowed_spec_ids"]
                and resource in plan["resources"]
                and reservation <= plan["max_reservation_nano_usd"], "Scientific work exceeds accepted plan")
        require(not self.runtime._meta(c, "paused"), "Paused: preparation refused")

    def _admit(self, c, result, pointer, gate, role, command_id):
        execution = result["execution_id"]
        require(_get(c, "new:" + execution) is None and _get(c, "binding:" + execution) is None,
                "Historical work cannot acquire scientific admission")
        binding = dict(branch_id=gate["branch_id"], plan_digest=gate["plan_digest"], execution_id=execution)
        run = self.runtime._row(c, "executions", execution)
        attempts = c.execute("SELECT ordinal,status FROM attempts WHERE execution_id=?", (execution,)).fetchall()
        require(run["status"] == "queued" and len(attempts) == 1
                and attempts[0]["ordinal"] == 1 and attempts[0]["status"] == "queued",
                "Only a new never-claimed execution can be admitted")
        _check_scope(c, run, binding)
        _put(c, "new:" + execution, True)
        _put(c, "binding:" + execution, binding)
        _insert(c, ADMISSION + execution, dict(schema_version=1, role=role, gate=gate,
            execution_id=execution, attempt_id=result["attempt_id"], pointer_sha256=digest(pointer),
            command_id=command_id, release_sha256=digest(self.runtime._meta(c, RELEASE + gate["release_id"]))))

    def _retained_admission(self, c, pointer, gate, command_id):
        admission = self.runtime._meta(c, ADMISSION + pointer["execution_id"])
        require(admission is not None and admission["gate"] == gate
                and admission["command_id"] == command_id, "No exact original scientific admission")
        require(admission["release_sha256"] == digest(self.runtime._meta(c, RELEASE + gate["release_id"])),
                "Retained scientific admission release changed")
        # Pointer arguments and command receipts are checked by each original
        # preparation path; no adoption of their pre-extension work is allowed.
        keys = set(pointer) - {"head", "status", "deduplicated", "dispatch_authorized", "execution_queued",
                              "start_authorized", "enrollment_authorized", "settlement_authorized",
                              "confirmation_released", "scientific_cycle_complete"}
        require(digest({k: pointer[k] for k in keys}) == admission["pointer_sha256"],
                "Scientific admission pointer changed")
        require(_get(c, "new:" + pointer["execution_id"]) is True
                and _get(c, "binding:" + pointer["execution_id"]) == dict(
                    branch_id=gate["branch_id"], plan_digest=gate["plan_digest"],
                    execution_id=pointer["execution_id"]), "Scientific admission binding changed")
        return admission

    def _replay_admission(self, result, gate, command_id):
        with self.runtime._read() as c:
            return self._retained_admission(c, result, gate, command_id)

    def prepare_training(self, compilation_id, *, expected_version, expected_head, command_id,
                         branch_id, plan_digest, mode_version, release_id):
        """Atomic semantic claim, v2 execution and positive hold; never send."""
        self.director._closed(); _identifier(command_id); require_digest(expected_head)
        require(type(expected_version) is int and 0 < expected_version <= 100000, "Current session version required")
        gate = self._arguments(branch_id, plan_digest, mode_version, release_id)
        payload = dict(compilation_id=compilation_id, expected_version=expected_version)
        prior = self.director.investigators._replay("remote.intervention.prepared", payload, command_id)
        if prior is not None:
            with self.runtime._read() as connection:
                retained = records.require_compilation(self.runtime, connection, compilation_id)
                pointer = self.runtime._meta(connection, records.PREPARED + compilation_id)
                require(pointer is not None and all(_same(prior[key], value) for key, value in pointer.items()),
                        "Preparation replay pointer changed")
                current = self.director._current(connection, retained)
                run = self.runtime._row(connection, "executions", pointer["execution_id"])
            self._replay_admission(prior, gate, command_id)
            return dict(prior, command_replayed=True, current_readiness=current, current_execution_status=run["status"],
                        dispatch_authorized=False)
        with self.runtime.artifacts.capture_reads() as artifact_reads:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
                retained = records.require_compilation(self.runtime, reads, compilation_id)
                envelope, policy = retained["envelope"], retained["policy"]
                compiled = envelope["compiled"]
                require(compiled["status"] == "compiled", "Refused or unsupported compilation cannot prepare")
                current_policy, owned, context = self.director._snapshot(reads, envelope["command"], expected_version)
                require(_same(policy, current_policy) and _same(owned, envelope["owned"])
                        and _same(context, envelope["context"]), "Compilation dependencies changed")
                reservation = self.director._preparation_gates(reads, envelope)
        metrics = {}
        def action(connection):
            action_started = time.perf_counter()
            self.director._closed()
            started = time.perf_counter(); reads.verify_current(connection)
            metrics["sql_revalidation_seconds"] = time.perf_counter() - started
            verified = artifact_reads.verify_current()
            metrics["artifact_rehash_seconds"] = verified["wall_seconds"]
            require(_same(policy["source_sha256"], self.director.source_fingerprints()), "Preparation source changed before commit")
            self.director._released_reservation(connection, reservation)
            self._gate(connection, gate, compiled["scientific_spec"], "cpu", reservation,
                       owned["origin"]["branch_id"])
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
            self.director._insert(connection, records.PREPARED + compilation_id, pointer)
            self.director._insert(connection, records.WORK + compiled["semantic_work_sha256"], pointer)
            self.director._insert(connection, records.SPEC + compiled["scientific_spec_id"], compilation_id)
            self.director._insert(connection, records.EXECUTION + result["execution_id"], compilation_id)
            self._admit(connection, result, pointer, gate, "training", command_id)
            metrics["action_body_seconds"] = time.perf_counter() - action_started
            return dict(pointer, status="queued", deduplicated=False, dispatch_authorized=False, execution_queued=True)
        started = time.perf_counter()
        result = self.runtime._mutate("remote.intervention.prepared", payload, action,
                                      expected_head=expected_head, command_id=command_id)
        metrics["total_mutate_including_lock_wait_seconds"] = time.perf_counter() - started
        self._replay_admission(result, gate, command_id)
        return dict(result, command_replayed=False, operation_metrics=metrics)

    def prepare_evaluation(self, compilation_id, model_id, policy_id, *, expected_head, command_id,
                           branch_id, plan_digest, mode_version, release_id):
        """One atomic new evaluation/positive hold, never a remote submission."""
        self.followup._closed(); require_digest(expected_head); _identifier(command_id)
        for value in (compilation_id, model_id, policy_id): _identifier(value)
        gate = self._arguments(branch_id, plan_digest, mode_version, release_id)
        arguments = dict(compilation_id=compilation_id, model_id=model_id, policy_id=policy_id)
        followup_id = "refup_" + digest(arguments)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                envelope, policy = self.followup._derive(reads, arguments)
                prior = self.runtime._meta(reads, PREPARED + followup_id)
                if prior is not None:
                    pointer, retained, run = self.followup._retained(reads, followup_id)
                    require(_same(retained, envelope), "Prior follow-up dependencies differ")
                    # Command ID reuse with a different request is never hidden
                    # by semantic idempotence.
                    command = reads.execute("SELECT request_hash FROM commands WHERE id=?", (command_id,)).fetchone()
                    require(command is None or command[0] == digest(dict(kind=EVENT, payload=arguments)), "Command ID was reused differently")
                    # A semantic duplicate is a read of the original admission,
                    # not a new admission for this caller's unused command ID.
                    self._retained_admission(reads, pointer, gate, pointer["prepare_command_id"])
                    return dict(pointer, status=run["status"], duplicate=True, execution_queued=False, head=self.runtime._head(reads), **FALSE_FLAGS)
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
                require(not self.runtime._meta(reads, "paused"), "Paused: evaluation preparation refused")
                authority = self.runtime._meta(reads, "authority")
                require(type(authority) is dict and authority.get("released") is True, "Separate released runtime budget required")
                require(self.runtime._meta(reads, SPEC + specification_id(envelope["scientific_spec"])) is None, "Scientific evaluation is already prepared under another policy")
                count = reads.execute("SELECT COUNT(*) FROM meta WHERE substr(key,1,?)=? AND json_extract(value,'$.policy_id')=?",
                    (len(PREPARED), PREPARED, policy_id)).fetchone()[0]
                require(count < policy["maximum_preparations"], "Explicit evaluation preparation allowance exhausted")
        raw = canonical_json(envelope); sha = self.runtime.artifacts.put(raw)
        fresh = False
        def action(connection):
            nonlocal fresh
            self.followup._closed(); reads.verify_current(connection); blobs.verify_current()
            require(_same(policy["source_sha256"], self.followup.source_fingerprints()), "Follow-up source changed before preparation")
            self._gate(connection, gate, envelope["scientific_spec"], "cpu",
                       policy["resources"]["max_cost_nano_usd"], envelope["scientific_spec"]["branch_id"])
            submission = dict(spec=envelope["scientific_spec"], resource="cpu", reservation_nano_usd=policy["resources"]["max_cost_nano_usd"],
                              replication=False, investigator_id=envelope["investigator_id"], tool_call_id=None)
            result = _SUBMIT(_Submission(self.runtime, connection, submission), **submission)
            require(result.get("deduplicated") is False and result.get("attempt_id") and result["status"] == "queued", "Existing work cannot acquire a new evaluation preparation")
            expected = (sha, len(raw), "application/json", "private_continuation", "private_continuation")
            existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
            require(existing is None or tuple(existing) == expected, "Follow-up envelope has conflicting artifact role")
            connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)", expected)
            pointer = dict(schema_version=1, followup_id=followup_id, envelope_sha256=sha, policy_id=policy_id,
                policy_sha256=digest(policy), compilation_id=compilation_id, model_id=model_id,
                scientific_spec_id=result["spec_id"], worker_spec_sha256=envelope["worker_spec_sha256"],
                execution_id=result["execution_id"], attempt_id=result["attempt_id"],
                reservation_nano_usd=submission["reservation_nano_usd"], prepare_command_id=command_id)
            _insert(connection, PREPARED + followup_id, pointer)
            _insert(connection, SPEC + result["spec_id"], followup_id)
            self._admit(connection, result, pointer, gate, "evaluation", command_id)
            fresh = True
            return dict(pointer, status="queued", execution_queued=True, **FALSE_FLAGS)
        result = self.runtime._mutate(EVENT, arguments, action, expected_head=expected_head, command_id=command_id)
        self._replay_admission(result, gate, command_id)
        return dict(result, duplicate=not fresh, execution_queued=fresh)

