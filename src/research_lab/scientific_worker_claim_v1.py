"""Fixed per-call scientific claim gate over the original Runtime transaction.

No send, SDK, recovery attempt or global Runtime replacement. The trusted raw
Runtime remains a bypass until service/queue entrypoints adopt this successor.
"""
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest, specification_id
from .investigators import _identifier
from .runtime import Runtime
from .source_phase import source_map
from . import remote_intervention_records as records
from .scientific_execution_admission_v1 import (
    ScientificExecutionAdmission, ADMISSION, RELEASE as PREPARATION_RELEASE,
    SOURCE_FILES as PREPARATION_SOURCES)
from .investigation_modes_v1 import _state, _get, _check_scope

_CLAIM = Runtime.claim
RELEASE = "scientific.worker.release.v1:"
CLAIM = "scientific.worker.claim.v1:"
SOURCE_FILES = tuple(sorted(set(PREPARATION_SOURCES) | {"scientific_worker_claim_v1.py"}))


class _ClaimRuntime(Runtime):
    """Only the captured claim action may enter this fixed private view."""
    def __init__(self, owner, role, origin_id, execution_id, command_id):
        super().__init__(owner.runtime.root)
        self._owner, self._role, self._origin = owner, role, origin_id
        self._execution, self._command = execution_id, command_id

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed" and payload["execution_id"] == self._execution
                and kwargs.get("command_id") == self._command, "Fixed original claim only")
        def guarded(c):
            proof = self._owner._bound(c, self._role, self._origin, self._execution, self._command)
            result = action(c)  # Original pause, authority, budget, capacity and queued checks.
            require(result["attempt_id"] == proof["attempt_id"]
                    and result["spec_id"] == proof["scientific_spec_id"], "Original claim identity changed")
            require(self._owner.runtime._meta(c, CLAIM + self._execution) is None,
                    "Scientific claim already committed; no second permission")
            c.execute("INSERT INTO meta VALUES(?,?)", (CLAIM + self._execution, canonical_json(proof).decode()))
            return result
        # Preserve the exact original claim event/payload for worker admission.
        return self._owner.runtime._mutate(kind, payload, guarded, **kwargs)


class ScientificWorkerClaim:
    __slots__ = ("runtime", "admission", "_release_id", "_release_sha256")
    def __setattr__(self, name, value): raise AttributeError("Immutable scientific claim owner")
    def __init_subclass__(cls, **kw): raise TypeError("Closed scientific claim owner")

    @staticmethod
    def source_fingerprints():
        return source_map(Path(__file__).parent, SOURCE_FILES)

    @staticmethod
    def install_release(admission, release_id, *, preparation_release_id,
                        expected_head, command_id):
        require(type(admission) is ScientificExecutionAdmission, "Exact preparation admission required")
        _identifier(release_id); _identifier(preparation_release_id)
        pins = ScientificWorkerClaim.source_fingerprints()
        def action(c):
            admission.director._closed(); admission.followup._closed()
            original = admission.runtime._meta(c, PREPARATION_RELEASE + preparation_release_id)
            require(original == dict(schema_version=1, release_id=preparation_release_id,
                    source_sha256=admission.source_fingerprints()), "Installed exact preparation release required")
            require(Runtime.claim is _CLAIM and pins == ScientificWorkerClaim.source_fingerprints(),
                    "Claim implementation changed")
            body = dict(schema_version=1, release_id=release_id, source_sha256=pins,
                preparation_release_id=preparation_release_id, preparation_release_sha256=digest(original),
                resources=["cpu"], attempt_ordinal=1)
            old = admission.runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Immutable scientific claim release required")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return admission.runtime._mutate("scientific.worker.release.installed.v1",
            dict(release_id=release_id, preparation_release_id=preparation_release_id, source_sha256=pins),
            action, expected_head=expected_head, command_id=command_id)

    def __init__(self, admission, *, release_id, release_sha256):
        require(type(admission) is ScientificExecutionAdmission, "Exact preparation admission required")
        _identifier(release_id); require_digest(release_sha256)
        for k, v in dict(runtime=admission.runtime, admission=admission,
                         _release_id=release_id, _release_sha256=release_sha256).items():
            object.__setattr__(self, k, v)
        with self.runtime._read() as c: self._release(c)

    def _release(self, c):
        body = self.runtime._meta(c, RELEASE + self._release_id)
        require(type(body) is dict and set(body) == {"schema_version", "release_id", "source_sha256",
            "preparation_release_id", "preparation_release_sha256", "resources", "attempt_ordinal"}
            and body["schema_version"] == 1 and body["release_id"] == self._release_id
            and digest(body) == self._release_sha256 and body["source_sha256"] == self.source_fingerprints()
            and body["resources"] == ["cpu"] and type(body["attempt_ordinal"]) is int
            and body["attempt_ordinal"] == 1 and Runtime.claim is _CLAIM,
            "Installed current scientific claim release required")
        original = self.runtime._meta(c, PREPARATION_RELEASE + body["preparation_release_id"])
        require(original == dict(schema_version=1, release_id=body["preparation_release_id"],
                source_sha256=self.admission.source_fingerprints())
                and digest(original) == body["preparation_release_sha256"], "Preparation release changed")
        return body

    def _bound(self, c, role, origin_id, execution_id, command_id):
        release = self._release(c)
        self.admission.director._closed(); self.admission.followup._closed()
        admitted = self.runtime._meta(c, ADMISSION + execution_id)
        require(type(admitted) is dict and admitted.get("role") == role
                and admitted.get("execution_id") == execution_id, "Original scientific preparation admission required")
        gate = admitted["gate"]
        require(gate["release_id"] == release["preparation_release_id"], "Claim preparation release mismatch")
        if role == "training":
            original = records.require_compilation(self.runtime, c, origin_id)
            pointer = self.runtime._meta(c, records.PREPARED + origin_id)
            require(type(pointer) is dict and set(pointer) == records.POINTER_FIELDS,
                    "Original training preparation pointer required")
            compiled = original["envelope"]["compiled"]
            origin = original["envelope"]["owned"]["origin"]
            require(pointer["compilation_id"] == origin_id and pointer["session_id"] == origin["session_id"]
                    and pointer["branch_id"] == origin["branch_id"]
                    and pointer["envelope_sha256"] == original["pointer"]["envelope_sha256"]
                    and self.runtime._meta(c, records.EXECUTION + execution_id) == origin_id
                    and self.runtime._meta(c, records.WORK + compiled["semantic_work_sha256"]) == pointer,
                    "Training origin differs from admitted execution")
            command = c.execute("SELECT response FROM commands WHERE id=?", (pointer["prepare_command_id"],)).fetchone()
            require(command is not None, "Original preparation command required")
            event = records._event(c, json.loads(command[0])["head"])
            payload = {k: v for k, v in event["payload"].items() if k != "result"}
            require(set(payload) == {"compilation_id", "expected_version"}
                    and payload["compilation_id"] == origin_id, "Original preparation event required")
            records._command(c, pointer["prepare_command_id"], "remote.intervention.prepared", payload,
                dict(pointer, status="queued", deduplicated=False, dispatch_authorized=False, execution_queued=True))
            session_id = origin["session_id"]
        else:
            pointer, compiled, _ = self.admission.followup._retained(c, origin_id)
            session_id = compiled["investigator_id"]
        require(pointer["execution_id"] == execution_id, "Preparation execution mismatch")
        self.admission._retained_admission(c, pointer, gate, pointer["prepare_command_id"])
        run = self.runtime._row(c, "executions", execution_id)
        attempts = c.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["ordinal"] == 1
                and attempts[0]["id"] == pointer["attempt_id"] == admitted["attempt_id"]
                and attempts[0]["status"] == "queued" and run["status"] == "queued",
                "Only original first queued attempt is qualified; no recovery inheritance")
        spec = compiled["scientific_spec"]
        stored_spec = c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(stored_spec is not None and run["spec_id"] == pointer["scientific_spec_id"] == specification_id(spec)
                and json.loads(stored_spec[0]) == spec
                and run["resource"] == "cpu" and run["replication_of"] is None
                and run["investigator_id"] == session_id
                and run["original_reservation_nano_usd"] == pointer["reservation_nano_usd"]
                and pointer["worker_spec_sha256"] == compiled["worker_spec_sha256"] == digest(compiled["worker_spec"]),
                "Scientific work differs from original preparation")
        state, _ = self.admission.director.investigators._load(c, session_id)
        binding = dict(branch_id=gate["branch_id"], plan_digest=gate["plan_digest"], execution_id=execution_id)
        mode = _state(c, gate["branch_id"])
        require(state["branch_id"] == spec["branch_id"] == gate["branch_id"]
                and mode["mode"] == "Execution" and mode["plan_digest"] == gate["plan_digest"],
                "Scientific claim requires original accepted Execution plan")
        require(_get(c, "new:" + execution_id) is True and _get(c, "binding:" + execution_id) == binding,
                "Original scientific plan binding required")
        _check_scope(c, run, binding)
        return dict(schema_version=1, role=role, origin_id=origin_id, execution_id=execution_id,
            attempt_id=pointer["attempt_id"], scientific_spec_id=run["spec_id"],
            worker_spec_sha256=pointer["worker_spec_sha256"], pointer_sha256=digest(pointer),
            admission_sha256=digest(admitted), claim_command_id=command_id, mode_version=mode["version"],
            release_id=self._release_id, release_sha256=self._release_sha256)

    def claim(self, role, origin_id, execution_id, worker_id, *, lease_seconds,
              expected_head, command_id):
        require(role in {"training", "evaluation"}, "Exact scientific claim role required")
        for v in (origin_id, execution_id, command_id): _identifier(v)
        require_digest(expected_head)
        require(Runtime.claim is _CLAIM, "Original Runtime claim required")
        result = _CLAIM(_ClaimRuntime(self, role, origin_id, execution_id, command_id), execution_id,
            worker_id, lease_seconds=lease_seconds, expected_head=expected_head, command_id=command_id)
        # A command replay is a lookup, never renewed send permission; also keep
        # this lookup tied to its exact original fixed role/origin/release.
        with self.runtime._read() as c:
            proof = self.runtime._meta(c, CLAIM + execution_id)
            require(type(proof) is dict and proof["role"] == role and proof["origin_id"] == origin_id
                    and proof["claim_command_id"] == command_id and proof["release_id"] == self._release_id
                    and proof["release_sha256"] == self._release_sha256
                    and proof["attempt_id"] == result["attempt_id"], "Original scientific claim provenance required")
        return result
