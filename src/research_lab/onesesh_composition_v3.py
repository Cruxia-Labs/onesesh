"""Opt-in accepted-plan worker turns. Not the Exploration director path."""
import hashlib
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, specification_id
from .onesesh_composition_v2 import OneSeshCompositionV2, _Dispatch as _V2Dispatch
from .investigation_modes_v1 import _state, _get, _put, _check_scope, _plan
from .provider_execution import EXECUTION_PREFIX
from . import investigator_plan_admission_v1 as adaptive

RELEASE = "onesesh.composition.release.v3:"
INTENT = "onesesh.mode.preparation.v3:"
ADMISSION = "onesesh.mode.admission.v3:"
DISPATCH = "onesesh.mode.dispatch.v3:"


class _Dispatch(_V2Dispatch):
    def __init__(self, owner):
        super().__init__(owner._base)
        self.mode_owner = owner

    def _bound(self, c, binding, *, queued=False):
        result = super()._bound(c, binding, queued=queued)
        self.mode_owner._validated(c)
        admission = self.runtime._meta(c, ADMISSION + binding["execution_id"])
        require(admission is not None, "No v3 preparation admission")
        intent = self.runtime._meta(c, INTENT + admission["intent_id"])
        require(intent is not None and digest(intent) == admission["intent_sha256"], "Preparation intent changed")
        require(intent["release_sha256"] == self.mode_owner._release_sha256
                and admission["execution_id"] == binding["execution_id"]
                and admission["attempt_id"] == binding["attempt_id"], "Admission identity changed")
        state, _ = self.store._load(c, binding["session_id"])
        require(state["branch_id"] == intent["branch_id"] and binding["session_id"] == intent["session_id"], "Investigator branch mismatch")
        expected = dict(branch_id=intent["branch_id"], plan_digest=intent["plan_digest"], execution_id=binding["execution_id"])
        require(_get(c, "binding:" + binding["execution_id"]) == expected, "Original accepted plan binding changed")
        mode = _state(c, intent["branch_id"])
        require(mode["mode"] == "Execution" and mode["plan_digest"] == intent["plan_digest"], "Worker claim requires original accepted Execution plan")
        plan = _get(c, "plan:" + intent["plan_digest"])
        if plan is not None and plan.get("schema_version") == 2:
            spec = json.loads(c.execute("SELECT body FROM specifications WHERE id=?",
                (self.runtime._row(c, "executions", binding["execution_id"])["spec_id"],)).fetchone()[0])
            self.mode_owner._validate_adaptive(c, plan, state, spec, intent)
        _check_scope(c, self.runtime._row(c, "executions", binding["execution_id"]), expected)
        proof = dict(admission=admission, release_id=self.mode_owner._release_id, release_sha256=self.mode_owner._release_sha256,
                     execution_id=binding["execution_id"], attempt_id=binding["attempt_id"], mode_version=mode["version"])
        require(self.runtime._meta(c, DISPATCH + binding["execution_id"]) is None, "Mode dispatch already retained")
        c.execute("INSERT INTO meta VALUES(?,?)", (DISPATCH + binding["execution_id"], canonical_json(proof).decode()))
        return result


class OneSeshCompositionV3:
    """Explicit autonomous-worker facade; original graph remains trusted code."""
    __slots__ = ("_base", "_release_id", "_release_sha256")
    def __setattr__(self, name, value): raise AttributeError("Immutable mode composition")
    def __init_subclass__(cls, **kwargs): raise TypeError("No composition subclasses")

    def __init__(self, base, *, release_id, release_sha256):
        require(type(base) is OneSeshCompositionV2, "Exact v2 composition required")
        for key, value in (("_base", base), ("_release_id", release_id), ("_release_sha256", release_sha256)):
            object.__setattr__(self, key, value)

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**OneSeshCompositionV2.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("onesesh_composition_v3.py", "investigation_modes_v1.py", "investigator_plan_admission_v1.py")}}

    @staticmethod
    def install_release(base, release_id, *, source_sha256, expected_head, command_id):
        require(type(base) is OneSeshCompositionV2, "Exact v2 composition required")
        runtime = base._graph.runtime
        body = dict(release_id=release_id, source_sha256=source_sha256, base_release_id=base._release_id,
                    base_release_sha256=base._release_sha256)
        def action(c):
            base._validated(c)
            require(source_sha256 == OneSeshCompositionV3.source_fingerprints(), "Exact v3 source pins required")
            require(runtime._meta(c, RELEASE + release_id) in (None, body), "Immutable release")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body))
        return runtime._mutate("onesesh.v3.release", body, action, expected_head=expected_head, command_id=command_id)

    def _validated(self, c):
        body = self._base._graph.runtime._meta(c, RELEASE + self._release_id)
        require(body is not None and digest(body) == self._release_sha256
                and body["source_sha256"] == self.source_fingerprints()
                and body["base_release_id"] == self._base._release_id
                and body["base_release_sha256"] == self._base._release_sha256, "Mode composition pins changed")
        self._base._validated(c)
        return body

    def _adaptive_facts(self, c, state, intent):
        graph = self._base._graph
        return dict(policy=graph.provider._policy(c, intent["policy_id"]),
            scope_sha256=digest(graph.investigators._scope(c, state)),
            consumer_release_sha256=digest(graph.investigators._release(c, state["release_id"])),
            composition_release_id=self._release_id, composition_release_sha256=self._release_sha256)

    def _validate_adaptive(self, c, plan, state, spec, intent):
        require(spec["release_source_digest"] == digest(self._base._graph.investigators.source_fingerprints()),
                "Derived request consumer source differs")
        adaptive.validate_turn(plan, spec=spec, max_output_tokens=intent["max_output_tokens"],
            **self._adaptive_facts(c, state, intent))

    def prepare(self, session_id, policy_id, *, branch_id, plan_digest, expected_mode_version,
                expected_version, max_output_tokens, command_id, system=None, expected_head=None):
        """Commit an intent before original submit; never adopt old queued jobs."""
        require(isinstance(command_id, str) and bool(command_id), "Stable preparation command required")
        runtime = self._base._graph.runtime
        intent_id = digest(dict(release=self._release_sha256, command_id=command_id))
        inner = "onesesh-v3-prepare:" + intent_id
        intent = dict(session_id=session_id, policy_id=policy_id, branch_id=branch_id, plan_digest=plan_digest,
                      expected_mode_version=expected_mode_version, expected_version=expected_version,
                      max_output_tokens=max_output_tokens, system_sha256=digest(system), inner_command=inner,
                      release_sha256=self._release_sha256)
        with runtime._read() as c:
            existing = runtime._meta(c, INTENT + intent_id)
        candidate = None if existing is not None else self._base._graph.investigators.prepare_request(
            session_id, expected_version=expected_version, max_output_tokens=max_output_tokens, system=system)
        def begin(c):
            self._validated(c)
            state, _ = self._base._graph.investigators._load(c, session_id)
            mode = _state(c, branch_id)
            require(state["branch_id"] == branch_id and state["version"] == expected_version, "Wrong investigation branch/version")
            require(mode["mode"] == "Execution" and mode["plan_digest"] == plan_digest
                    and mode["version"] == expected_mode_version, "Exact accepted Execution plan required")
            plan = _get(c, "plan:" + plan_digest)
            policy = self._base._graph.provider._policy(c, policy_id)
            require(plan is not None and _plan(plan)[1] == plan_digest and candidate is not None
                    and "investigator" in plan["resources"]
                    and policy["reservation_nano_usd"] <= plan["max_reservation_nano_usd"], "Preparation outside accepted plan")
            require(c.execute("SELECT 1 FROM commands WHERE id=?", (inner + ":submit",)).fetchone() is None, "Cannot adopt earlier submission")
            require(runtime._meta(c, INTENT + intent_id) is None, "Preparation identity exists")
            if plan.get("schema_version") == 2:
                self._validate_adaptive(c, plan, state, candidate["spec"], intent)
                adaptive.allocate(c, plan_digest=plan_digest, branch_id=branch_id,
                    intent_id=intent_id, intent=intent, spec=candidate["spec"],
                    **self._adaptive_facts(c, state, intent))
            else:
                require(specification_id(candidate["spec"]) in plan["allowed_spec_ids"], "Preparation outside accepted plan")
            c.execute("INSERT INTO meta VALUES(?,?)", (INTENT + intent_id, canonical_json(intent).decode()))
            return dict(intent_id=intent_id)
        runtime._mutate("onesesh.v3.prepare_intent", intent, begin, expected_head=expected_head, command_id=command_id + ":intent")
        job = self._base.prepare(session_id, policy_id, expected_version=expected_version,
            max_output_tokens=max_output_tokens, system=system, command_id=inner)
        def finish(c):
            self._validated(c)
            require(runtime._meta(c, INTENT + intent_id) == intent, "Intent changed")
            row = c.execute("SELECT response,request_hash FROM commands WHERE id=?", (inner + ":submit",)).fetchone()
            require(row is not None, "Original submit receipt missing")
            submitted = json.loads(row[0])
            require(submitted.get("deduplicated") is False and submitted.get("execution_id") == job["execution_id"]
                    and submitted.get("attempt_id") == job["attempt_id"], "Only this intent's new execution is admissible")
            binding = runtime._meta(c, EXECUTION_PREFIX + job["execution_id"])
            require(binding is not None and binding["session_id"] == session_id
                    and binding["request_session_version"] == expected_version, "Original provider preparation mismatch")
            state, _ = self._base._graph.investigators._load(c, session_id)
            require(state["branch_id"] == branch_id, "Provider branch changed")
            run = runtime._row(c, "executions", job["execution_id"])
            attempt = runtime._row(c, "attempts", job["attempt_id"])
            spec = json.loads(c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            expected_submit = dict(kind="execution.submitted", payload=dict(spec=spec, resource="investigator",
                reservation_nano_usd=run["original_reservation_nano_usd"], replication=False,
                investigator_id=session_id, tool_call_id=None))
            require(row["request_hash"] == digest(expected_submit), "Original submit identity mismatch")
            require(run["status"] == attempt["status"] == "queued" and attempt["ordinal"] == 1, "Never-claimed execution required")
            accepted = dict(branch_id=branch_id, plan_digest=plan_digest, execution_id=job["execution_id"])
            plan = _get(c, "plan:" + plan_digest)
            if plan is not None and plan.get("schema_version") == 2:
                adaptive.bind(c, execution_id=job["execution_id"], attempt_id=job["attempt_id"],
                    intent_id=intent_id, plan_digest=plan_digest)
            _check_scope(c, run, accepted)
            require(_get(c, "binding:" + job["execution_id"]) is None, "No replacement plan binding")
            _put(c, "new:" + job["execution_id"], True)
            _put(c, "binding:" + job["execution_id"], accepted)
            admission = dict(intent_id=intent_id, intent_sha256=digest(intent), execution_id=job["execution_id"], attempt_id=job["attempt_id"])
            c.execute("INSERT INTO meta VALUES(?,?)", (ADMISSION + job["execution_id"], canonical_json(admission).decode()))
            return job
        return runtime._mutate("onesesh.v3.prepared", dict(intent_id=intent_id, job=job), finish, command_id=command_id + ":finish")

    def reserve(self, *args, **kwargs): return self._base.reserve(*args, **kwargs)
    def start(self, *args, **kwargs): return self._base.start(*args, **kwargs)
    def append(self, *args, **kwargs): return self._base.append(*args, **kwargs)
    def bind(self, *args, **kwargs): return self._base.bind(*args, **kwargs)
    def dispatch(self, execution_id, *, policy_sha256, allow_send=False):
        return _Dispatch(self).dispatch(execution_id, policy_sha256=policy_sha256, allow_send=allow_send)
    def collect(self, execution_id): return self._base.collect(execution_id)
    def acknowledge(self, *args, **kwargs): return self._base.acknowledge(*args, **kwargs)
