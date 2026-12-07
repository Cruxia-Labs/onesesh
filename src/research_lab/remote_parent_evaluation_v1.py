"""Distinct unchanged-parent baseline preparation over original Runtime methods.

An actual owned training compilation supplies the question/session and exact
development declaration. It is an association, NOT a claim that training
produced the imported parent. This module neither claims nor dispatches work.
The separate consumer can claim only this new retained origin. Frozen learned
follow-up, finite-stage and fixed-role ownership releases are not modified.
"""
from pathlib import Path
import json

from .contracts import canonical_json, digest, require, require_digest, specification_id
from .investigators import _identifier
from .investigator_remote_tools import InvestigatorRemoteTools
from .remote_admission import RemoteAdmission
from .remote_catalog import RemoteCatalog
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from .remote_evaluation_followup_v1 import _Submission, _insert, _same, FALSE_FLAGS
from .remote_intervention_readset import ReadSet
from . import remote_intervention_records as records
from .remote_worker_contracts import RESOURCE_KEYS, validate_release, _descriptors, _slots
from .investigation_modes_v1 import _state, _get, _put, _plan, _check_scope
from .runtime import Runtime
from .source_phase import source_map

POLICY = "remote.parent.evaluation.policy.v1:"
PREPARED = "remote.parent.evaluation.prepared.v1:"
SPEC = "remote.parent.evaluation.spec.v1:"
ADMISSION = "remote.parent.evaluation.admission.v1:"
EVENT = "remote.parent.evaluation.prepared.v1"
INSTALL = "remote.parent.evaluation.policy.installed.v1"
FIELDS = {"schema_version", "policy_id", "source_sha256", "branch_id", "evaluation_specification_id",
          "worker_release_id", "worker_release_sha256", "catalog_release_id", "resources", "maximum_preparations"}
SOURCE_FILES = tuple(sorted(set(records.SOURCE_FILES) | {"remote_parent_evaluation_v1.py",
    "parent_evaluation_claim_v1.py", "remote_evaluation_followup_v1.py", "investigation_modes_v1.py",
    "investigator_plan_admission_v1.py"}))
_SUBMIT = Runtime.submit
_COMPILATION = records.require_compilation
_MODEL = RemoteCatalog.require_evaluation_model
_MANIFEST = RemoteCatalog._parent_manifest
_CATALOG_RELEASE = RemoteEvaluationCatalog._release
_WORKER_RELEASE = RemoteAdmission._release
_ACCESS = InvestigatorRemoteTools._model_access
_SETTLED = InvestigatorRemoteTools._settled_model_lineage


def _policy_shape(value):
    value = records._plain(value)
    require(type(value) is dict and set(value) == FIELDS and type(value["schema_version"]) is int
            and value["schema_version"] == 1, "Exact parent-evaluation policy required")
    for key in ("policy_id", "branch_id", "evaluation_specification_id", "worker_release_id", "catalog_release_id"):
        _identifier(value[key])
    require_digest(value["worker_release_sha256"])
    require(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == set(SOURCE_FILES),
            "Exact parent-evaluation source closure required")
    for sha in value["source_sha256"].values(): require_digest(sha)
    require(type(value["maximum_preparations"]) is int and 1 <= value["maximum_preparations"] <= 256,
            "Bounded separate baseline allowance required")
    require(type(value["resources"]) is dict and set(value["resources"]) == RESOURCE_KEYS
            and all(type(v) is int and 0 < v <= 10**15 for v in value["resources"].values()),
            "Positive exact baseline resource bounds required")
    return value


class RemoteParentEvaluationV1:
    """Closed policy/plan-bound baseline producer; no generic spec input."""
    __slots__ = ("runtime", "investigators", "models", "evaluations", "admission")
    def __init_subclass__(cls, **kwargs): raise TypeError("Closed parent-evaluation producer")
    def __setattr__(self, name, value): raise AttributeError("Immutable parent-evaluation graph")
    def __delattr__(self, name): raise AttributeError("Immutable parent-evaluation graph")

    def __init__(self, runtime, *, investigators, models, evaluations):
        require(type(runtime) is Runtime and type(investigators) is InvestigatorRemoteTools
                and type(models) is RemoteCatalog and type(evaluations) is RemoteEvaluationCatalog
                and investigators.runtime is models.runtime is evaluations.runtime is runtime
                and investigators.catalog is evaluations and evaluations.models is models,
                "Exact original same-Runtime parent-evaluation graph required")
        for name, value in dict(runtime=runtime, investigators=investigators, models=models,
                evaluations=evaluations, admission=RemoteAdmission(runtime)).items():
            object.__setattr__(self, name, value)

    @staticmethod
    def source_fingerprints():
        return source_map(Path(__file__).resolve().parent, SOURCE_FILES)

    def _closed(self):
        require(Runtime.submit is _SUBMIT and records.require_compilation is _COMPILATION
                and RemoteCatalog.require_evaluation_model is _MODEL and RemoteCatalog._parent_manifest is _MANIFEST
                and RemoteEvaluationCatalog._release is _CATALOG_RELEASE and RemoteAdmission._release is _WORKER_RELEASE
                and InvestigatorRemoteTools._model_access is _ACCESS
                and InvestigatorRemoteTools._settled_model_lineage is _SETTLED,
                "Original baseline dependencies changed")
        require(self.investigators.runtime is self.models.runtime is self.evaluations.runtime is self.admission.runtime is self.runtime
                and self.investigators.catalog is self.evaluations and self.evaluations.models is self.models,
                "Original baseline graph changed")

    def _dependencies(self, c, policy):
        self._closed()
        require(policy["source_sha256"] == self.source_fingerprints(), "Parent-evaluation source changed")
        self.runtime._row(c, "branches", policy["branch_id"])
        row = c.execute("SELECT body FROM specifications WHERE id=?", (policy["evaluation_specification_id"],)).fetchone()
        require(row is not None, "Retained development declaration required")
        evaluation = json.loads(row[0])
        require(type(evaluation) is dict and set(evaluation) == {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_policy_sha256"}
                and specification_id(evaluation) == policy["evaluation_specification_id"]
                and evaluation["backend"] == "tiny_revision_v1" and evaluation["evaluation_name"] == "dev",
                "Exact development-only baseline declaration required")
        for name in ("evaluation_identity", "data_sha256", "checker_policy_sha256"): require_digest(evaluation[name])
        worker = validate_release(_WORKER_RELEASE(self.admission, c, policy["worker_release_id"], policy["worker_release_sha256"]))
        catalog = _CATALOG_RELEASE(self.evaluations, c, policy["catalog_release_id"])
        checker = catalog["verifier_profile"]["policy"]
        require("evaluate" in worker["operations"] and worker["backend"] == "tiny_revision_v1"
                and digest(checker) == evaluation["checker_policy_sha256"], "Exact evaluator/checker release required")
        for name, sha in checker["source_sha256"].items():
            if name != "remote_evaluation_verification.py":
                require(worker["source_sha256"].get("research_lab/" + name) == sha, "Worker/checker source differs")
        require(all(policy["resources"][key] <= worker["caps"][key] for key in RESOURCE_KEYS), "Baseline resources exceed worker caps")
        data, _ = self.evaluations._artifact(c, evaluation["data_sha256"], purpose={"development"}, media="application/x-npz")
        return evaluation, worker, data

    def _policy(self, c, policy_id):
        _identifier(policy_id)
        retained = self.runtime._meta(c, POLICY + policy_id)
        require(type(retained) is dict and set(retained) == {"policy", "installation_command_id"}, "Installed parent-evaluation policy required")
        policy = _policy_shape(retained["policy"])
        require(policy["policy_id"] == policy_id, "Original baseline policy identity differs")
        records._command(c, retained["installation_command_id"], INSTALL, dict(policy=policy),
            dict(policy_id=policy_id, policy_sha256=digest(policy), **FALSE_FLAGS))
        return policy, self._dependencies(c, policy)

    def install_policy(self, policy_id, configuration, *, expected_head, command_id):
        """Trusted separate policy installation, never inferred from model prose."""
        self._closed(); _identifier(policy_id); _identifier(command_id); require_digest(expected_head)
        require(type(configuration) is dict and not ({"policy_id", "schema_version"} & set(configuration)), "Policy body cannot supply its identities")
        policy = _policy_shape(dict(schema_version=1, policy_id=policy_id, **configuration))
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                self._dependencies(reads, policy)
                old = self.runtime._meta(reads, POLICY + policy_id)
                if old is not None:
                    require(_same(old, dict(policy=policy, installation_command_id=command_id)), "Immutable baseline policy differs")
                    self._policy(reads, policy_id)
                    return dict(policy_id=policy_id, policy_sha256=digest(policy), duplicate=True, head=self.runtime._head(reads), **FALSE_FLAGS)
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
        def action(c):
            self._closed(); reads.verify_current(c); blobs.verify_current()
            require(policy["source_sha256"] == self.source_fingerprints(), "Baseline source changed before policy commit")
            _insert(c, POLICY + policy_id, dict(policy=policy, installation_command_id=command_id))
            return dict(policy_id=policy_id, policy_sha256=digest(policy), **FALSE_FLAGS)
        return self.runtime._mutate(INSTALL, dict(policy=policy), action, expected_head=expected_head, command_id=command_id)

    def _derive(self, c, arguments):
        policy, (evaluation, worker, data) = self._policy(c, arguments["policy_id"])
        original = _COMPILATION(self.runtime, c, arguments["compilation_id"])
        envelope, compiled = original["envelope"], original["envelope"]["compiled"]
        require(compiled["status"] == "compiled", "Actual supported owned intervention compilation required")
        followup, origin = compiled["evaluation_followup"], envelope["owned"]["origin"]
        require(origin["branch_id"] == envelope["context"]["branch_id"] == policy["branch_id"]
                and followup["requires_separate_accepted_catalog_model_and_evaluation_authority"] is True
                and followup["specification_id"] == policy["evaluation_specification_id"]
                and _same(followup["specification"], evaluation), "Baseline must share the original intervention development/checker identity")
        model_id = compiled["scientific_spec"]["parent_model_id"]
        require(model_id == envelope["owned"]["proposal"]["parent_model_id"] == envelope["context"]["parent"]["model"]["id"],
                "Exact proposed immediate parent required")
        guarded = _MODEL(self.models, c, model_id); model = guarded["model"]
        require(guarded["binding"] is None and guarded["reference_kind"] == "unchanged_parent"
                and guarded["verification_kind"] == "imported_parent_load_v1" and model["parents"] == []
                and model["trainable_scope"] == [] and _same(model, envelope["context"]["parent"]["model"]),
                "Only the exact verified unchanged imported parent is a baseline")
        state, _ = self.investigators._load(c, origin["session_id"])
        scope = self.investigators._scope(c, state)
        require(state["branch_id"] == scope["branch_id"] == policy["branch_id"], "Baseline owner branch changed")
        _ACCESS(self.investigators, c, state, scope, model_id, version=origin["request_session_version"])
        _SETTLED(self.investigators, c, model_id)
        self.investigators._provider_history(c, state, settled=True)
        self.investigators._settled_tool_dependencies(c, state)
        for grant_id in self.investigators._grants(c, state["session_id"]):
            _, view = self.investigators._grant(c, state, scope, grant_id)
            self.investigators._settled_grant(c, view)
        require(model["runtime_digest"] == worker["runtime_sha256"], "Exact unchanged-parent producer runtime required")
        manifests = [value.split(":", 1)[1] for value in model["provenance"] if value.startswith("parent_manifest:")]
        require(len(manifests) == 1, "Exactly one unchanged-parent manifest required")
        manifest, _ = _MANIFEST(self.models, c, manifests[0])
        checkpoint, _ = self.evaluations._artifact(c, model["payload"]["sha256"], purpose={"checkpoint", "model"},
            media="application/x-pytorch", ref=model["payload"])
        data_ref = dict(sha256=data["sha256"], size_bytes=data["size_bytes"], media_type=data["media_type"], visibility=data["visibility"], schema_version=1)
        require(_same(data_ref, followup["data"]), "Original development reference differs")
        descriptors = [dict(name=name, path=name + ".artifact", role=row["visibility"], sha256=row["sha256"], size_bytes=row["size_bytes"])
            for name, row in sorted(dict(evaluation_data=data, parent_checkpoint=checkpoint, parent_manifest=manifest).items())]
        params = dict(evaluation_name="dev", evaluation_identity=evaluation["evaluation_identity"])
        spec = dict(schema_version=1, kind="remote_operator_evaluation_v1", branch_id=policy["branch_id"], model_id=model_id,
            evaluation_name="dev", evaluation_identity=params["evaluation_identity"], evaluation_data=data_ref,
            checker_policy_sha256=evaluation["checker_policy_sha256"], parameters=params, inputs=descriptors)
        context = dict(schema_version=1, kind="remote_catalog_evaluation_v1", scientific_spec_sha256=digest(spec), branch_id=policy["branch_id"],
            model_id=model_id, evaluation_name="dev", evaluation_identity=params["evaluation_identity"], evaluation_data_sha256=data_ref["sha256"],
            checker_policy_sha256=spec["checker_policy_sha256"])
        outputs = [dict(name="evaluation", path="evaluation.json", role="development"), dict(name="predictions", path="predictions.npz", role="development")]
        _descriptors(descriptors, worker["caps"], inputs=True); _slots("evaluate", outputs, worker["caps"]["output_files"])
        worker_spec = dict(schema_version=1, release_sha256=digest(worker), backend="tiny_revision_v1", runtime_sha256=worker["runtime_sha256"],
            operation="evaluate", parameters=params, inputs=descriptors, outputs=outputs, resources=policy["resources"])
        return dict(schema_version=1, kind="remote_parent_evaluation_v1", arguments=arguments, policy_sha256=digest(policy),
            source_sha256=policy["source_sha256"], compilation_envelope_sha256=original["pointer"]["envelope_sha256"],
            association="unchanged_baseline_for_owned_intervention_not_produced_by_it", proposal_origin=origin,
            model_identity=dict(model_id=model_id, model_sha256=digest(model), parent_manifest_sha256=manifest["sha256"],
                payload_sha256=checkpoint["sha256"], load_receipt_sha256=model["verified_load_receipt"]["sha256"],
                tensor_digest=model["tensor_digest"], runtime_digest=model["runtime_digest"], reference_kind="unchanged_parent"),
            scientific_spec=spec, scientific_context=context, worker_spec=worker_spec, worker_spec_sha256=digest(worker_spec),
            worker_release_id=worker["release_id"], catalog_release_id=policy["catalog_release_id"], investigator_id=origin["session_id"]), policy

    def _gate(self, c, gate, envelope, *, exact_version):
        require(type(gate) is dict and set(gate) == {"branch_id", "plan_digest", "mode_version"}, "Exact baseline plan gate required")
        _identifier(gate["branch_id"]); require_digest(gate["plan_digest"])
        require(type(gate["mode_version"]) is int and gate["mode_version"] > 0, "Exact baseline mode version required")
        spec = envelope["scientific_spec"]; mode = _state(c, gate["branch_id"])
        require(spec["branch_id"] == gate["branch_id"] and mode["mode"] == "Execution"
                and mode["plan_digest"] == gate["plan_digest"] and (not exact_version or mode["version"] == gate["mode_version"]),
                "Baseline requires original accepted Execution plan and mode")
        plan = _get(c, "plan:" + gate["plan_digest"])
        require(plan is not None and _plan(plan)[1] == gate["plan_digest"] and specification_id(spec) in plan["allowed_spec_ids"]
                and "cpu" in plan["resources"] and envelope["worker_spec"]["resources"]["max_cost_nano_usd"] <= plan["max_reservation_nano_usd"],
                "Baseline exceeds accepted exact plan scope")
        require(not self.runtime._meta(c, "paused"), "Paused: baseline preparation or claim refused")
        return mode

    def _retained(self, c, origin_id):
        pointer = self.runtime._meta(c, PREPARED + _identifier(origin_id))
        fields = {"schema_version", "origin_id", "envelope_sha256", "policy_id", "policy_sha256", "compilation_id", "model_id",
                  "scientific_spec_id", "worker_spec_sha256", "execution_id", "attempt_id", "reservation_nano_usd", "prepare_command_id", "gate"}
        require(type(pointer) is dict and set(pointer) == fields and pointer["schema_version"] == 1, "Exact original parent-evaluation pointer required")
        envelope = records._artifact(self.runtime, c, pointer["envelope_sha256"]); args = envelope["arguments"]
        require(set(args) == {"compilation_id", "policy_id"} and pointer["origin_id"] == origin_id == "rparent_" + digest(args)
                and pointer["compilation_id"] == args["compilation_id"] and pointer["policy_id"] == args["policy_id"]
                and pointer["policy_sha256"] == envelope["policy_sha256"] and pointer["model_id"] == envelope["model_identity"]["model_id"]
                and pointer["scientific_spec_id"] == specification_id(envelope["scientific_spec"])
                and pointer["worker_spec_sha256"] == envelope["worker_spec_sha256"] == digest(envelope["worker_spec"])
                and self.runtime._meta(c, SPEC + pointer["scientific_spec_id"]) == origin_id, "Original baseline identities changed")
        records._command(c, pointer["prepare_command_id"], EVENT, dict(**args, gate=pointer["gate"]),
            dict(pointer, status="queued", execution_queued=True, **FALSE_FLAGS))
        admitted = self.runtime._meta(c, ADMISSION + pointer["execution_id"])
        require(admitted == dict(schema_version=1, origin_id=origin_id, pointer_sha256=digest(pointer), gate=pointer["gate"],
                prepare_command_id=pointer["prepare_command_id"]), "Original baseline admission changed")
        binding = dict(branch_id=pointer["gate"]["branch_id"], plan_digest=pointer["gate"]["plan_digest"], execution_id=pointer["execution_id"])
        require(_get(c, "new:" + pointer["execution_id"]) is True and _get(c, "binding:" + pointer["execution_id"]) == binding,
                "Original baseline plan binding changed")
        run = self.runtime._row(c, "executions", pointer["execution_id"]); attempt = self.runtime._row(c, "attempts", pointer["attempt_id"])
        row = c.execute("SELECT body FROM specifications WHERE id=?", (pointer["scientific_spec_id"],)).fetchone()
        require(row is not None and _same(json.loads(row[0]), envelope["scientific_spec"])
                and run["spec_id"] == pointer["scientific_spec_id"] and run["resource"] == "cpu" and run["replication_of"] is None
                and run["investigator_id"] == envelope["investigator_id"] and run["original_reservation_nano_usd"] == pointer["reservation_nano_usd"]
                == envelope["worker_spec"]["resources"]["max_cost_nano_usd"] and attempt["execution_id"] == run["id"]
                and attempt["ordinal"] == 1 and attempt["reservation_nano_usd"] == pointer["reservation_nano_usd"], "Original baseline execution changed")
        return pointer, envelope, run

    def prepared(self, origin_id):
        """Historical original receipt only; never renewed claim or send permission."""
        self._closed()
        with self.runtime._read() as c:
            pointer, envelope, run = self._retained(c, origin_id)
            return dict(pointer=pointer, envelope=envelope, current_execution_status=run["status"], read_only=True,
                        current_readiness="not_checked_historical_receipt",
                        head=self.runtime._head(c), execution_queued=False, **FALSE_FLAGS)

    def proposal(self, compilation_id, policy_id):
        """Current unsigned baseline contract for exact-plan review, not execution."""
        self._closed()
        for value in (compilation_id, policy_id): _identifier(value)
        with self.runtime._read() as c:
            envelope, _ = self._derive(c, dict(compilation_id=compilation_id, policy_id=policy_id))
            return dict(envelope=envelope, scientific_spec_id=specification_id(envelope["scientific_spec"]),
                read_only=True, head=self.runtime._head(c), execution_queued=False, **FALSE_FLAGS)

    def prepare(self, compilation_id, policy_id, *, branch_id, plan_digest, mode_version, expected_head, command_id):
        """Atomic original submit, positive hold and same-transaction plan binding."""
        self._closed(); require_digest(expected_head); _identifier(command_id)
        for value in (compilation_id, policy_id, branch_id): _identifier(value)
        args = dict(compilation_id=compilation_id, policy_id=policy_id)
        gate = dict(branch_id=branch_id, plan_digest=plan_digest, mode_version=mode_version)
        payload = dict(**args, gate=gate); origin_id = "rparent_" + digest(args)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                prior = self.runtime._meta(reads, PREPARED + origin_id)
                if prior is not None:
                    pointer, _, run = self._retained(reads, origin_id)
                    require(_same(pointer["gate"], gate), "Original baseline gate differs")
                    used = reads.execute("SELECT request_hash FROM commands WHERE id=?", (command_id,)).fetchone()
                    require(used is None or used[0] == digest(dict(kind=EVENT, payload=payload)), "Command ID was reused differently")
                    return dict(pointer, status=run["status"], duplicate=True, execution_queued=False, head=self.runtime._head(reads), **FALSE_FLAGS)
                envelope, policy = self._derive(reads, args)
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
                self._gate(reads, gate, envelope, exact_version=True)
                require(self.runtime._meta(reads, SPEC + specification_id(envelope["scientific_spec"])) is None, "Baseline science is already prepared")
                count = reads.execute("SELECT COUNT(*) FROM meta WHERE substr(key,1,?)=? AND json_extract(value,'$.policy_id')=?",
                    (len(PREPARED), PREPARED, policy_id)).fetchone()[0]
                require(count < policy["maximum_preparations"], "Separate baseline allowance exhausted")
        raw = canonical_json(envelope); sha = self.runtime.artifacts.put(raw); fresh = False
        def action(c):
            nonlocal fresh
            self._closed(); reads.verify_current(c); blobs.verify_current()
            require(policy["source_sha256"] == self.source_fingerprints(), "Baseline source changed before commit")
            self._gate(c, gate, envelope, exact_version=True)
            submission = dict(spec=envelope["scientific_spec"], resource="cpu", reservation_nano_usd=policy["resources"]["max_cost_nano_usd"],
                              replication=False, investigator_id=envelope["investigator_id"], tool_call_id=None)
            result = _SUBMIT(_Submission(self.runtime, c, submission), **submission)
            require(result.get("deduplicated") is False and result.get("attempt_id") and result["status"] == "queued", "Existing execution cannot acquire parent origin")
            expected = (sha, len(raw), "application/json", "private_continuation", "private_continuation")
            old = c.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
            require(old is None or tuple(old) == expected, "Baseline envelope role conflict")
            c.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)", expected)
            pointer = dict(schema_version=1, origin_id=origin_id, envelope_sha256=sha, policy_id=policy_id, policy_sha256=digest(policy),
                compilation_id=compilation_id, model_id=envelope["model_identity"]["model_id"], scientific_spec_id=result["spec_id"],
                worker_spec_sha256=envelope["worker_spec_sha256"], execution_id=result["execution_id"], attempt_id=result["attempt_id"],
                reservation_nano_usd=submission["reservation_nano_usd"], prepare_command_id=command_id, gate=gate)
            require(_get(c, "new:" + result["execution_id"]) is None and _get(c, "binding:" + result["execution_id"]) is None,
                    "Historical execution cannot acquire baseline admission")
            _put(c, "new:" + result["execution_id"], True)
            binding = dict(branch_id=branch_id, plan_digest=plan_digest, execution_id=result["execution_id"])
            _check_scope(c, self.runtime._row(c, "executions", result["execution_id"]), binding)
            _put(c, "binding:" + result["execution_id"], binding)
            _insert(c, PREPARED + origin_id, pointer); _insert(c, SPEC + result["spec_id"], origin_id)
            _insert(c, ADMISSION + result["execution_id"], dict(schema_version=1, origin_id=origin_id, pointer_sha256=digest(pointer), gate=gate,
                prepare_command_id=command_id))
            fresh = True
            return dict(pointer, status="queued", execution_queued=True, **FALSE_FLAGS)
        result = self.runtime._mutate(EVENT, payload, action, expected_head=expected_head, command_id=command_id)
        return dict(result, duplicate=not fresh, execution_queued=fresh)
