"""Explicit development follow-up preparation; no enrollment, claim or send.

Derives the existing evaluator contract from committed compiler output and an
accepted, verified, settled learned checkpoint. A separate installed policy is
mandatory. No caller-supplied scientific JSON, model bytes or result is accepted.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .contracts import ContractError, canonical_json, digest, require, require_digest, specification_id
from .investigators import _identifier
from .investigator_remote_tools import InvestigatorRemoteTools
from .remote_admission import RemoteAdmission
from .remote_catalog import RemoteCatalog, MODEL
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from .remote_intervention_readset import ReadSet
from . import remote_intervention_records as records
from .remote_worker_contracts import validate_release, _descriptors, _slots, RESOURCE_KEYS
from .runtime import Runtime
from .source_phase import source_map


POLICY = "remote.evaluation.followup.policy.v1:"
PREPARED = "remote.evaluation.followup.prepared.v1:"
SPEC = "remote.evaluation.followup.spec.v1:"
EVENT = "remote.evaluation.followup.prepared"
FALSE_FLAGS = dict(dispatch_authorized=False, start_authorized=False, enrollment_authorized=False,
                   settlement_authorized=False, confirmation_released=False, scientific_cycle_complete=False)
FIELDS = {"schema_version", "policy_id", "source_sha256", "branch_id", "evaluation_specification_id",
          "worker_release_id", "worker_release_sha256", "catalog_release_id", "resources", "maximum_preparations"}
SOURCE_FILES = tuple(sorted(set(records.SOURCE_FILES) | {"remote_evaluation_followup_v1.py"}))
_SUBMIT = Runtime.submit
_COMPILATION = records.require_compilation
_IDENTITY = InvestigatorRemoteTools._model_identity
_SETTLED = InvestigatorRemoteTools._settled_model_lineage
_MODEL = RemoteCatalog.require_evaluation_model
_CATALOG_RELEASE = RemoteEvaluationCatalog._release
_WORKER_RELEASE = RemoteAdmission._release


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _plain(value):
    return records._plain(value)


def _insert(connection, key, value):
    require(connection.execute("SELECT 1 FROM meta WHERE key=?", (key,)).fetchone() is None, "Immutable follow-up identity already exists")
    connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


def _policy_shape(value):
    value = _plain(value)
    require(type(value) is dict and set(value) == FIELDS and type(value["schema_version"]) is int
            and value["schema_version"] == 1, "Exact follow-up policy required")
    for name in ("policy_id", "branch_id", "evaluation_specification_id", "worker_release_id", "catalog_release_id"):
        _identifier(value[name])
    require_digest(value["worker_release_sha256"])
    require(type(value["source_sha256"]) is dict and set(value["source_sha256"]) == set(SOURCE_FILES), "Exact follow-up source inventory required")
    for sha in value["source_sha256"].values(): require_digest(sha)
    require(type(value["maximum_preparations"]) is int and 1 <= value["maximum_preparations"] <= 256, "Bounded explicit preparation allowance required")
    resources = value["resources"]
    require(type(resources) is dict and set(resources) == RESOURCE_KEYS, "Exact separate evaluation resources required")
    require(all(type(item) is int and 0 < item <= 10**15 for item in resources.values()), "Positive exact evaluation resource bounds required")
    return value


class _Submission(Runtime):
    """Only the fixed original submit action joins the existing transaction."""
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root)
        self._connection, self._payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "execution.submitted" and _same(payload, self._payload), "Only exact follow-up submission may join")
        return action(self._connection)


class RemoteEvaluationFollowup:
    __slots__ = ("runtime", "investigators", "models", "evaluations", "admission")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Follow-up preparation does not support subclasses")

    def __setattr__(self, name, value):
        raise AttributeError("Follow-up collaborators are immutable")

    def __delattr__(self, name):
        raise AttributeError("Follow-up collaborators are immutable")

    def __init__(self, runtime, *, investigators, models, evaluations):
        require(type(runtime) is Runtime and type(investigators) is InvestigatorRemoteTools
                and type(models) is RemoteCatalog and type(evaluations) is RemoteEvaluationCatalog
                and investigators.runtime is models.runtime is evaluations.runtime is runtime
                and investigators.catalog is evaluations and evaluations.models is models,
                "Exact same-runtime investigator and catalog graph required")
        for key, value in dict(runtime=runtime, investigators=investigators, models=models, evaluations=evaluations,
                               admission=RemoteAdmission(runtime)).items():
            object.__setattr__(self, key, value)

    @staticmethod
    def source_fingerprints():
        return source_map(Path(__file__).resolve().parent, SOURCE_FILES)

    def _closed(self):
        require(Runtime.submit is _SUBMIT and records.require_compilation is _COMPILATION
                and InvestigatorRemoteTools._model_identity is _IDENTITY
                and InvestigatorRemoteTools._settled_model_lineage is _SETTLED
                and RemoteCatalog.require_evaluation_model is _MODEL
                and RemoteEvaluationCatalog._release is _CATALOG_RELEASE and RemoteAdmission._release is _WORKER_RELEASE,
                "Closed follow-up implementation changed")
        require(self.investigators.runtime is self.models.runtime is self.evaluations.runtime is self.admission.runtime is self.runtime
                and self.investigators.catalog is self.evaluations and self.evaluations.models is self.models,
                "Original same-runtime collaborators changed")

    def _policy_dependencies(self, connection, policy):
        require(_same(policy["source_sha256"], self.source_fingerprints()), "Reviewed follow-up sources changed")
        self.runtime._row(connection, "branches", policy["branch_id"])
        row = connection.execute("SELECT body FROM specifications WHERE id=?", (policy["evaluation_specification_id"],)).fetchone()
        require(row is not None, "Retained evaluation declaration required")
        evaluation = json.loads(row[0])
        require(type(evaluation) is dict and set(evaluation) == {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_policy_sha256"}
                and specification_id(evaluation) == policy["evaluation_specification_id"]
                and evaluation["backend"] == "tiny_revision_v1" and evaluation["evaluation_name"] == "dev", "Exact development declaration required")
        for field in ("evaluation_identity", "data_sha256", "checker_policy_sha256"): require_digest(evaluation[field])
        worker = _WORKER_RELEASE(self.admission, connection, policy["worker_release_id"], policy["worker_release_sha256"])
        worker = validate_release(worker)
        checker = _CATALOG_RELEASE(self.evaluations, connection, policy["catalog_release_id"])
        checker_policy = checker["verifier_profile"]["policy"]
        require("evaluate" in worker["operations"] and digest(checker_policy) == evaluation["checker_policy_sha256"], "Separate evaluator release/checker identity differs")
        for name, sha in checker_policy["source_sha256"].items():
            if name != "remote_evaluation_verification.py":
                require(worker["source_sha256"].get("research_lab/" + name) == sha, "Worker and independent checker source pins differ")
        require(all(policy["resources"][key] <= worker["caps"][key] for key in RESOURCE_KEYS), "Evaluation resources exceed separately installed release")
        self.evaluations._artifact(connection, evaluation["data_sha256"], purpose={"development"}, media="application/x-npz")
        return dict(evaluation=evaluation, worker_release=worker, catalog_release=checker)

    def _policy(self, connection, policy_id):
        _identifier(policy_id)
        retained = self.runtime._meta(connection, POLICY + policy_id)
        require(type(retained) is dict and set(retained) == {"policy", "installation_command_id"}, "Separately installed follow-up policy required")
        policy = _policy_shape(retained["policy"])
        require(policy["policy_id"] == policy_id, "Original policy identity differs")
        records._command(connection, retained["installation_command_id"], "remote.evaluation.followup.policy_installed",
            dict(policy=policy), dict(policy_id=policy_id, policy_sha256=digest(policy), **FALSE_FLAGS))
        return policy, self._policy_dependencies(connection, policy)

    def install_policy(self, policy_id, configuration, *, expected_head, command_id):
        """Trusted explicit policy installation; never inferred from a proposal."""
        self._closed(); _identifier(policy_id); _identifier(command_id); require_digest(expected_head)
        require(type(configuration) is dict and "policy_id" not in configuration and "schema_version" not in configuration,
                "Policy configuration must not supply envelope identities")
        policy = _policy_shape(dict(schema_version=1, policy_id=policy_id, **configuration))
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                self._policy_dependencies(reads, policy)
                original = self.runtime._meta(reads, POLICY + policy_id)
                if original is not None:
                    require(_same(original, dict(policy=policy, installation_command_id=command_id)), "Policy ID already installed differently")
                    self._policy(reads, policy_id)
                    return dict(policy_id=policy_id, policy_sha256=digest(policy), duplicate=True, head=self.runtime._head(reads), **FALSE_FLAGS)
                require(self.runtime._head(reads) == expected_head, "Expected event head is stale")
        def action(connection):
            self._closed(); reads.verify_current(connection); blobs.verify_current()
            require(_same(policy["source_sha256"], self.source_fingerprints()), "Follow-up source changed before installation")
            _insert(connection, POLICY + policy_id, dict(policy=policy, installation_command_id=command_id))
            return dict(policy_id=policy_id, policy_sha256=digest(policy), **FALSE_FLAGS)
        return self.runtime._mutate("remote.evaluation.followup.policy_installed", dict(policy=policy), action,
                                    expected_head=expected_head, command_id=command_id)

    def _derive(self, connection, arguments):
        policy, releases = self._policy(connection, arguments["policy_id"])
        retained = _COMPILATION(self.runtime, connection, arguments["compilation_id"])
        envelope, compiled = retained["envelope"], retained["envelope"]["compiled"]
        require(compiled["status"] == "compiled", "Only committed supported compilation has a follow-up")
        followup = compiled["evaluation_followup"]
        require(followup["requires_separate_accepted_catalog_model_and_evaluation_authority"] is True
                and followup["specification_id"] == policy["evaluation_specification_id"]
                and _same(followup["specification"], releases["evaluation"]), "Compiled follow-up is outside separate policy")
        publication_id = self.runtime._meta(connection, MODEL + arguments["model_id"])
        identity, guarded, origin = _IDENTITY(self.investigators, connection, publication_id)
        model, binding = guarded["model"], guarded["binding"]
        require(model["id"] == arguments["model_id"] and binding is not None
                and identity["checkpoint_name"] == followup["checkpoint_selection"]
                and origin["branch_id"] == envelope["context"]["branch_id"] == policy["branch_id"],
                "Exact adopted follow-up checkpoint and branch required")
        _SETTLED(self.investigators, connection, model["id"])
        _, load_blob = self.evaluations._artifact(connection, model["verified_load_receipt"]["sha256"],
            purpose={"load_receipt"}, media="application/json", ref=model["verified_load_receipt"])
        load = json.loads(load_blob)
        owned = load["scientific_association"]["owned_proposal"]
        require(load["publication_id"] == identity["publication_id"] and load["acceptance_id"] == identity["acceptance_id"]
                and owned["compilation_id"] == arguments["compilation_id"]
                and owned["envelope_sha256"] == retained["pointer"]["envelope_sha256"]
                and owned["policy_sha256"] == envelope["policy_sha256"]
                and owned["semantic_work_sha256"] == compiled["semantic_work_sha256"]
                and owned["worker_spec_sha256"] == compiled["worker_spec_sha256"]
                and _same(origin, envelope["owned"]["origin"])
                and identity["scientific_spec_sha256"] == digest(compiled["scientific_spec"]), "Model is not produced by this exact owned compilation")
        worker = releases["worker_release"]
        require(worker["runtime_sha256"] == model["runtime_digest"] == binding["runtime_digest"], "Exact evaluation producer runtime required")
        refs = dict(evaluation_data=followup["data"], training_data=compiled["scientific_spec"]["intervention"]["training_data"], checkpoint=model["payload"])
        descriptors = []
        for name, ref in sorted(refs.items()):
            purpose, media = ({"development"}, "application/x-npz") if name == "evaluation_data" else (
                ({"training"}, "application/x-npz") if name == "training_data" else ({"checkpoint", "model"}, "application/x-pytorch"))
            row, _ = self.evaluations._artifact(connection, ref["sha256"], purpose=purpose, media=media, ref=ref)
            descriptors.append(dict(name=name, path=name + ".artifact", role=row["visibility"], sha256=row["sha256"], size_bytes=row["size_bytes"]))
        params = dict(evaluation_name="dev", evaluation_identity=followup["specification"]["evaluation_identity"],
                      training_identity=binding["training_data_digest"], expected_binding=binding)
        spec = dict(schema_version=1, kind="remote_operator_evaluation_v1", branch_id=policy["branch_id"], model_id=model["id"],
            evaluation_name="dev", evaluation_identity=params["evaluation_identity"], evaluation_data=followup["data"],
            checker_policy_sha256=followup["specification"]["checker_policy_sha256"], parameters=params, inputs=descriptors)
        context = dict(schema_version=1, kind="remote_catalog_evaluation_v1", scientific_spec_sha256=digest(spec),
            branch_id=policy["branch_id"], model_id=model["id"], evaluation_name="dev", evaluation_identity=params["evaluation_identity"],
            evaluation_data_sha256=followup["data"]["sha256"], checker_policy_sha256=spec["checker_policy_sha256"])
        outputs = [dict(name="evaluation", path="evaluation.json", role="development"), dict(name="predictions", path="predictions.npz", role="development")]
        _descriptors(descriptors, worker["caps"], inputs=True); _slots("evaluate", outputs, worker["caps"]["output_files"])
        worker_spec = dict(schema_version=1, release_sha256=digest(worker), backend="tiny_revision_v1", runtime_sha256=worker["runtime_sha256"],
            operation="evaluate", parameters=params, inputs=descriptors, outputs=outputs, resources=policy["resources"])
        return dict(schema_version=1, kind="remote_evaluation_followup_v1", arguments=arguments, policy_sha256=digest(policy),
            source_sha256=policy["source_sha256"], compilation_envelope_sha256=retained["pointer"]["envelope_sha256"],
            model_identity=identity, scientific_spec=spec, scientific_context=context, worker_spec=worker_spec,
            worker_spec_sha256=digest(worker_spec), worker_release_id=worker["release_id"],
            catalog_release_id=policy["catalog_release_id"], investigator_id=origin["session_id"]), policy

    def _retained(self, connection, followup_id):
        _identifier(followup_id)
        pointer = self.runtime._meta(connection, PREPARED + followup_id)
        require(type(pointer) is dict and set(pointer) == {"schema_version", "followup_id", "envelope_sha256", "policy_id", "policy_sha256",
                "compilation_id", "model_id", "scientific_spec_id", "worker_spec_sha256", "execution_id", "attempt_id", "reservation_nano_usd", "prepare_command_id"},
                "Exact retained follow-up preparation required")
        envelope = records._artifact(self.runtime, connection, pointer["envelope_sha256"])
        args = envelope["arguments"]
        require(pointer["schema_version"] == 1 and followup_id == pointer["followup_id"] == "refup_" + digest(args)
                and pointer["policy_id"] == args["policy_id"] and pointer["model_id"] == args["model_id"]
                and pointer["compilation_id"] == args["compilation_id"] and pointer["policy_sha256"] == envelope["policy_sha256"]
                and pointer["worker_spec_sha256"] == digest(envelope["worker_spec"]) == envelope["worker_spec_sha256"]
                and pointer["scientific_spec_id"] == specification_id(envelope["scientific_spec"])
                and self.runtime._meta(connection, SPEC + pointer["scientific_spec_id"]) == followup_id, "Follow-up identities changed")
        result = dict(pointer, status="queued", execution_queued=True, **FALSE_FLAGS)
        records._command(connection, pointer["prepare_command_id"], EVENT, args, result)
        run = self.runtime._row(connection, "executions", pointer["execution_id"])
        attempt = self.runtime._row(connection, "attempts", pointer["attempt_id"])
        row = connection.execute("SELECT body FROM specifications WHERE id=?", (pointer["scientific_spec_id"],)).fetchone()
        require(row is not None and _same(json.loads(row[0]), envelope["scientific_spec"])
                and run["spec_id"] == pointer["scientific_spec_id"] and run["resource"] == "cpu" and run["replication_of"] is None
                and run["investigator_id"] == envelope["investigator_id"]
                and run["original_reservation_nano_usd"] == pointer["reservation_nano_usd"] == envelope["worker_spec"]["resources"]["max_cost_nano_usd"]
                and attempt["execution_id"] == run["id"] and attempt["ordinal"] == 1
                and attempt["reservation_nano_usd"] == pointer["reservation_nano_usd"], "Original queued execution differs")
        return pointer, envelope, run

    def prepared(self, followup_id):
        """Private inert handoff: unsigned worker spec/context, never a claim."""
        self._closed()
        with self.runtime._read() as connection:
            pointer, envelope, run = self._retained(connection, followup_id)
            current, _ = self._derive(connection, envelope["arguments"])
            require(_same(current, envelope), "Original follow-up dependencies changed")
            return dict(pointer=pointer, envelope=envelope, current_execution_status=run["status"],
                read_only=True, execution_queued=False, head=self.runtime._head(connection), **FALSE_FLAGS)

    def prepare(self, compilation_id, model_id, policy_id, *, expected_head, command_id):
        """One atomic new evaluation/positive hold, never a remote submission."""
        self._closed(); require_digest(expected_head); _identifier(command_id)
        for value in (compilation_id, model_id, policy_id): _identifier(value)
        arguments = dict(compilation_id=compilation_id, model_id=model_id, policy_id=policy_id)
        followup_id = "refup_" + digest(arguments)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as connection, ReadSet(connection) as reads:
                envelope, policy = self._derive(reads, arguments)
                prior = self.runtime._meta(reads, PREPARED + followup_id)
                if prior is not None:
                    pointer, retained, run = self._retained(reads, followup_id)
                    require(_same(retained, envelope), "Prior follow-up dependencies differ")
                    # Command ID reuse with a different request is never hidden
                    # by semantic idempotence.
                    command = reads.execute("SELECT request_hash FROM commands WHERE id=?", (command_id,)).fetchone()
                    require(command is None or command[0] == digest(dict(kind=EVENT, payload=arguments)), "Command ID was reused differently")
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
            self._closed(); reads.verify_current(connection); blobs.verify_current()
            require(_same(policy["source_sha256"], self.source_fingerprints()), "Follow-up source changed before preparation")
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
            fresh = True
            return dict(pointer, status="queued", execution_queued=True, **FALSE_FLAGS)
        result = self.runtime._mutate(EVENT, arguments, action, expected_head=expected_head, command_id=command_id)
        return dict(result, duplicate=not fresh, execution_queued=fresh)
