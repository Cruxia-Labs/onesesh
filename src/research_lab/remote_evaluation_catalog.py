"""Private development evaluation publication from an authenticated remote effect.

The fixed runner verifies arrays outside the coordinator transaction. This
catalog joins that result to current effect/model authority and the original
branch-scoped operator specification. Reads never invoke the runner. Billing is
a separately checked live projection, not scientific identity or send authority.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import json
from pathlib import Path
import re

from .contracts import ArtifactRef, ContractError, EvaluationResult, canonical_json, digest
from .learning_catalog import _provenance_value
from .remote_acceptance import RemoteAcceptance, _source
from .remote_catalog import RemoteCatalog
from .remote_evaluation_verification import RemoteEvaluationVerifier, snapshot_sha256
from .remote_evaluation_runner import RemoteEvaluationRunner, validate_report
from .remote_verifier_broker_runners_v1 import RemoteEvaluationBrokerRunner
from .remote_verifier_broker_runners_v2 import RemoteEvaluationBrokerRunner as QualifiedEvaluationRunner
from .broker_endpoint_authority_v1 import BrokerEndpointAuthority, TOPOLOGY
from .runtime import Runtime

RELEASE = "remote.evaluation.release.v1:"
PUBLICATION = "remote.evaluation.publication.v1:"
ADOPTION = "remote.evaluation.adoption.v1:"
RESULT = "remote.evaluation.result.v1:"
RAW = "remote.evaluation.raw.v1:"
REFUSAL = "Remote evaluation catalog refused; inspect private original model, effect and scientific evidence"
FALSE_FLAGS = dict(dispatch_authorized=False, settlement_authorized=False,
                   reservation_released=False, confirmation_released=False)
LIMITATIONS = [
    "Development evaluation on bounded synthetic worlds; no general capability or scientific advantage is established.",
    "FP64 metrics were independently recomputed from accepted predictions and exact-array oracle labels.",
    "The checker does not rerun model inference; execution provenance relies on the authenticated effect and fixed worker.",
    "Submitted operator scientific specification; no investigator-owned proposal or delivery is established.",
    "Financial obligations are checked separately; this catalog neither settles costs nor grants transport or continuation.",
    "Confirmation evaluation and its visibility release require a separate reviewed contract.",
]


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _plain(value):
    return json.loads(canonical_json(value))


def _digest(value):
    _need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _identifier(value):
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", value) is not None)


def _insert(connection, key, value):
    _need(connection.execute("SELECT 1 FROM meta WHERE key=?", (key,)).fetchone() is None)
    connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


class _PublicationRuntime(Runtime):
    """Only exact artifact registration actions may join the outer writer."""
    def __init__(self, runtime, connection, allowed):
        super().__init__(runtime.root)
        self.connection, self.allowed = connection, list(allowed)

    def _mutate(self, kind, payload, action, **kwargs):
        _need(self.allowed and (kind, payload) == self.allowed.pop(0) and not kwargs.get("command_id"))
        return action(self.connection)


_ACCEPT = RemoteAcceptance.require_accepted
_MODEL = RemoteCatalog.require_evaluation_model
_PROFILE = RemoteEvaluationRunner.profile
_VERIFY = RemoteEvaluationRunner.verify
_REPORT = validate_report
_BROKER_PROFILE = RemoteEvaluationBrokerRunner.profile
_BROKER_VERIFY = RemoteEvaluationBrokerRunner.verify
_BROKER_BINDING = RemoteEvaluationBrokerRunner.broker_binding
_QUALIFIED_PROFILE = QualifiedEvaluationRunner.profile
_QUALIFIED_VERIFY = QualifiedEvaluationRunner.verify
_QUALIFIED_BINDING = QualifiedEvaluationRunner.broker_binding
_QUALIFIED_ADMISSION = QualifiedEvaluationRunner.endpoint_admission
_ENDPOINT_METHODS = {name: getattr(BrokerEndpointAuthority, name) for name in
    ("read", "request", "begin", "require_claim", "retain_publication", "require_publication")}


class RemoteEvaluationCatalog:
    """Closed coordinator facade; caller reports and execution callbacks are absent."""
    __slots__ = ("runtime", "acceptance", "models", "runner", "endpoint_authority", "endpoint_admission_id")

    def __setattr__(self, name, value):
        raise AttributeError("Remote evaluation catalog is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote evaluation catalog is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote evaluation catalog does not support subclasses")

    @_safe
    def __init__(self, runtime, *, acceptance, models, runner, endpoint_authority=None, endpoint_admission_id=None):
        _need(type(self) is RemoteEvaluationCatalog and type(runtime) is Runtime
              and type(acceptance) is RemoteAcceptance and acceptance.runtime is runtime
              and type(models) is RemoteCatalog and models.runtime is runtime
              and type(runner) in {RemoteEvaluationRunner, RemoteEvaluationBrokerRunner, QualifiedEvaluationRunner})
        if type(runner) is QualifiedEvaluationRunner:
            _need(type(endpoint_authority) is BrokerEndpointAuthority and endpoint_authority.runtime is runtime)
            _need(all(getattr(BrokerEndpointAuthority, name) is method for name, method in _ENDPOINT_METHODS.items()))
            endpoint_authority.read(endpoint_admission_id, expected_admission_sha256=digest(runner.endpoint_admission()),
                                    stable_binding=runner.broker_binding(), current=False)
        else:
            _need(endpoint_authority is None and endpoint_admission_id is None)
        for name, value in dict(runtime=runtime, acceptance=acceptance, models=models, runner=runner,
                endpoint_authority=endpoint_authority, endpoint_admission_id=endpoint_admission_id).items():
            object.__setattr__(self, name, value)

    @staticmethod
    @_safe
    def source_fingerprints():
        return {**RemoteCatalog.source_fingerprints(), **RemoteEvaluationRunner.source_fingerprints(),
                "remote_evaluation_catalog.py": _source(Path(__file__))}

    def _profile(self):
        _need(validate_report is _REPORT)
        if type(self.runner) is RemoteEvaluationRunner:
            _need(RemoteEvaluationRunner.profile is _PROFILE and RemoteEvaluationRunner.verify is _VERIFY)
            profile = _PROFILE(self.runner)
        elif type(self.runner) is RemoteEvaluationBrokerRunner:
            _need(type(self.runner) is RemoteEvaluationBrokerRunner
                  and RemoteEvaluationBrokerRunner.profile is _BROKER_PROFILE
                  and RemoteEvaluationBrokerRunner.verify is _BROKER_VERIFY
                  and RemoteEvaluationBrokerRunner.broker_binding is _BROKER_BINDING)
            profile = _BROKER_PROFILE(self.runner)
        else:
            _need(type(self.runner) is QualifiedEvaluationRunner
                  and QualifiedEvaluationRunner.profile is _QUALIFIED_PROFILE
                  and QualifiedEvaluationRunner.verify is _QUALIFIED_VERIFY
                  and QualifiedEvaluationRunner.broker_binding is _QUALIFIED_BINDING
                  and QualifiedEvaluationRunner.endpoint_admission is _QUALIFIED_ADMISSION)
            _need(all(getattr(BrokerEndpointAuthority, name) is method for name, method in _ENDPOINT_METHODS.items()))
            profile = _QUALIFIED_PROFILE(self.runner)
        _need(profile["source_sha256"] == RemoteEvaluationRunner.source_fingerprints()
              and profile["policy"]["source_sha256"] == RemoteEvaluationVerifier.source_fingerprints())
        return profile

    def _release_value(self, release_id):
        _identifier(release_id)
        release = dict(schema_version=1, release_id=release_id, source_sha256=self.source_fingerprints(),
            verifier_profile=self._profile(), scientific_scope="operator_development_evaluation_v1",
            billing="verified_financial_lifecycle_v1", confirmation_supported=False)
        if type(self.runner) is RemoteEvaluationBrokerRunner:
            release.update(schema_version=2, broker_binding=_BROKER_BINDING(self.runner))
        elif type(self.runner) is QualifiedEvaluationRunner:
            release.update(schema_version=3, broker_binding=_QUALIFIED_BINDING(self.runner), transport_contract=TOPOLOGY)
        return release

    def _release(self, connection, release_id):
        expected = self._release_value(release_id)
        _need(self.runtime._meta(connection, RELEASE + release_id) == expected)
        return expected

    @_safe
    def install_release(self, release_id, *, source_sha256, verifier_profile, expected_head, command_id,
                        broker_binding=None):
        _digest(expected_head); _identifier(command_id)
        release = self._release_value(release_id)
        _need(source_sha256 == release["source_sha256"] and verifier_profile == release["verifier_profile"]
              and broker_binding == release.get("broker_binding"))
        def action(connection):
            _need(self._release_value(release_id) == release)
            _insert(connection, RELEASE + release_id, release)
            return dict(release_id=release_id, release_sha256=digest(release), **FALSE_FLAGS)
        return self.runtime._mutate("remote.evaluation.release_installed", release, action,
                                    expected_head=expected_head, command_id=command_id)

    def _artifact(self, connection, sha, *, purpose, media, ref=None):
        _digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        _need(row is not None and row["purpose"] in purpose and row["media_type"] == media)
        visibility = {"training": "training", "evidence": "evidence", "development": "development",
                      "model": "model", "checkpoint": "model", "load_receipt": "evidence"}[row["purpose"]]
        _need(row["visibility"] == visibility)
        blob = self.runtime.artifacts.read(sha)
        _need(len(blob) == row["size_bytes"])
        expected = dict(sha256=sha, size_bytes=len(blob), media_type=media,
                        visibility=visibility, schema_version=1)
        _need(ref is None or canonical_json(ref) == canonical_json(expected))
        return dict(row), blob

    def _prepare(self, connection, *, acceptance_id, model_id, release_id):
        release = self._release(connection, release_id)
        _need(RemoteAcceptance.require_accepted is _ACCEPT and RemoteCatalog.require_evaluation_model is _MODEL)
        view = _ACCEPT(self.acceptance, connection, acceptance_id, use="effect")
        guarded = _MODEL(self.models, connection, model_id)
        model, binding = guarded["model"], guarded["binding"]
        intent, accepted = view["intent"], view["acceptance"]
        request, spec = intent["request"]["spec"], intent["original_spec"]
        fields = {"schema_version", "kind", "branch_id", "model_id", "evaluation_name", "evaluation_identity",
                  "evaluation_data", "checker_policy_sha256", "parameters", "inputs"}
        _need(type(spec) is dict and set(spec) == fields and type(spec["schema_version"]) is int
              and spec["schema_version"] == 1 and spec["kind"] == "remote_operator_evaluation_v1"
              and len(canonical_json(spec)) <= 256 * 1024 and spec["evaluation_name"] == "dev"
              and spec["model_id"] == model_id == model["id"] and request["operation"] == "evaluate"
              and request["backend"] == model["backend"] == "tiny_revision_v1"
              and spec["parameters"] == request["parameters"] and spec["inputs"] == request["inputs"])
        _identifier(spec["branch_id"]); _digest(spec["evaluation_identity"])
        self.runtime._row(connection, "branches", spec["branch_id"])
        policy = release["verifier_profile"]["policy"]
        _need(spec["checker_policy_sha256"] == digest(policy))
        params = request["parameters"]
        _need(params["evaluation_name"] == "dev" and params["evaluation_identity"] == spec["evaluation_identity"])
        inputs = {item["name"]: item for item in request["inputs"]}
        checkpoint = guarded["reference_kind"] == "learned_checkpoint"
        _need(guarded["reference_kind"] == ("learned_checkpoint" if binding is not None else "unchanged_parent")
              and guarded["verification_kind"] == ("structural_load_v1" if checkpoint else "imported_parent_load_v1")
              and set(inputs) == ({"evaluation_data", "training_data", "checkpoint"} if checkpoint
                                  else {"evaluation_data", "parent_checkpoint", "parent_manifest"}))
        input_rows, input_blobs = {}, {}
        roles = {"evaluation_data": ({"development"}, "application/x-npz"),
                 "training_data": ({"training"}, "application/x-npz"),
                 "checkpoint": ({"checkpoint", "model"}, "application/x-pytorch"),
                 "parent_checkpoint": ({"checkpoint", "model"}, "application/x-pytorch"),
                 "parent_manifest": ({"evidence"}, "application/json")}
        for name, item in inputs.items():
            purposes, media = roles[name]
            row, blob = (RemoteCatalog._parent_manifest(self.models, connection, item["sha256"]) if name == "parent_manifest"
                         else self._artifact(connection, item["sha256"], purpose=purposes, media=media))
            _need(item["size_bytes"] == row["size_bytes"] and item["role"] == row["visibility"])
            input_rows[name], input_blobs[name] = row, blob
        data_ref = _plain(ArtifactRef(**spec["evaluation_data"]))
        self._artifact(connection, inputs["evaluation_data"]["sha256"], purpose={"development"},
                       media="application/x-npz", ref=data_ref)
        selected = "checkpoint" if checkpoint else "parent_checkpoint"
        _need(inputs[selected]["sha256"] == model["payload"]["sha256"]
              and input_rows[selected]["size_bytes"] == model["payload"]["size_bytes"])
        if checkpoint:
            _need(params["expected_binding"] == binding and params["training_identity"] == binding["training_data_digest"]
                  and model["runtime_digest"] == binding["runtime_digest"] == intent["release"]["runtime_sha256"])
            _, load_blob = self._artifact(connection, model["verified_load_receipt"]["sha256"],
                purpose={"load_receipt"}, media="application/json", ref=model["verified_load_receipt"])
            science_sha = json.loads(load_blob)["scientific_association"]["scientific_spec_sha256"]
            origin = connection.execute("SELECT body FROM specifications WHERE id=?", ("spec_" + science_sha,)).fetchone()
            _need(origin is not None)
            original = json.loads(origin[0])
            _need(digest(original) == science_sha)
            self._artifact(connection, inputs["training_data"]["sha256"], purpose={"training"}, media="application/x-npz",
                           ref=original["intervention"]["training_data"])
        else:
            _need(inputs["parent_manifest"]["sha256"] == _provenance_value(model, "parent_manifest:"))
        context = dict(schema_version=1, kind="remote_catalog_evaluation_v1", scientific_spec_sha256=digest(spec),
            branch_id=spec["branch_id"], model_id=model_id, evaluation_name="dev", evaluation_identity=spec["evaluation_identity"],
            evaluation_data_sha256=data_ref["sha256"], checker_policy_sha256=spec["checker_policy_sha256"])
        _need(intent["scientific_context"] == context and set(view["output_blobs"]) == {"evaluation", "predictions"})
        sources = intent["release"]["source_sha256"]
        for name, value in policy["source_sha256"].items():
            if name != "remote_evaluation_verification.py":
                _need(sources.get("research_lab/" + name) == value)
        worker_sha = sources["research_lab/backends/tiny_worker.py"]
        _digest(worker_sha)
        snapshot = dict(schema_version=1, model=dict(id=model_id, backend=model["backend"],
            payload_sha256=model["payload"]["sha256"], tensor_digest=model["tensor_digest"], runtime_digest=model["runtime_digest"],
            input_kind=selected, binding_sha256=digest(binding) if checkpoint else None,
            parent_manifest_sha256=None if checkpoint else inputs["parent_manifest"]["sha256"]),
            evaluation=dict(name="dev", identity=spec["evaluation_identity"], sha256=data_ref["sha256"],
                size_bytes=data_ref["size_bytes"], visibility="development"),
            producer=dict(runtime_digest=intent["release"]["runtime_sha256"], worker_source_sha256=worker_sha),
            request_blob=view["request_blob"], manifest_blob=view["manifest_blob"],
            report_blob=view["output_blobs"]["evaluation"], data_blob=input_blobs["evaluation_data"],
            predictions_blob=view["output_blobs"]["predictions"])
        # Current finance and dependency resolution are deliberately not hashed.
        anchor = dict(acceptance=accepted, intent=intent, completion=view["status"], model=model, binding=binding,
            reference_kind=guarded["reference_kind"], verification_kind=guarded["verification_kind"],
            input_rows=input_rows, catalog_release=release, scientific_context=context)
        return dict(snapshot=snapshot, snapshot_sha256=snapshot_sha256(snapshot), anchor_sha256=digest(anchor),
            release=release, spec=spec, accepted=accepted, intent=intent, data_ref=data_ref,
            financial_status=dict(evaluation=view["financial_status"], model=guarded["financial_status"]))

    def _report(self, prepared, report):
        _need(validate_report is _REPORT)
        return _REPORT(prepared["snapshot"], expected_snapshot_sha256=prepared["snapshot_sha256"],
                       report=report, profile=prepared["release"]["verifier_profile"])

    def _private_report(self, connection, sha):
        """Verifier output is private custody even if another route registered it."""
        _digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        _need(row is None or (row["purpose"] == row["visibility"] == "private_continuation"
                             and row["media_type"] == "application/json"))
        blob = self.runtime.artifacts.read(sha)
        _need(0 < len(blob) <= 1024 * 1024 and (row is None or row["size_bytes"] == len(blob)))
        return json.loads(blob)

    def _raw_publications(self, connection, sha):
        record = connection.execute("SELECT value FROM meta WHERE key=?", (RAW + sha,)).fetchone()
        values = None if record is None else json.loads(record[0])
        if record is not None:
            _need(type(values) is list and 1 <= len(values) <= 128
                  and all(type(value) is str and re.fullmatch("reval_[0-9a-f]{64}", value) for value in values)
                  and values == sorted(set(values)))
        # A well-formed but pruned index must not hide shared-byte provenance.
        # Bound the matching relation, not the number of unrelated publications.
        records = connection.execute("SELECT key FROM meta WHERE key LIKE ? "
            "AND json_extract(value, '$.identity.predictions_sha256')=? LIMIT 129", (PUBLICATION + "%", sha)).fetchall()
        _need(len(records) <= 128)
        retained = []
        for row in records:
            publication_id = row[0][len(PUBLICATION):]
            publication = self._retained(connection, publication_id)
            _need(type(publication["identity"]) is dict
                  and publication["identity"].get("publication_id") == publication_id
                  and publication["identity"].get("predictions_sha256") == sha)
            retained.append(publication_id)
        _need((values or []) == sorted(retained))
        return values

    def _candidate(self, prepared, report, arguments):
        data, spec, intent, accepted = (prepared[key] for key in ("snapshot", "spec", "intent", "accepted"))
        report_blob = canonical_json(report)
        publication_id = "reval_" + digest(dict(arguments=arguments, snapshot_sha256=prepared["snapshot_sha256"],
            anchor_sha256=prepared["anchor_sha256"], verification_id=report["verification_id"]))
        binding = intent["request"]["binding"]
        checker = spec["checker_policy_sha256"]
        raw_ref = dict(sha256=_sha(data["predictions_blob"]), size_bytes=len(data["predictions_blob"]),
                      media_type="application/x-npz", visibility="development", schema_version=1)
        result = EvaluationResult(execution_id=binding["execution_id"], model_id=arguments["model_id"],
            data=ArtifactRef(**prepared["data_ref"]), checker_digest=checker, raw_outputs=ArtifactRef(**raw_ref),
            metrics=report["metrics"], failures=(), limitations=tuple(LIMITATIONS))
        identity = dict(schema_version=1, publication_id=publication_id, catalog_release_sha256=digest(prepared["release"]),
            acceptance_id=arguments["acceptance_id"], execution_id=binding["execution_id"], attempt_id=binding["attempt_id"],
            outcome_id=accepted["outcome_id"], branch_id=spec["branch_id"], scientific_spec_id=binding["spec_id"],
            scientific_spec_sha256=digest(spec), model_id=arguments["model_id"], evaluation_data_sha256=prepared["data_ref"]["sha256"],
            predictions_sha256=raw_ref["sha256"], checker_digest=checker, snapshot_sha256=prepared["snapshot_sha256"],
            verification_id=report["verification_id"])
        provenance = dict(identity, accepted_effect_sha256=digest(accepted["receipt"]),
            worker_request_sha256=_sha(data["request_blob"]), worker_manifest_sha256=_sha(data["manifest_blob"]),
            worker_report_sha256=_sha(data["report_blob"]), producer_runtime_digest=data["producer"]["runtime_digest"],
            producer_worker_source_sha256=data["producer"]["worker_source_sha256"],
            checker_runtime_digest=report["checker_runtime_digest"], checker_source_sha256=report["checker_source_sha256"],
            checker_id=report["checker_id"], split="dev", scientific_association="submitted_operator_scientific_specification")
        envelope = dict(schema_version=1, kind="accepted_remote_evaluation_result", result=_plain(result), provenance=provenance)
        result_blob = canonical_json(envelope)
        _need(len(result_blob) <= 1024 * 1024 and len(report_blob) <= 1024 * 1024)
        identity["result_sha256"] = _sha(result_blob)
        publication = dict(schema_version=1, publication_id=publication_id, arguments=arguments,
            snapshot_sha256=prepared["snapshot_sha256"], anchor_sha256=prepared["anchor_sha256"],
            verification_id=report["verification_id"], report_sha256=_sha(report_blob), identity=identity)
        return publication, envelope, [(data["predictions_blob"], "application/x-npz"), (result_blob, "application/json")]

    def _retained(self, connection, publication_id):
        _need(type(publication_id) is str and re.fullmatch("reval_[0-9a-f]{64}", publication_id) is not None)
        publication = self.runtime._meta(connection, PUBLICATION + publication_id)
        _need(type(publication) is dict and set(publication) == {"schema_version", "publication_id", "arguments",
            "snapshot_sha256", "anchor_sha256", "verification_id", "report_sha256", "identity"}
            and type(publication["schema_version"]) is int and publication["schema_version"] == 1
            and publication["publication_id"] == publication_id and publication_id == "reval_" + digest({
                key: publication[key] for key in ("arguments", "snapshot_sha256", "anchor_sha256", "verification_id")}))
        if type(self.runner) is QualifiedEvaluationRunner:
            self.endpoint_authority.require_publication(connection, publication_id,
                snapshot_sha256=publication["snapshot_sha256"], kind="remote.evaluation.published",
                arguments=publication["arguments"], result=dict(publication_id=publication_id,
                    identity=publication["identity"], retained=True, **FALSE_FLAGS))
        return publication

    @_safe
    def require_result(self, connection, publication_id):
        """Current connection-native consumer guard; complete dev JSON, no numerical work."""
        publication = self._retained(connection, publication_id)
        _need(self.runtime._meta(connection, ADOPTION + digest(publication["arguments"])) == publication_id)
        prepared = self._prepare(connection, **publication["arguments"])
        _need(prepared["snapshot_sha256"] == publication["snapshot_sha256"]
              and prepared["anchor_sha256"] == publication["anchor_sha256"])
        report = self._report(prepared, self._private_report(connection, publication["report_sha256"]))
        expected, envelope, blobs = self._candidate(prepared, report, publication["arguments"])
        _need(expected == publication)
        identity = publication["identity"]
        _need(self.runtime._meta(connection, RESULT + identity["result_sha256"]) == publication_id)
        _need(publication_id in (self._raw_publications(connection, identity["predictions_sha256"]) or []))
        for blob, media in blobs:
            _, retained = self._artifact(connection, _sha(blob), purpose={"development"}, media=media)
            _need(retained == blob)
        artifact = dict(sha256=identity["result_sha256"], size_bytes=len(blobs[-1][0]),
                        media_type="application/json", visibility="development", schema_version=1)
        return dict(identity=_plain(identity), artifact=artifact, body=envelope, current_usable=True,
                    financial_status=_plain(prepared["financial_status"]), **FALSE_FLAGS)

    @_safe
    def require_artifact(self, connection, sha256):
        """Guard result or raw provenance; shared raw bytes need an explicit result.

        The returned artifact is always the complete result JSON. This method
        does not grant access to raw bytes. Ambiguous raw provenance refuses,
        rather than choosing one model/branch from identical prediction bytes.
        """
        _digest(sha256)
        row = connection.execute("SELECT value FROM meta WHERE key=?", (RESULT + sha256,)).fetchone()
        if row is None:
            publications = self._raw_publications(connection, sha256)
            if publications is not None:
                _need(len(publications) == 1)
                view = self.require_result(connection, publications[0])
                _need(view["identity"]["predictions_sha256"] == sha256)
                return view
            # A deleted reverse marker cannot turn a recognizable catalog
            # result into unguarded generic development evidence.
            artifact = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
            if artifact is not None and artifact["media_type"] == "application/json" and artifact["size_bytes"] <= 1024 * 1024:
                try:
                    body = json.loads(self.runtime.artifacts.read(sha256))
                except (ValueError, UnicodeError):
                    body = None
                _need(type(body) is not dict or body.get("kind") != "accepted_remote_evaluation_result")
            return None
        view = self.require_result(connection, json.loads(row[0]))
        _need(view["identity"]["result_sha256"] == sha256)
        return view

    @_safe
    def status(self, publication_id):
        """Retained identity and separately checked current status; never result metrics."""
        with self.runtime._read() as connection:
            self._retained(connection, publication_id)
            try:
                current = self.require_result(connection, publication_id)
            except ContractError:
                return dict(publication_id=publication_id, retained=True, current_usable=False,
                            financial_status=None, **FALSE_FLAGS)
            return dict(publication_id=publication_id, retained=True, current_usable=True,
                        identity=current["identity"], financial_status=current["financial_status"], **FALSE_FLAGS)

    @_safe
    def adopt_evaluation(self, acceptance_id, *, model_id, release_id, expected_head, command_id):
        _digest(expected_head); _identifier(command_id); _identifier(release_id)
        arguments = dict(acceptance_id=acceptance_id, model_id=model_id, release_id=release_id)
        kind = "remote.evaluation.published"
        with self.runtime._read() as connection:
            cached = connection.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone()
            if cached:
                _need(cached["request_hash"] == digest(dict(kind=kind, payload=arguments)))
                result = json.loads(cached["response"])
                replay = True
            else:
                replay = False
                _need(self.runtime._head(connection) == expected_head)
                prepared = self._prepare(connection, **arguments)
                prior = self.runtime._meta(connection, ADOPTION + digest(arguments))
                if prior is not None:
                    self.require_result(connection, prior)
                    report = self._private_report(connection, self._retained(connection, prior)["report_sha256"])
        if replay:
            try:
                current = self.status(result["publication_id"])["current_usable"]
            except ContractError:
                current = False
            return dict(result, command_replayed=True, current_usable=current)
        endpoint_claim = None
        if prior is None:
            self._profile()
            if type(self.runner) in {RemoteEvaluationBrokerRunner, QualifiedEvaluationRunner}:
                binding = prepared["intent"]["request"]["binding"]
                verify = _BROKER_VERIFY
                if type(self.runner) is QualifiedEvaluationRunner:
                    raw = self.endpoint_authority.request(self.runner, prepared["snapshot"], prepared["snapshot_sha256"],
                        execution_id=binding["execution_id"], attempt_id=binding["attempt_id"])
                    endpoint_claim = self.endpoint_authority.begin(self.endpoint_admission_id, runner=self.runner,
                        request_bytes=raw, expected_head=expected_head, command_id=command_id)
                    _need(endpoint_claim["transport_authorized"])
                    expected_head = endpoint_claim["head"]
                    verify = _QUALIFIED_VERIFY
                report = verify(self.runner, prepared["snapshot"],
                    expected_snapshot_sha256=prepared["snapshot_sha256"],
                    execution_id=binding["execution_id"], attempt_id=binding["attempt_id"])
            else:
                report = _VERIFY(self.runner, prepared["snapshot"], expected_snapshot_sha256=prepared["snapshot_sha256"])
        report = self._report(prepared, report)
        publication, _, blobs = self._candidate(prepared, report, arguments)
        def action(connection):
            if endpoint_claim is not None:
                self.endpoint_authority.require_claim(connection, endpoint_claim, current=True)
            current = self._prepare(connection, **arguments)
            _need(current["snapshot_sha256"] == prepared["snapshot_sha256"]
                  and current["anchor_sha256"] == prepared["anchor_sha256"])
            self._report(current, report)
            prior = self.runtime._meta(connection, ADOPTION + digest(arguments))
            if prior is not None:
                _need(self._retained(connection, prior) == publication)
                self.require_result(connection, prior)
            else:
                # Validate completeness before adding the new publication, so
                # adoption cannot silently repair existing index corruption.
                raw_sha = publication["identity"]["predictions_sha256"]
                previous = self._raw_publications(connection, raw_sha)
                self.runtime.artifacts.put(canonical_json(report))  # Private custody, not artifact authority.
                self._private_report(connection, publication["report_sha256"])
                allowed = [("artifact.registered", dict(artifact=dict(sha256=_sha(blob), size_bytes=len(blob),
                    media_type=media, visibility="development", schema_version=1), purpose="development")) for blob, media in blobs]
                adapter = _PublicationRuntime(self.runtime, connection, allowed)
                for blob, media in blobs:
                    adapter.register_artifact(blob, purpose="development", media_type=media)
                _need(not adapter.allowed)
                _insert(connection, PUBLICATION + publication["publication_id"], publication)
                _insert(connection, ADOPTION + digest(arguments), publication["publication_id"])
                _insert(connection, RESULT + publication["identity"]["result_sha256"], publication["publication_id"])
                if endpoint_claim is not None:
                    self.endpoint_authority.retain_publication(connection, endpoint_claim, publication["publication_id"])
                values = sorted(set((previous or []) + [publication["publication_id"]]))
                _need(len(values) <= 128)
                if previous is None:
                    _insert(connection, RAW + raw_sha, values)
                else:
                    connection.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(values).decode(), RAW + raw_sha))
            if endpoint_claim is not None:
                self.endpoint_authority.require_claim(connection, endpoint_claim, current=True)
            return dict(publication_id=publication["publication_id"], identity=publication["identity"], retained=True, **FALSE_FLAGS)
        if endpoint_claim is not None:
            with self.runtime._read() as connection:
                expected_head = self.runtime._head(connection)
        result = self.runtime._mutate(kind, arguments, action, expected_head=expected_head, command_id=command_id)
        return dict(result, command_replayed=False, current_usable=self.status(result["publication_id"])["current_usable"])
