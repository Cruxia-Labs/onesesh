"""Private remote checkpoint catalog with independently checked billing.

Only a registered scientific specification, the current RemoteAcceptance guard,
and the installed fixed child runner can produce an entry. Structural loading
is useful scientific evidence; it does not establish a gradient trajectory,
investigator proposal ownership, evaluation, exact continuation or settlement.
No constructor, import, status or consumer read performs numerical work.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import json
from pathlib import Path
import re

from .contracts import (ArtifactRef, ContractError, ModelArtifact,
                        ResearchIntervention, ResourceBounds, canonical_json, digest)
from .learning_catalog import LearningCatalog, TinyRevisionPolicy, _json, _provenance_value
from .remote_acceptance import RemoteAcceptance, _source
from .remote_tiny_verification import FALSE_FLAGS, RemoteTinyVerifier, snapshot_sha256
from .remote_verifier_runner import LIMITATIONS as VERIFIER_LIMITATIONS, RemoteVerifierRunner
from .remote_verifier_broker_runners_v1 import RemoteVerifierBrokerRunner
from .remote_verifier_broker_runners_v2 import RemoteVerifierBrokerRunner as QualifiedBrokerRunner
from .broker_endpoint_authority_v1 import BrokerEndpointAuthority, TOPOLOGY
from .remote_intervention_records import require_prepared_origin, source_fingerprints as intervention_sources
from .runtime import Runtime

RELEASE = "remote.catalog.release.v1:"
PUBLICATION = "remote.catalog.publication.v1:"
MODEL = "remote.catalog.model.v1:"
ADOPTION = "remote.catalog.adoption.v1:"
MARKER = "catalog:remote-checkpoint-v1"
REFUSAL = "Remote catalog refused; inspect the original scientific specification and effect evidence"
PARENT_CHECKPOINT = "92ff35cb345c4655652a1bc6062669cd8e26d76a8290578346cb7d586c034ebd"
PARENT_MANIFEST = "629875cdb2f82d8221af1dab396bc1600a05ad2204f58b05427590db2c6f5d74"
MAX_LINEAGE = 256
LIMITATIONS = [
    "Structural loading does not establish gradient steps, training trajectory or improvement.",
    "Submitted operator scientific specification; no investigator-owned proposal or delivery is established.",
    "Producer runtime is preserved; continuation needs a separately authorized compatible worker.",
    "Billing is checked separately; an unknown final cost remains fully held, and this catalog never settles it.",
    "Remote evaluation and director continuation are not implemented by this catalog.",
]
OWNED_LIMITATIONS = [
    "Structural loading does not establish gradient steps, training trajectory or improvement.",
    "Owned proposal attribution is joined to the original committed provider response, delivered receipt and coordinator preparation; comprehension and scientific approval are not established.",
    "Operator-selected evidence, hypothesis and evaluation are not invented investigator-authored selections.",
    "Producer runtime is preserved; continuation needs a separately authorized compatible worker.",
    "Billing is checked separately; an unknown final cost remains fully held, and this catalog never settles it.",
    "No evaluation, confirmation or dispatch authority is granted by this catalog.",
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


def _digest(value):
    _need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _identifier(value):
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", value) is not None)


def _plain(value):
    return _json(canonical_json(value))


def _insert(connection, key, value):
    _need(connection.execute("SELECT 1 FROM meta WHERE key=?", (key,)).fetchone() is None)
    connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


class _PublicationRuntime(Runtime):
    """Join only this publication's exact artifact and model actions."""
    def __init__(self, runtime, connection, *, artifacts, model):
        super().__init__(runtime.root)
        self.connection = connection
        self.allowed = list(artifacts) + [("model.published", {"model": model})]

    def _mutate(self, kind, payload, action, **kwargs):
        _need(self.allowed and (kind, payload) == self.allowed.pop(0) and not kwargs.get("command_id"))
        return action(self.connection)


_ACCEPT = RemoteAcceptance.require_accepted
_RUNNER_PROFILE = RemoteVerifierRunner.profile
_RUNNER_VERIFY = RemoteVerifierRunner.verify_checkpoint
_BROKER_PROFILE = RemoteVerifierBrokerRunner.profile
_BROKER_VERIFY = RemoteVerifierBrokerRunner.verify_checkpoint
_BROKER_BINDING = RemoteVerifierBrokerRunner.broker_binding
_QUALIFIED_PROFILE = QualifiedBrokerRunner.profile
_QUALIFIED_VERIFY = QualifiedBrokerRunner.verify_checkpoint
_QUALIFIED_BINDING = QualifiedBrokerRunner.broker_binding
_QUALIFIED_ADMISSION = QualifiedBrokerRunner.endpoint_admission
_ENDPOINT_METHODS = {name: getattr(BrokerEndpointAuthority, name) for name in
    ("read", "request", "begin", "require_claim", "retain_publication", "require_publication")}


class RemoteCatalog:
    """Coordinator-only additive facade; no reports, callbacks or send API.

    Legacy ``remote_operator_training_v1`` specifications retain their exact
    original immutable body contains a complete ResearchIntervention, its
    content-addressed plan, exact operation/parameters/input descriptors and
    selected immediate parent. Acceptance scientific_context contains only the
    versioned association to that body. This validates a submitted operator
    research specification, not a provider-owned investigator proposal.
    Exact v2 specifications additionally require a committed owned-proposal
    record joined directly to original provider evidence and preparation.
    That separate attribution proves neither scientific approval nor learning.
    """
    __slots__ = ("runtime", "acceptance", "runner", "endpoint_authority", "endpoint_admission_id")

    def __setattr__(self, name, value):
        raise AttributeError("Remote catalog is immutable")

    def __delattr__(self, name):
        raise AttributeError("Remote catalog is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Remote catalog does not support subclasses")

    @_safe
    def __init__(self, runtime, *, acceptance, runner, endpoint_authority=None, endpoint_admission_id=None):
        _need(type(self) is RemoteCatalog and type(runtime) is Runtime
              and type(acceptance) is RemoteAcceptance and acceptance.runtime is runtime
              and type(runner) in {RemoteVerifierRunner, RemoteVerifierBrokerRunner, QualifiedBrokerRunner})
        if type(runner) is QualifiedBrokerRunner:
            _need(type(endpoint_authority) is BrokerEndpointAuthority and endpoint_authority.runtime is runtime)
            _need(all(getattr(BrokerEndpointAuthority, name) is method for name, method in _ENDPOINT_METHODS.items()))
            endpoint_authority.read(endpoint_admission_id, expected_admission_sha256=digest(runner.endpoint_admission()),
                                    stable_binding=runner.broker_binding(), current=False)
        else:
            _need(endpoint_authority is None and endpoint_admission_id is None)
        object.__setattr__(self, "runtime", runtime)
        object.__setattr__(self, "acceptance", acceptance)
        object.__setattr__(self, "runner", runner)
        object.__setattr__(self, "endpoint_authority", endpoint_authority)
        object.__setattr__(self, "endpoint_admission_id", endpoint_admission_id)

    @staticmethod
    @_safe
    def source_fingerprints():
        return {**RemoteAcceptance.source_fingerprints(), **RemoteVerifierRunner.source_fingerprints(),
                **RemoteVerifierBrokerRunner.source_fingerprints(),
                **QualifiedBrokerRunner.source_fingerprints(),
                "broker_endpoint_authority_v1.py": BrokerEndpointAuthority.source_sha256(),
                **intervention_sources(), "remote_catalog.py": _source(Path(__file__))}

    def _profile(self):
        if type(self.runner) is RemoteVerifierRunner:
            _need(RemoteVerifierRunner.profile is _RUNNER_PROFILE
                  and RemoteVerifierRunner.verify_checkpoint is _RUNNER_VERIFY)
            profile = _RUNNER_PROFILE(self.runner)
        elif type(self.runner) is RemoteVerifierBrokerRunner:
            _need(type(self.runner) is RemoteVerifierBrokerRunner
                  and RemoteVerifierBrokerRunner.profile is _BROKER_PROFILE
                  and RemoteVerifierBrokerRunner.verify_checkpoint is _BROKER_VERIFY
                  and RemoteVerifierBrokerRunner.broker_binding is _BROKER_BINDING)
            profile = _BROKER_PROFILE(self.runner)
        else:
            _need(type(self.runner) is QualifiedBrokerRunner and QualifiedBrokerRunner.profile is _QUALIFIED_PROFILE
                  and QualifiedBrokerRunner.verify_checkpoint is _QUALIFIED_VERIFY
                  and QualifiedBrokerRunner.broker_binding is _QUALIFIED_BINDING
                  and QualifiedBrokerRunner.endpoint_admission is _QUALIFIED_ADMISSION)
            _need(all(getattr(BrokerEndpointAuthority, name) is method for name, method in _ENDPOINT_METHODS.items()))
            profile = _QUALIFIED_PROFILE(self.runner)
        _need(profile["source_sha256"] == RemoteVerifierRunner.source_fingerprints())
        return profile

    def _release_value(self, release_id):
        _identifier(release_id)
        release = dict(schema_version=1, release_id=release_id,
            source_sha256=self.source_fingerprints(), verifier_profile=self._profile(),
            scientific_scope="submitted_operator_structural_checkpoint", billing="verified_financial_lifecycle_v1")
        if type(self.runner) is RemoteVerifierBrokerRunner:
            release.update(schema_version=2, broker_binding=_BROKER_BINDING(self.runner))
        elif type(self.runner) is QualifiedBrokerRunner:
            release.update(schema_version=3, broker_binding=_QUALIFIED_BINDING(self.runner), transport_contract=TOPOLOGY)
        return release

    def _release(self, connection, release_id):
        expected = self._release_value(release_id)
        release = self.runtime._meta(connection, RELEASE + release_id)
        _need(type(release) is dict and release == expected)
        return release

    @_safe
    def install_release(self, release_id, *, source_sha256, verifier_profile, expected_head, command_id,
                        broker_binding=None):
        _identifier(release_id); _digest(expected_head); _identifier(command_id)
        release = self._release_value(release_id)
        _need(source_sha256 == release["source_sha256"] and verifier_profile == release["verifier_profile"]
              and broker_binding == release.get("broker_binding"))
        def action(connection):
            _need(self._release_value(release_id) == release)
            _insert(connection, RELEASE + release_id, release)
            return dict(release_id=release_id, release_sha256=digest(release), dispatch_authorized=False)
        return self.runtime._mutate("remote.catalog.release_installed", release, action,
                                    expected_head=expected_head, command_id=command_id)

    def _artifact(self, connection, sha, *, purposes, visibility, media=None, ref=None):
        _digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        _need(row is not None and row["purpose"] in purposes and row["visibility"] == visibility
              and (media is None or row["media_type"] == media))
        blob = self.runtime.artifacts.read(sha)
        _need(len(blob) == row["size_bytes"])
        expected = dict(sha256=sha, size_bytes=len(blob), media_type=row["media_type"],
                        visibility=visibility, schema_version=1)
        _need(ref is None or canonical_json(ref) == canonical_json(expected))
        return dict(row), blob

    def _model(self, connection, model_id, seen):
        _need(model_id not in seen and len(seen) < MAX_LINEAGE)
        seen = (*seen, model_id)
        row = self.runtime._row(connection, "models", model_id)
        body = _json(row["body"])
        model = dict(id=model_id, **body)
        _need(model_id == "model_" + digest(body) and model["backend"] == "tiny_revision_v1"
              and model["backend_reference"] is None and type(model["schema_version"]) is int
              and model["schema_version"] == 1)
        payload_row, _ = self._artifact(connection, model["payload"]["sha256"], purposes={"checkpoint", "model"},
            visibility="model", media="application/x-pytorch", ref=model["payload"])
        receipt_row, receipt_blob = self._artifact(connection, model["verified_load_receipt"]["sha256"],
            purposes={"load_receipt"}, visibility="evidence", media="application/json", ref=model["verified_load_receipt"])
        anchor = dict(model=model, payload_row=payload_row, receipt_row=receipt_row)
        if MARKER in model["provenance"]:
            binding_row, binding_blob = self._artifact(connection, _provenance_value(model, "binding:"),
                purposes={"model"}, visibility="model", media="application/json")
            anchor["binding_row"] = binding_row
            publication_id = self.runtime._meta(connection, MODEL + model_id)
            publication = self._publication(connection, publication_id)
            _need(publication["model_id"] == model_id)
            current = self._prepare(connection, **publication["arguments"], seen=seen, check_dependencies=False)
            _need(current["anchor_sha256"] == publication["anchor_sha256"]
                  and current["snapshot_sha256"] == publication["snapshot_sha256"])
            report = self._report(current, _json(self.runtime.artifacts.read(publication["report_sha256"])))
            expected, expected_publication, _ = self._candidate(current, report, publication["arguments"])
            _need(_plain(expected) == body and expected_publication == publication
                  and binding_blob == current["snapshot"]["output_blobs"]["binding"])
            anchor["publication"] = publication
            anchor["parent_anchor_sha256"] = current["anchor_sha256"]
            anchor["declared_dependencies"] = current["science"]["dependencies"]
            return model, _json(current["snapshot"]["output_blobs"]["binding"]), anchor
        frozen = _provenance_value(model, "frozen_representation:")
        _digest(frozen)
        _need(model["parents"] == [] and model["trainable_scope"] == [] and model["provenance"] == [
            "catalog:tiny-parent-import-v1", "verification:actual-trusted-deserialization",
            "parent_manifest:" + PARENT_MANIFEST, "historical_seed:24092421", "frozen_representation:" + frozen,
            "historical_completed_updates:2000", "role:unchanged-parent-reference"]
            and model["payload"]["sha256"] == PARENT_CHECKPOINT)
        LearningCatalog._check_receipt(_json(receipt_blob), PARENT_CHECKPOINT, model["backend"],
                                      model["tensor_digest"], model["runtime_digest"])
        manifest_row, _ = self._parent_manifest(connection, PARENT_MANIFEST)
        anchor["manifest_row"] = manifest_row
        return model, None, anchor

    def _parent_manifest(self, connection, sha):
        """Read only the pinned manifest, without changing its privacy role."""
        _need(sha == PARENT_MANIFEST)
        row = connection.execute("SELECT purpose,visibility FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        _need(row is not None and (row["purpose"], row["visibility"])
              in {("evidence", "evidence"), ("model", "model")})
        return self._artifact(connection, sha, purposes={row["purpose"]},
                              visibility=row["visibility"], media="application/json")

    def _science(self, connection, intent, parent, binding, inputs):
        spec, context = intent["original_spec"], intent["scientific_context"]
        required = {"schema_version", "kind", "operation", "parent_model_id", "intervention", "plan", "parameters", "inputs"}
        owned = type(spec) is dict and type(spec.get("schema_version")) is int and spec["schema_version"] == 2
        _need(type(spec) is dict and set(spec) == required | ({"branch_id", "proposal_origin"} if owned else set())
              and type(spec["schema_version"]) is int and spec["schema_version"] == (2 if owned else 1)
              and spec["kind"] == ("remote_operator_training_v2" if owned else "remote_operator_training_v1")
              and len(canonical_json(spec)) <= 256 * 1024)
        ownership = require_prepared_origin(self.runtime, connection, intent=intent) if owned else None
        request = intent["request"]["spec"]
        _need(spec["operation"] == request["operation"] and spec["parent_model_id"] == parent["id"]
              and spec["parameters"] == request["parameters"] and spec["inputs"] == request["inputs"])
        raw = spec["intervention"]
        _need(type(raw) is dict and type(raw["evidence"]) is list and len(raw["evidence"]) <= 256)
        intervention = ResearchIntervention(**{**raw, "evidence": tuple(ArtifactRef(**ref) for ref in raw["evidence"]),
            "training_data": ArtifactRef(**raw["training_data"]), "resources": ResourceBounds(**raw["resources"])})
        _need(_plain(intervention) == raw and type(raw["schema_version"]) is int and raw["schema_version"] == 1)
        change = dict(arm=binding["arm"], trainable_scope=["updater."], optimizer_policy=binding["optimizer_policy"],
                      learning_rate=binding["learning_rate"], max_updates=binding["max_updates"])
        plan = dict(schema_version=1, kind="remote_operator_plan_v1", intervention_id=intervention.id,
                    permitted_change=change, objective=binding["objective"])
        _need(canonical_json(spec["plan"]) == canonical_json(plan) and digest(plan) == binding["plan_digest"]
              and intervention.id == binding["intervention_id"] and raw["permitted_change"] == change
              and raw["backend"] == parent["backend"] and raw["runtime_digest"] == binding["runtime_digest"]
              and raw["parent_model_id"] == binding["parent_model_id"] and raw["objective"] == binding["objective"])
        descriptor = next(item for item in request["inputs"] if item["name"] == "training_data")
        training_row, _ = self._artifact(connection, descriptor["sha256"], purposes={"training"}, visibility="training",
                                        media="application/x-npz", ref=raw["training_data"])
        _need(training_row == inputs["training_data"])
        evidence_rows = []
        for ref in raw["evidence"]:
            _need(ref["visibility"] in {"evidence", "development"})
            purposes = {"evidence", "load_receipt"} if ref["visibility"] == "evidence" else {"development"}
            evidence_row, _ = self._artifact(connection, ref["sha256"], purposes=purposes, visibility=ref["visibility"], ref=ref)
            evidence_rows.append(evidence_row)
        resources = request["resources"]
        _need(raw["resources"]["gpu"] is None and resources["cpu"] <= raw["resources"]["cpu"]
              and resources["memory_mib"] <= raw["resources"]["memory_mib"]
              and resources["timeout_seconds"] <= raw["resources"]["timeout_seconds"]
              and resources["max_cost_nano_usd"] <= raw["resources"]["max_cost_nusd"])
        expected_context = dict(schema_version=2 if owned else 1, kind="remote_catalog_training_v2" if owned else "remote_catalog_training_v1", scientific_spec_sha256=digest(spec),
            parent_model_id=parent["id"], operation=spec["operation"], plan_digest=binding["plan_digest"],
            intervention_id=binding["intervention_id"])
        if owned:
            expected_context.update(branch_id=spec["branch_id"], proposal_origin_sha256=digest(spec["proposal_origin"]))
        _need(canonical_json(context) == canonical_json(expected_context))
        # Only the declaration belongs to the immutable scientific association.
        # Later registration/reassessment is live metadata, not model identity.
        dependencies = {}
        for field in ("hypothesis_id", "evaluation_spec_id"):
            _identifier(raw[field])
            dependencies[field] = dict(id=raw[field], relationship="declared_dependency")
        science = dict(scientific_spec_sha256=digest(spec), association="committed_owned_investigator_proposal" if owned else "submitted_operator_scientific_specification",
                       evidence_rows=evidence_rows, dependencies=dependencies)
        if owned:
            science["owned_proposal"] = ownership
        return science

    def _dependency_status(self, connection, declarations, *, validate=False):
        """Read-only resolution; retained/revised declarations are not truth."""
        result = {}
        for field, table in (("hypothesis_id", "records"), ("evaluation_spec_id", "specifications")):
            identifier = declarations[field]["id"]
            retained = connection.execute("SELECT * FROM " + table + " WHERE id=?", (identifier,)).fetchone()
            status = dict(id=identifier, resolution="declared_unresolved")
            if retained:
                body = _json(retained["body"])
                status.update(resolution="retained_declaration", body_sha256=digest(body))
                if field == "hypothesis_id":
                    compatible = body.get("kind") in {"hypothesis", "revision"}
                    _need(not validate or compatible)
                    status.update(kind=body.get("kind"), needs_reassessment=bool(retained["needs_reassessment"]))
                    if not compatible:
                        status["resolution"] = "retained_incompatible_declaration"
            result[field] = status
        return result

    def _prepare(self, connection, *, acceptance_id, parent_model_id, checkpoint_name, release_id, seen=(), check_dependencies=True):
        release = self._release(connection, release_id)
        _need(RemoteAcceptance.require_accepted is _ACCEPT)
        view = _ACCEPT(self.acceptance, connection, acceptance_id, use="effect")
        parent, parent_binding, parent_anchor = self._model(connection, parent_model_id, seen)
        intent = view["intent"]
        _need(intent["request"]["spec"]["operation"] in {"initialize", "train", "fork"})
        input_blobs, input_rows = {}, {}
        for item in intent["request"]["spec"]["inputs"]:
            roles = {"training_data": ({"training"}, "training", "application/x-npz"),
                     "parent_manifest": ({"evidence"}, "evidence", "application/json"),
                     "parent_checkpoint": ({"model", "checkpoint"}, "model", "application/x-pytorch"),
                     "checkpoint": ({"model", "checkpoint"}, "model", "application/x-pytorch")}
            _need(item["name"] in roles)
            purposes, visibility, media = roles[item["name"]]
            row, blob = (self._parent_manifest(connection, item["sha256"]) if item["name"] == "parent_manifest"
                         else self._artifact(connection, item["sha256"], purposes=purposes, visibility=visibility, media=media))
            _need(item["role"] == row["visibility"] and item["size_bytes"] == row["size_bytes"])
            input_rows[item["name"]], input_blobs[item["name"]] = row, blob
        binding = _json(view["output_blobs"]["binding"])
        science = self._science(connection, intent, parent, binding, input_rows)
        if check_dependencies:
            self._dependency_status(connection, science["dependencies"], validate=True)
        snapshot = dict(schema_version=1, effect=dict(acceptance_id=acceptance_id,
            outcome_id=view["acceptance"]["outcome_id"], completion_id=view["status"]["completion_id"],
            accepted_effect_sha256=digest(view["acceptance"]["receipt"])), remote_request=intent["request"],
            release=intent["release"], receipt=view["receipt"], parent_model=parent, parent_binding=parent_binding,
            request_blob=view["request_blob"], manifest_blob=view["manifest_blob"], input_blobs=input_blobs,
            output_blobs=view["output_blobs"])
        profile = release["verifier_profile"]
        policy = TinyRevisionPolicy(**profile["policy"])
        _need(intent["release"]["runtime_sha256"] == policy.expected_runtime_digest)
        for name, sha in policy.source_sha256.items():
            _need(intent["release"]["source_sha256"].get("research_lab/" + name) == sha)
        boundaries = policy.validate(_json(view["request_blob"]), binding, parent, parent_binding, _json(view["manifest_blob"]))
        _need(checkpoint_name in {"checkpoint_" + str(point) for point in boundaries})
        anchor = dict(acceptance=view["acceptance"], intent=intent, status=view["status"],
                      parent=parent_anchor, inputs=input_rows, catalog_release=release, science=science)
        # Current billing is checked by the effect guard, but is not part of
        # scientific identity. A legitimate final bill/settlement must not
        # rewrite model IDs, numerical reports or ancestor publication anchors.
        # Unknown/raw/conflicting finance still fails that current guard.
        return dict(snapshot=snapshot, snapshot_sha256=snapshot_sha256(snapshot), anchor_sha256=digest(anchor),
                    release=release, science=science, boundaries=sorted(boundaries))

    def _report(self, prepared, report):
        _need(type(report) is dict and len(canonical_json(report)) <= 1024 * 1024)
        body = {key: value for key, value in report.items() if key != "verification_id"}
        required = {"schema_version", "kind", "structural_load_verified", "snapshot_sha256", "effect", "parent_model_id",
            "parent_payload_sha256", "parent_tensor_digest", "selected_checkpoint", "checkpoints", "producer_runtime_digest",
            "verifier_runtime_digest", "verifier_runtime", "source_sha256", "policy_sha256", "same_runtime_observed", "limitations", *FALSE_FLAGS}
        _need(set(body) == required and report["verification_id"] == "rtv_" + digest(body)
              and type(body["schema_version"]) is int and body["schema_version"] == 1 and body["kind"] == "structural_load_v1"
              and body["structural_load_verified"] is True and all(body[name] is False for name in FALSE_FLAGS))
        data, profile = prepared["snapshot"], prepared["release"]["verifier_profile"]
        parent, binding = data["parent_model"], _json(data["output_blobs"]["binding"])
        _need(body["snapshot_sha256"] == prepared["snapshot_sha256"] and body["effect"] == data["effect"]
              and body["parent_model_id"] == parent["id"] and body["parent_payload_sha256"] == parent["payload"]["sha256"]
              and body["parent_tensor_digest"] == parent["tensor_digest"]
              and body["source_sha256"] == RemoteTinyVerifier.source_fingerprints()
              and body["policy_sha256"] == digest(profile["policy"]) and body["producer_runtime_digest"] == binding["runtime_digest"]
              and body["verifier_runtime_digest"] == profile["expected_verifier_runtime_digest"]
              and digest(body["verifier_runtime"]) == body["verifier_runtime_digest"]
              and body["same_runtime_observed"] is (body["producer_runtime_digest"] == body["verifier_runtime_digest"]))
        expected_names = {"checkpoint_" + str(point) for point in prepared["boundaries"]}
        _need(set(body["checkpoints"]) == expected_names and body["selected_checkpoint"] in expected_names
              and body["limitations"] == VERIFIER_LIMITATIONS)
        fact_fields = {"payload_sha256", "tensor_digest", "binding_digest", "completed_updates", "sampler_cursor", "layout_digest",
            "frozen_representation_digest", "batch_chain_digest", "initialization_rng_sha256", "sampler_rng_sha256",
            "optimizer_structure_verified", "rng_schema_verified", "sampler_metadata_verified", "selected_parent_frozen_tensors_equal"}
        for name, facts in body["checkpoints"].items():
            point = int(name.removeprefix("checkpoint_"))
            _need(type(facts) is dict and set(facts) == fact_fields)
            for field in ("payload_sha256", "tensor_digest", "binding_digest", "layout_digest", "frozen_representation_digest",
                          "batch_chain_digest", "initialization_rng_sha256", "sampler_rng_sha256"):
                _digest(facts[field])
            load = _json(data["output_blobs"]["load_receipt_" + str(point)])
            _need(facts["payload_sha256"] == _sha(data["output_blobs"][name]) and facts["tensor_digest"] == load["tensor_digest"]
                  and facts["binding_digest"] == digest(binding) and type(facts["completed_updates"]) is int
                  and facts["completed_updates"] == point and type(facts["sampler_cursor"]) is int
                  and facts["sampler_cursor"] == binding["sampler_start_cursor"] + point * 64
                  and facts["layout_digest"] == binding["layout_digest"]
                  and facts["frozen_representation_digest"] == binding["frozen_representation_digest"]
                  and all(facts[field] is True for field in ("optimizer_structure_verified", "rng_schema_verified",
                       "sampler_metadata_verified", "selected_parent_frozen_tensors_equal")))
        return report

    def _candidate(self, prepared, report, arguments):
        _need(report["selected_checkpoint"] == arguments["checkpoint_name"])
        data = prepared["snapshot"]
        selected = report["checkpoints"][arguments["checkpoint_name"]]
        binding_blob = data["output_blobs"]["binding"]
        binding = _json(binding_blob)
        report_blob = canonical_json(report)
        publication_id = "rcat_" + digest(dict(arguments=arguments, snapshot_sha256=prepared["snapshot_sha256"],
            anchor_sha256=prepared["anchor_sha256"], verification_id=report["verification_id"]))
        owned = prepared["science"]["association"] == "committed_owned_investigator_proposal"
        receipt = dict(schema_version=1, verified=True, backend="tiny_revision_v1", tensor_digest=selected["tensor_digest"],
            runtime_digest=report["producer_runtime_digest"], payload_sha256=selected["payload_sha256"],
            verification_kind="structural_load_v1", verifier_runtime_digest=report["verifier_runtime_digest"],
            verifier_runtime=report["verifier_runtime"], **data["effect"],
            snapshot_sha256=prepared["snapshot_sha256"], catalog_anchor_sha256=prepared["anchor_sha256"],
            catalog_release_sha256=digest(prepared["release"]), report_sha256=_sha(report_blob),
            verification_id=report["verification_id"], publication_id=publication_id,
            scientific_association=prepared["science"], limitations=list(OWNED_LIMITATIONS if owned else LIMITATIONS))
        blobs = [(data["output_blobs"][arguments["checkpoint_name"]], "checkpoint", "application/x-pytorch", "model"),
                 (binding_blob, "model", "application/json", "model"),
                 (canonical_json(receipt), "load_receipt", "application/json", "evidence")]
        refs = [ArtifactRef(_sha(blob), len(blob), media, visibility) for blob, _, media, visibility in blobs]
        model = ModelArtifact(backend="tiny_revision_v1", parents=(arguments["parent_model_id"],),
            tensor_digest=selected["tensor_digest"], runtime_digest=report["producer_runtime_digest"],
            trainable_scope=("updater.",), payload=refs[0], backend_reference=None, verified_load_receipt=refs[2],
            provenance=(MARKER, "verification:remote-structural-load-v1", "scientific:owned-investigator-proposal-v2" if owned else "scientific:submitted-operator-specification-v1",
                "remote_publication:" + publication_id, "remote_acceptance:" + arguments["acceptance_id"],
                "binding:" + refs[1].sha256, "intervention:" + binding["intervention_id"], "plan:" + binding["plan_digest"],
                "completed_updates:" + str(selected["completed_updates"])))
        publication = dict(schema_version=1, publication_id=publication_id, model_id=model.id, arguments=arguments,
            snapshot_sha256=prepared["snapshot_sha256"], anchor_sha256=prepared["anchor_sha256"],
            report_sha256=_sha(report_blob), verification_id=report["verification_id"],
            catalog_release_sha256=digest(prepared["release"]))
        return model, publication, blobs

    def _retained(self, connection, publication_id):
        _need(type(publication_id) is str and re.fullmatch("rcat_[0-9a-f]{64}", publication_id) is not None)
        publication = self.runtime._meta(connection, PUBLICATION + publication_id)
        _need(type(publication) is dict and set(publication) == {"schema_version", "publication_id", "model_id", "arguments",
            "snapshot_sha256", "anchor_sha256", "report_sha256", "verification_id", "catalog_release_sha256"}
            and type(publication["schema_version"]) is int and publication["schema_version"] == 1
            and publication["publication_id"] == publication_id and publication_id == "rcat_" + digest({
                key: publication[key] for key in ("arguments", "snapshot_sha256", "anchor_sha256", "verification_id")}))
        if type(self.runner) is QualifiedBrokerRunner:
            self.endpoint_authority.require_publication(connection, publication_id,
                snapshot_sha256=publication["snapshot_sha256"], kind="remote.catalog.checkpoint_published",
                arguments=publication["arguments"], result=dict(publication_id=publication_id,
                    model_id=publication["model_id"], retained=True, verification_kind="structural_load_v1",
                    settlement_authorized=False, reservation_released=False, continuation_authorized=False))
        return publication

    def _publication(self, connection, publication_id):
        publication = self._retained(connection, publication_id)
        _need(self.runtime._meta(connection, MODEL + publication["model_id"]) == publication_id
              and self.runtime._meta(connection, ADOPTION + digest(publication["arguments"])) == publication_id)
        return publication

    @_safe
    def require_model(self, connection, model_id):
        """Current consumer guard on the caller's SQLite connection; never loads numerics."""
        model, binding, anchor = self._model(connection, model_id, ())
        _need(MARKER in model["provenance"])
        return dict(model=model, binding=binding, current_usable=True, verification_kind="structural_load_v1",
                    dependency_status=self._dependency_status(connection, anchor["declared_dependencies"]),
                    financial_status=self._current_finance(connection, anchor),
                    settlement_authorized=False, reservation_released=False, continuation_authorized=False)

    def _current_finance(self, connection, anchor):
        """Live facts, deliberately excluded from every publication hash.

        The inherited false action flags say that a catalog read/publication
        performs no settlement or release. Actual reservation state belongs in
        this separately checked projection, never those historical flags.
        """
        publication = anchor.get("publication")
        if publication is None:
            return None  # The imported reference was not a remote alpha job.
        _need(RemoteAcceptance.require_accepted is _ACCEPT)
        view = _ACCEPT(self.acceptance, connection, publication["arguments"]["acceptance_id"], use="effect")
        return _plain(view["financial_status"])

    @_safe
    def require_evaluation_model(self, connection, model_id):
        """Guard a learned model or the exact unchanged comparison parent.

        This read performs the same recursive model/effect checks as training
        adoption. It additionally permits the one verified imported parent
        already supported by _model, without weakening require_model's learned
        checkpoint contract. It neither loads tensors nor authorizes evaluation
        dispatch, data access, continuation, publication or settlement.
        """
        model, binding, anchor = self._model(connection, model_id, ())
        learned = MARKER in model["provenance"]
        return dict(model=model, binding=binding, current_usable=True,
            verification_kind="structural_load_v1" if learned else "imported_parent_load_v1",
            reference_kind="learned_checkpoint" if learned else "unchanged_parent",
            dependency_status=self._dependency_status(connection, anchor["declared_dependencies"]) if learned else {},
            financial_status=self._current_finance(connection, anchor),
            evaluation_authorized=False, settlement_authorized=False,
            reservation_released=False, continuation_authorized=False)

    @_safe
    def status(self, publication_id):
        """Retained historical receipt and a separately checked current projection."""
        with self.runtime._read() as connection:
            publication = self._retained(connection, publication_id)
            usable = True
            dependencies = None
            financial = None
            limitations = LIMITATIONS
            try:
                self._publication(connection, publication_id)
                current = self.require_model(connection, publication["model_id"])
                dependencies, financial = current["dependency_status"], current["financial_status"]
                if "scientific:owned-investigator-proposal-v2" in current["model"]["provenance"]:
                    limitations = OWNED_LIMITATIONS
            except ContractError:
                usable = False
            return dict(publication_id=publication_id, model_id=publication["model_id"], retained=True,
                        current_usable=usable, dependency_status=dependencies, financial_status=financial,
                        verification_kind="structural_load_v1", settlement_authorized=False,
                        reservation_released=False, continuation_authorized=False, limitations=list(limitations))

    @_safe
    def adopt_checkpoint(self, acceptance_id, *, parent_model_id, checkpoint_name, release_id, expected_head, command_id):
        _digest(expected_head); _identifier(command_id); _identifier(release_id)
        _need(type(checkpoint_name) is str and re.fullmatch("checkpoint_(0|[1-9][0-9]{0,3})", checkpoint_name))
        arguments = dict(acceptance_id=acceptance_id, parent_model_id=parent_model_id,
                         checkpoint_name=checkpoint_name, release_id=release_id)
        kind = "remote.catalog.checkpoint_published"
        with self.runtime._read() as connection:
            cached = connection.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone()
            if cached:
                _need(cached["request_hash"] == digest(dict(kind=kind, payload=arguments)))
                result = _json(cached["response"])
                replay = True
            else:
                replay = False
                _need(self.runtime._head(connection) == expected_head)
                prior_id = self.runtime._meta(connection, ADOPTION + digest(arguments))
                prepared = self._prepare(connection, **arguments, check_dependencies=not prior_id)
                if prior_id:
                    prior = self._publication(connection, prior_id)
                    self.require_model(connection, prior["model_id"])
                    report = _json(self.runtime.artifacts.read(prior["report_sha256"]))
        if replay:
            try:
                usable = self.status(result["publication_id"])["current_usable"]
            except ContractError:
                usable = False
            return dict(result, command_replayed=True, current_usable=usable)
        endpoint_claim = None
        if not prior_id:
            # This is deliberately outside both the read lock and SQLite writer.
            self._profile()
            if type(self.runner) is QualifiedBrokerRunner:
                binding = prepared["snapshot"]["remote_request"]["binding"]
                raw = self.endpoint_authority.request(self.runner, prepared["snapshot"], prepared["snapshot_sha256"],
                    execution_id=binding["execution_id"], attempt_id=binding["attempt_id"], checkpoint_name=checkpoint_name)
                endpoint_claim = self.endpoint_authority.begin(self.endpoint_admission_id, runner=self.runner,
                    request_bytes=raw, expected_head=expected_head, command_id=command_id)
                _need(endpoint_claim["transport_authorized"])
                expected_head = endpoint_claim["head"]
                verify = _QUALIFIED_VERIFY
            else:
                verify = _BROKER_VERIFY if type(self.runner) is RemoteVerifierBrokerRunner else _RUNNER_VERIFY
            report = verify(self.runner, prepared["snapshot"],
                expected_snapshot_sha256=prepared["snapshot_sha256"], checkpoint_name=checkpoint_name)
        report = self._report(prepared, report)
        model, publication, blobs = self._candidate(prepared, report, arguments)
        def action(connection):
            if endpoint_claim is not None:
                self.endpoint_authority.require_claim(connection, endpoint_claim, current=True)
            prior_id = self.runtime._meta(connection, ADOPTION + digest(arguments))
            current = self._prepare(connection, **arguments, check_dependencies=not prior_id)
            _need(current["snapshot_sha256"] == prepared["snapshot_sha256"]
                  and current["anchor_sha256"] == prepared["anchor_sha256"])
            self._report(current, report)
            if prior_id:
                _need(self._publication(connection, prior_id) == publication)
                self.require_model(connection, model.id)
            else:
                self.runtime.artifacts.put(canonical_json(report))  # Private custody, never artifact authority.
                allowed = [("artifact.registered", dict(artifact=dict(sha256=_sha(blob), size_bytes=len(blob),
                    media_type=media, visibility=visibility, schema_version=1), purpose=purpose))
                    for blob, purpose, media, visibility in blobs]
                adapter = _PublicationRuntime(self.runtime, connection, artifacts=allowed, model=_plain(model))
                for blob, purpose, media, _ in blobs:
                    adapter.register_artifact(blob, purpose=purpose, media_type=media)
                adapter.publish_model(model)
                _need(not adapter.allowed)
                _insert(connection, PUBLICATION + publication["publication_id"], publication)
                _insert(connection, MODEL + model.id, publication["publication_id"])
                _insert(connection, ADOPTION + digest(arguments), publication["publication_id"])
                if endpoint_claim is not None:
                    self.endpoint_authority.retain_publication(connection, endpoint_claim, publication["publication_id"])
            if endpoint_claim is not None:
                self.endpoint_authority.require_claim(connection, endpoint_claim, current=True)
            return dict(publication_id=publication["publication_id"], model_id=model.id, retained=True,
                        verification_kind="structural_load_v1", settlement_authorized=False, reservation_released=False,
                        continuation_authorized=False)
        if endpoint_claim is not None:
            # The original caller CAS was consumed before I/O. Do not retain a
            # stale global head across the wait; the writer below revalidates
            # all scientific anchors and the same installed transport claim.
            with self.runtime._read() as connection:
                expected_head = self.runtime._head(connection)
        result = self.runtime._mutate(kind, arguments, action, expected_head=expected_head, command_id=command_id)
        return dict(result, command_replayed=False, current_usable=self.status(result["publication_id"])["current_usable"])
