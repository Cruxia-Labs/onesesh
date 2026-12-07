"""Director-qualified language observations to an original Runtime model.

Private trusted coordinator API, not a worker/HTTP capability. Installation is
an explicit external qualification decision, not authentication by a JSON hash.
It binds the exact previously consumed wire, reviewed worker entry/storage and
already-qualified parent. There is no dispatcher here and no implied settlement.
Generated fixtures may exercise this logic; they never qualify live OLMo work.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import time

from .contracts import ArtifactRef, ModelArtifact, canonical_json, digest, require, require_digest
from .runtime import Runtime
from .language_model_candidate import candidate
from .language_provider_observation import inspect_terminal
from .language_modal_observer_v1 import LanguageModalObserverV1, sources as observer_sources
from .language_send_readback import inspect_acknowledgement
from .language_send_journal import SEND, RECEIPT
from .language_admission import PREFIX as WRITER
from .language_reader_admission import PREFIX as READER
from .remote_acceptance import SourcePinnedObserver, _observer_pins

AUTHORITY = "language.model.qualification.v1:"
PUBLICATION = "language.model.publication.v1:"
BACKENDS = {"generated_cpu_fixture": "language_generated_fixture_v1", "pinned_pretrained": "olmo_lifecycle_v1"}
LIMITATIONS = (
    "Authenticated terminal returns and qualified reader loading are not intelligence or improvement evidence.",
    "Prior authenticated dispatch/ACK provenance, worker entry, storage custody and parent provenance rely on explicit external director qualification.",
    "Billing, final costs, settlement, evaluation and continuation authorization remain separate.",
    "No new send or retry permission is granted; checkpoint bytes and raw provider responses remain private.",
)


def sources():
    names = ("language_model_adoption_v1.py", "language_model_candidate.py", "language_provider_observation.py",
             "language_reader_assessment.py", "language_verification.py", "large_model_reference.py",
             "language_result_assessment.py", "language_reader_supervisor.py", "language_worker_entry.py")
    root = Path(__file__).parent
    return {**observer_sources(), **{name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}}


def _stable(value):
    return {key: item for key, item in value.items() if key not in {"coordinator_head", "candidate_sha256"}}


def _insert(connection, key, value):
    require(connection.execute("SELECT 1 FROM meta WHERE key=?", (key,)).fetchone() is None, "Identity already installed")
    connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


class _AtomicPublication(Runtime):
    """Execute only the fixed original registration/publication actions atomically."""
    def __init__(self, runtime, connection, operations):
        super().__init__(runtime.root)
        self.connection, self.operations = connection, list(operations)

    def _mutate(self, kind, payload, action, **kwargs):
        require(self.operations and self.operations.pop(0) == (kind, payload)
                and not kwargs.get("command_id"), "Closed publication action required")
        return action(self.connection)


class LanguageModelAdoptionV1:
    def __init__(self, runtime, *, writer_observer, reader_observer, expected_sources):
        require(type(self) is LanguageModelAdoptionV1 and type(runtime) is Runtime,
                "Exact private coordinator catalog required")
        self.runtime = runtime
        self._sources = json.loads(canonical_json(expected_sources))
        self._observers = {"writer": writer_observer, "reader": reader_observer}
        self._pins = self._bindings()

    def _bindings(self):
        require(self._sources == sources(), "Explicit reviewed adoption source closure required")
        owners, pins = [], {}
        for role, observer in self._observers.items():
            require(type(observer) is SourcePinnedObserver, "Concrete pinned observer required")
            implementation = observer._implementation
            require(type(implementation) is LanguageModalObserverV1 and implementation.role == role
                    and implementation._runtime is self.runtime, "Same-runtime concrete language observer required")
            pin = _observer_pins(observer)
            require(pin["provider"] == "modal" and pin["source_sha256"] == observer_sources()
                    and canonical_json(pin["deployment_identity"]) == implementation._deployment_bytes,
                    "Exact observer deployment/source required")
            owners.append(implementation._owner); pins[role] = pin
        require(owners[0] is owners[1], "Both observations must use one authenticated owned client")
        require(pins["writer"]["deployment_identity"]["deployment_id"] != pins["reader"]["deployment_identity"]["deployment_id"],
                "Independent writer and reader deployment apps required")
        journal = owners[0]._journal
        if journal is not None:
            tiny_apps = {journal.acceptance(role).observer.pins()["deployment_identity"]["deployment_id"] for role in ("model", "evaluation")}
            require(not tiny_apps.intersection(pin["deployment_identity"]["deployment_id"] for pin in pins.values()),
                    "Language deployments cannot share mutable tiny deployment apps")
        return pins

    def _parent(self, connection, model_id, joined):
        model = json.loads(self.runtime._row(connection, "models", model_id)["body"])
        require("model_" + digest(model) == model_id and model["backend"] == BACKENDS[joined["route"]]
                and model["tensor_digest"] == joined["reference"]["parent_sha256"]
                and model["runtime_digest"] == joined["runtime_sha256"]
                and model.get("verified_load_receipt") is not None, "Qualified exact parent model required")
        ref = model["verified_load_receipt"]
        self.runtime._artifact_refs(connection, [ref], visible=True)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (ref["sha256"],)).fetchone()
        require(row["purpose"] == "load_receipt" and row["media_type"] == "application/json"
                and 0 < row["size_bytes"] <= 65536, "Original coordinator parent load receipt required")
        receipt = json.loads(self.runtime.artifacts.read(ref["sha256"]))
        expected = dict(schema_version=1, verified=True, backend=model["backend"], tensor_digest=model["tensor_digest"],
                        runtime_digest=model["runtime_digest"], payload_sha256=model["payload"]["sha256"] if model["payload"] else None)
        if model["backend_reference"] is not None: expected["backend_reference_digest"] = digest(model["backend_reference"])
        require(type(receipt) is dict and type(receipt.get("schema_version")) is int and receipt.get("verified") is True
                and all(receipt.get(k) == v for k, v in expected.items()), "Parent receipt identity differs")
        return model

    def _qualification(self, value):
        fields = {"schema", "reader_binding_id", "candidate_sha256", "parent_model_id", "observer_pins",
                  "wire_sha256", "qualification_evidence_sha256", "entry_source_sha256", "expires_at"}
        require(type(value) is dict and set(value) == fields and value["schema"] == "language-model-qualification/1",
                "Exact external qualification declaration required")
        require(type(value["reader_binding_id"]) is str and value["reader_binding_id"].startswith("lrdr_")
                and type(value["parent_model_id"]) is str and value["parent_model_id"].startswith("model_"), "Exact qualification identities required")
        require(value["observer_pins"] == self._pins and type(value["wire_sha256"]) is dict
                and set(value["wire_sha256"]) == {"writer", "reader"}, "Original deployment and dispatch pins required")
        for sha in [value["candidate_sha256"], value["qualification_evidence_sha256"], value["entry_source_sha256"], *value["wire_sha256"].values()]:
            require_digest(sha)
        require(type(value["expires_at"]) is int and time.time() < value["expires_at"] <= time.time() + 86400,
                "Current bounded qualification required")

    def _joined(self, declaration):
        joined = candidate(self.runtime, declaration["reader_binding_id"])
        require(joined["route"] in BACKENDS and digest(_stable(joined)) == declaration["candidate_sha256"],
                "Exact assessed language candidate required")
        return joined

    def _checks(self, connection, declaration, joined):
        self._qualification(declaration)
        require(self._bindings() == self._pins, "Observer changed")
        parent = self._parent(connection, declaration["parent_model_id"], joined)
        evidence = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (declaration["qualification_evidence_sha256"],)).fetchone()
        require(evidence is not None and evidence["purpose"] == evidence["visibility"] == "private_continuation"
                and 0 < evidence["size_bytes"] <= 1024**2, "Retained private external qualification evidence required")
        self.runtime.artifacts.verify(evidence["sha256"])
        for role, prefix in (("writer", WRITER), ("reader", READER)):
            binding_id = joined[role + "_binding_id"]
            bound = self.runtime._meta(connection, prefix + binding_id)
            intent = self.runtime._meta(connection, SEND + binding_id)
            require(bound is not None and intent is not None and bound["grant"] is not None
                    and intent["wire_sha256"] == declaration["wire_sha256"][role]
                    and intent["deployment"] == self._pins[role]["deployment_identity"]
                    and self._sources["language_worker_entry.py"] == declaration["entry_source_sha256"],
                    "Qualified worker entry and original consumed dispatch required")
        return parent

    def install_qualification(self, declaration, *, expected_declaration_sha256, expected_head, command_id):
        """Trusted director-only decision; registration itself is not qualification.

        External evidence must actually establish prior authenticated dispatch/ACK
        provenance, exact wire to deployed entry/payload, immutable source,
        independent fresh reader/storage custody and parent provenance. Retaining
        ACK bytes in LanguageSendJournal does not authenticate their origin.
        This method checks their exact joins, not the truth of those assertions.
        No ordinary command/worker route is supplied or authorized by this API.
        """
        require_digest(expected_declaration_sha256)
        declaration = json.loads(canonical_json(declaration)); self._qualification(declaration)
        require(digest(declaration) == expected_declaration_sha256, "Explicit reviewed declaration pin required")
        joined = self._joined(declaration)
        require(joined["coordinator_head"] == expected_head, "Qualification preparation became stale")
        identifier = "lmq_" + digest(declaration)
        def action(connection):
            self._checks(connection, declaration, joined)
            _insert(connection, AUTHORITY + identifier, dict(declaration=declaration, source_sha256=self._sources))
            return dict(qualification_id=identifier, installed=True, model_accepted=False, settlement_authorized=False)
        return self.runtime._mutate("language.model.qualification_installed", {"qualification_sha256": digest(declaration)},
                                    action, expected_head=expected_head, command_id=command_id)

    def _authority(self, connection, identifier):
        value = self.runtime._meta(connection, AUTHORITY + identifier)
        require(value is not None and value["source_sha256"] == self._sources
                and identifier == "lmq_" + digest(value["declaration"]), "Original installed qualification required")
        return value["declaration"]

    def status(self, qualification_id):
        """Inert historical publication read; expiry does not erase accepted history."""
        with self.runtime._read() as connection:
            published = self.runtime._meta(connection, PUBLICATION + qualification_id)
            if published is None: return dict(published=False, settlement_authorized=False)
            model = json.loads(self.runtime._row(connection, "models", published["model_id"])["body"])
            require(digest(model) == published["model_sha256"], "Historical model identity changed")
            return dict(published=True, historical_only=True, current_dependency_usable_not_checked=True, **published["result"])

    def adopt(self, qualification_id, *, expected_head, command_id):
        """Two read-only RPCs, then one atomic receipt/model publication; no send.

        Changed authority, custody, failed/unknown returns or stale heads never
        publish or release holds. Retry can only read the original stored IDs.
        Duplicate successful adoption returns existing metadata without RPCs.
        """
        prior = self.status(qualification_id)
        if prior["published"]: return dict(prior, replayed=True)
        with self.runtime._read() as connection:
            require(self.runtime._head(connection) == expected_head, "Adoption head changed")
            declaration = self._authority(connection, qualification_id)
        joined = self._joined(declaration)
        with self.runtime._read() as connection:
            require(self.runtime._head(connection) == joined["coordinator_head"], "Candidate became stale")
            self._checks(connection, declaration, joined)
        observed = {}
        for role in ("writer", "reader"):
            observed[role] = inspect_terminal(self.runtime, joined[role + "_binding_id"], observer=self._observers[role],
                expected_observer_sha256=digest(self._pins[role]))
            require(observed[role].facts["terminal_state"] == "completed", "Completed original language jobs required")
        # Refresh after unlocked I/O. Changed global heads do not grant sends;
        # original language readback may already have conservatively refused.
        current = self._joined(declaration)
        require(_stable(current) == _stable(joined), "Scientific candidate changed during observation")
        blobs = []
        for role in ("writer", "reader"):
            for raw in (observed[role].dispatch_response, observed[role].terminal_response):
                blobs.append((raw, "private_continuation", "application/octet-stream"))
        receipt = dict(schema_version=1, verified=True, backend=BACKENDS[joined["route"]], tensor_digest=joined["tensor_sha256"],
            runtime_digest=joined["runtime_sha256"], payload_sha256=None, backend_reference_digest=digest(joined["reference"]),
            qualification_sha256=digest(declaration), verification_kind="qualified_language_reader_load_v1", limitations=LIMITATIONS)
        raw_receipt = canonical_json(receipt); receipt_ref = ArtifactRef(hashlib.sha256(raw_receipt).hexdigest(), len(raw_receipt), "application/json", "evidence")
        blobs.append((raw_receipt, "load_receipt", "application/json"))
        model = ModelArtifact(backend=receipt["backend"], parents=(declaration["parent_model_id"],), tensor_digest=joined["tensor_sha256"],
            runtime_digest=joined["runtime_sha256"], trainable_scope=("language_lifecycle:" + joined["arm"],), payload=None,
            backend_reference=joined["reference"], provenance=("catalog:qualified-language-v1", qualification_id,
                "writer_report:" + joined["writer_report_sha256"], "reader_report:" + joined["reader_report_sha256"]), verified_load_receipt=receipt_ref)
        body = json.loads(canonical_json(model))
        operations = []
        for raw, purpose, media in blobs:
            sha = self.runtime.artifacts.put(raw)  # Files may remain after a CAS conflict, but are not authority.
            visibility = "evidence" if purpose == "load_receipt" else "private_continuation"
            operations.append(("artifact.registered", dict(artifact=dict(sha256=sha, size_bytes=len(raw), media_type=media,
                visibility=visibility, schema_version=1), purpose=purpose)))
        operations.append(("model.published", dict(model=body)))
        def action(connection):
            require(self._authority(connection, qualification_id) == declaration, "Installed qualification changed")
            self._checks(connection, declaration, current)
            for role in observed:
                binding_id = joined[role + "_binding_id"]
                intent = self.runtime._meta(connection, SEND + binding_id)
                ack = self.runtime._meta(connection, RECEIPT + binding_id)
                require(digest(intent) == observed[role].facts["dispatch_intent_sha256"]
                        and ack is not None and ack["intent_sha256"] == digest(intent)
                        and ack["response_artifact_sha256"] == hashlib.sha256(observed[role].dispatch_response).hexdigest(),
                        "Original dispatch observation changed before publication")
            require(self.runtime._meta(connection, PUBLICATION + qualification_id) is None, "Publication already committed")
            adapter = _AtomicPublication(self.runtime, connection, operations)
            for raw, purpose, media in blobs: adapter.register_artifact(raw, purpose=purpose, media_type=media)
            adapter.publish_model(model); require(not adapter.operations, "Publication actions incomplete")
            result = dict(model_id=model.id, qualification_id=qualification_id, verification_kind=receipt["verification_kind"],
                settlement_authorized=False, reservation_released=False, capability_confirmed=False, dispatch_authorized=False)
            _insert(connection, PUBLICATION + qualification_id, dict(model_id=model.id, model_sha256=digest(body), result=result,
                private_observation_sha256={role: dict(dispatch=hashlib.sha256(observed[role].dispatch_response).hexdigest(),
                    terminal=hashlib.sha256(observed[role].terminal_response).hexdigest()) for role in observed}))
            return result
        return self.runtime._mutate("language.model.adopted", {"qualification_sha256": digest(declaration), "model_id": model.id},
            action, expected_head=current["coordinator_head"], command_id=command_id)
