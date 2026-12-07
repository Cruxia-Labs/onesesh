"""Durable one-shot serial enrollment renewal, with explicit external review.

No SDK, client discovery or second database owner. A versioned owned lifecycle
calls the private effect routes only while holding actual role custody. Missing
ACK/readback/review/cost keeps both the role and deployment obligation fenced.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import time

from .contracts import ContractError, canonical_json, digest, require, require_digest
from . import modal_deployment_effects as effects
from . import modal_renewal_readback_v1 as readback
from . import remote_intervention_records as records
from .modal_deployment_transport import DeploymentReceipt, ModalDeploymentTransport
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects
from .modal_send_journal import SEND
from .remote_acceptance import RemoteAcceptance, SUBMISSION
from .remote_admission import RemoteAdmission
from .remote_catalog import RemoteCatalog
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from .remote_evaluation_followup_v1 import RemoteEvaluationFollowup, SPEC as FOLLOWUP_SPEC
from .remote_intervention_readset import ReadSet
from .runtime import Runtime
from .source_phase import source_map

AUTHORITY = "modal.renewal.authority.v1:"
INTENT = "modal.renewal.intent.v1:"
CONSUMED = "modal.renewal.consumed.v1:"
READ = "modal.renewal.readback.v1:"
READ_CLAIM = "modal.renewal.readback_claim.v1:"
REVIEW = "modal.renewal.review.v1:"
READY = "modal.renewal.ready.v1:"
TARGET = "modal.renewal.target.v1:"
PREDECESSOR = "modal.renewal.predecessor.v1:"
DEPLOYMENT = "modal.renewal.deployment.v1:"
NO = dict(dispatch_authorized=False, retry_authorized=False, scientific_verified=False)
AUTH_FIELDS = {"role", "prior_acceptance_id", "prior_publication_id", "prior_deployment_execution_id",
    "prior_deployment_review_sha256", "next_submission_id", "deployment_execution_id", "deployment_release_sha256",
    "permission_evidence_sha256", "source_sha256", "expires_at"}
SOURCES = tuple(sorted(set(records.SOURCE_FILES) | {"modal_serial_renewal_v1.py", "modal_renewal_readback_v1.py",
    "modal_coordinator_lifecycle_v3.py", "modal_coordinator_lifecycle_v2.py", "modal_coordinator_lifecycle_v1.py",
    "modal_owned_loop.py", "modal_deployment_effects.py", "modal_installed_deployment_effects_v1.py", "modal_deployment_transport.py", "modal_worker_deployment.py",
    "modal_tiny_worker.py", "modal_dispatch.py", "modal_send_journal.py", "modal_readback.py", "modal_observer.py",
    "modal_rpc.py", "modal_wire.py", "remote_evaluation_followup_v1.py"}))


def _same(a, b): return canonical_json(a) == canonical_json(b)


def _insert(c, key, value):
    require(c.execute("SELECT 1 FROM meta WHERE key=?", (key,)).fetchone() is None, "Immutable renewal identity already exists")
    c.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


class _Transaction(Runtime):
    """Join only fixed core outcome+settlement actions to the existing writer."""
    def __init__(self, runtime, connection):
        super().__init__(runtime.root); self.connection = connection

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind in {"attempt.outcome_recorded", "execution.settled"} and not kwargs.get("command_id"), "Closed financial composition required")
        return action(self.connection)


class ModalSerialRenewal:
    __slots__ = ("runtime", "models", "evaluations", "followups", "effects")

    def __setattr__(self, name, value): raise AttributeError("Renewal graph is immutable")
    def __init_subclass__(cls, **kwargs): raise TypeError("Renewal subclasses are unsupported")

    def __init__(self, runtime, *, models, evaluations, followups, deployment_effects):
        require(type(runtime) is Runtime and type(models) is RemoteCatalog and type(evaluations) is RemoteEvaluationCatalog
                and type(followups) is RemoteEvaluationFollowup and models.runtime is evaluations.runtime is followups.runtime is runtime
                and evaluations.models is models and followups.models is models and followups.evaluations is evaluations
                and type(deployment_effects) is InstalledModalDeploymentEffects and deployment_effects.runtime is runtime,
                "Exact same-runtime catalog/follow-up graph required")
        for key, value in dict(runtime=runtime, models=models, evaluations=evaluations, followups=followups,
                               effects=deployment_effects).items(): object.__setattr__(self, key, value)

    @staticmethod
    def source_fingerprints(): return source_map(Path(__file__).resolve().parent, SOURCES)

    def acceptance(self, role):
        require(role in {"model", "evaluation"}, "Closed worker role required")
        value = self.models.acceptance if role == "model" else self.evaluations.acceptance
        require(type(value) is RemoteAcceptance and value.runtime is self.runtime, "Original role acceptance changed")
        return value

    def _private(self, c, sha): return self.effects._private(c, sha)

    def _shape(self, a):
        a = records._plain(a)
        require(type(a) is dict and set(a) == AUTH_FIELDS and a["role"] in {"model", "evaluation"}, "Exact explicit renewal authority required")
        for key in AUTH_FIELDS - {"role", "expires_at", "source_sha256"}:
            (require_digest if key.endswith("sha256") else records._id)(a[key])
        require(type(a["expires_at"]) is int and 0 < a["expires_at"] < 4102444800, "Finite renewal authority expiry required")
        require(_same(a["source_sha256"], self.source_fingerprints()), "Reviewed renewal sources changed")
        return a

    def _old_deployment(self, c, a, prior_intent):
        """Actual successful prior job supplies content use; review supplies charge provenance."""
        key = a["prior_deployment_execution_id"]
        binding = self.runtime._meta(c, effects.BINDING + key)
        require(type(binding) is dict, "Original previous deployment required")
        release = self.runtime._meta(c, effects.RELEASE + binding["release_id"])
        require(type(release) is dict and digest(release) == binding["release_sha256"], "Previous deployment release differs")
        d = release["declaration"]
        enrollment = self.effects._json_private(c, d["enrollment_sha256"])
        require(d["phase"] == "B" and enrollment["binding_id"] == prior_intent["binding_id"]
                and enrollment["request_sha256"] == prior_intent["request"]["request_sha256"]
                and enrollment["deployment_identity"] == prior_intent["observer_pins"]["deployment_identity"], "Previous deployment is not the accepted prior job")
        run = self.runtime._row(c, "executions", key); attempt = self.runtime._row(c, "attempts", binding["attempt_id"])
        require(run["status"] == attempt["status"] == "completed" and not run["needs_reconciliation"]
                and attempt["settled"] == 1 and type(run["settled_spend_nano_usd"]) is int
                and run["reservation_nano_usd"] == 0 and self.runtime._ledger(c)[key]["effective_hold"] == 0,
                "Previous deployment obligation must already be terminal and settled")
        pointer = self.runtime._meta(c, effects.RECEIPT + attempt["id"])
        require(type(pointer) is dict and pointer["snapshot_complete"] is True, "Complete previous deployment custody required")
        manifest = self.effects._json_private(c, pointer["manifest_sha256"])
        self.effects._prior_receipt_closure(c, manifest, pointer)
        require(manifest["binding"] == binding and manifest["result"] is not None
                and manifest["result"]["enrollment_sha256"] == d["enrollment_sha256"], "Previous actual deployment exchange differs")
        review = self.effects._json_private(c, a["prior_deployment_review_sha256"])
        require(type(review) is dict and set(review) == {"schema_version", "kind", "execution_id", "manifest_sha256",
                "actual_cost_nano_usd", "source_record_sha256", "authentication_review_sha256"}
                and type(review["schema_version"]) is int and review["schema_version"] == 1 and review["kind"] == "privileged_reviewed_previous_deployment_v1"
                and review["execution_id"] == key and review["manifest_sha256"] == pointer["manifest_sha256"]
                and type(review["actual_cost_nano_usd"]) is int and review["actual_cost_nano_usd"] == run["settled_spend_nano_usd"],
                "Separately reviewed previous deployment finance required")
        self._private(c, review["source_record_sha256"]); self._private(c, review["authentication_review_sha256"])
        return d

    def _gate(self, c, a, *, fresh):
        a = self._shape(a); acceptance = self.acceptance(a["role"])
        prior = acceptance.require_accepted(c, a["prior_acceptance_id"])
        require(prior["financial_status"]["state"] == "verified_final_bill_settled", "Previous actual worker charge must be verified and settled")
        old_intent = prior["intent"]; pins = acceptance.observer.pins()
        require(pins["provider"] == "modal" and pins == old_intent["observer_pins"], "Original Modal role pins required")
        if a["role"] == "model":
            publication = self.models._publication(c, a["prior_publication_id"])
            require(publication["arguments"]["acceptance_id"] == a["prior_acceptance_id"], "Previous verified model has another accepted job")
            self.models.require_model(c, publication["model_id"])
        else:
            publication = self.evaluations._retained(c, a["prior_publication_id"])
            require(publication["arguments"]["acceptance_id"] == a["prior_acceptance_id"], "Previous verified evaluation has another accepted job")
            self.evaluations.require_result(c, a["prior_publication_id"])
        prior_deployment = self._old_deployment(c, a, old_intent)
        intent, binding = acceptance._intent(c, a["next_submission_id"])
        require(intent["observer_pins"] == pins and intent["release"] == old_intent["release"]
                and intent["submission_id"] != old_intent["submission_id"] and binding["grant"] is None,
                "Renewal must be a fresh request on the unchanged role/image/release")
        require(self.runtime._meta(c, SEND + intent["submission_id"]) is None, "Next scientific send was already consumed")
        RemoteAdmission(self.runtime)._current(c, intent["request"], expires_at=binding["expires_at"])
        if a["role"] == "model":
            origin = records.require_prepared_origin(self.runtime, c, intent=intent)
            parent_id = intent["original_spec"]["parent_model_id"]
            self.models.require_evaluation_model(c, parent_id)
            self.followups.investigators._settled_model_lineage(c, parent_id)
            science = dict(parent_model_id=parent_id, owned_origin=origin)
        else:
            followup_id = self.runtime._meta(c, FOLLOWUP_SPEC + intent["request"]["binding"]["spec_id"])
            _, envelope, _ = self.followups._retained(c, followup_id)
            current, _ = self.followups._derive(c, envelope["arguments"])
            require(current == envelope and envelope["scientific_spec"] == intent["original_spec"]
                    and envelope["scientific_context"] == intent["scientific_context"]
                    and envelope["worker_spec"] == intent["request"]["spec"], "Exact original evaluation follow-up required")
            science = dict(followup_id=followup_id, model_identity=envelope["model_identity"])
        deployment, release, _ = self.effects._bound(c, a["deployment_execution_id"], state="queued" if fresh else None)
        d = release["declaration"]
        require(deployment["release_sha256"] == a["deployment_release_sha256"] and d["phase"] == "B"
                and d["config"] == prior_deployment["config"] and d["oci_image"] == pins["deployment_identity"]["image"]
                and d["account_scope_sha256"] == pins["deployment_identity"]["account_scope_sha256"], "New exact phase-B profile required")
        enrollment = self.effects._json_private(c, d["enrollment_sha256"])
        token = self._private(c, d["token_sha256"])
        require(enrollment["binding_id"] == intent["binding_id"] and enrollment["request_sha256"] == intent["request"]["request_sha256"]
                and enrollment["release_sha256"] == digest(intent["release"]) and enrollment["deployment_identity"] == pins["deployment_identity"]
                and enrollment["resources"] == intent["request"]["spec"]["resources"]
                and enrollment["runtime_sha256"] == intent["release"]["runtime_sha256"]
                and enrollment["token_sha256"] == binding["token_sha256"] == hashlib.sha256(token).hexdigest()
                and d["token_sha256"] != prior_deployment["token_sha256"]
                and d["enrollment_sha256"] != prior_deployment["enrollment_sha256"], "Fresh original request/token enrollment differs")
        self._private(c, a["permission_evidence_sha256"])
        return dict(role=a["role"], prior_submission_id=old_intent["submission_id"], next_submission_id=intent["submission_id"],
            observer_pins=pins, deployment=deployment, declaration_sha256=digest(d), enrollment_sha256=d["enrollment_sha256"],
            token_sha256=d["token_sha256"], scientific_identity=science,
            target_sha256=digest(pins["deployment_identity"]), request_sha256=intent["request"]["request_sha256"],
            permission_expires_at=min(a["expires_at"], binding["expires_at"], d["expires_at"]))

    def install_authority(self, authority_id, declaration, *, expected_head, command_id):
        """Privileged one-renewal permission; not inferred from a proposal or file."""
        records._id(authority_id); records._id(command_id); require_digest(expected_head)
        declaration = self._shape(declaration)
        require(time.time() < declaration["expires_at"] <= time.time() + 3600, "Authority must expire within one hour")
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                material = self._gate(reads, declaration, fresh=True)
                require(self.runtime._head(reads) == expected_head, "Stale event head")
        def action(c):
            reads.verify_current(c); blobs.verify_current(); self._shape(declaration)
            now = time.time()
            require(now < material["permission_expires_at"] and declaration["expires_at"] <= now + 3600,
                    "Renewal permission expired before authority installation")
            value = dict(authority_id=authority_id, declaration=declaration, material=material, installation_command_id=command_id)
            _insert(c, AUTHORITY + authority_id, value)
            return dict(authority_id=authority_id, authority_sha256=digest(value), **NO)
        return self.runtime._mutate("modal.renewal.authority_installed", dict(authority_id=authority_id, declaration=declaration), action,
                                    expected_head=expected_head, command_id=command_id)

    def _authority(self, c, authority_id):
        value = self.runtime._meta(c, AUTHORITY + authority_id)
        require(type(value) is dict and value["authority_id"] == authority_id, "Explicit installed renewal authority required")
        a = self._shape(value["declaration"])
        records._command(c, value["installation_command_id"], "modal.renewal.authority_installed",
            dict(authority_id=authority_id, declaration=a), dict(authority_id=authority_id, authority_sha256=digest(value), **NO))
        return value

    def prepare(self, authority_id, *, expected_head, command_id):
        records._id(command_id); require_digest(expected_head)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                authority = self._authority(reads, authority_id); a = authority["declaration"]
                identifier = "mrenew_" + digest(authority)
                old = self.runtime._meta(reads, INTENT + identifier)
                if old is not None: return dict(renewal_id=identifier, duplicate=True, ready=False, **NO)
                require(time.time() < a["expires_at"], "Renewal authority expired")
                material = self._gate(reads, a, fresh=True)
                require(material == authority["material"] and not self.runtime._meta(reads, "paused"), "Changed or paused renewal")
                target = self.runtime._meta(reads, TARGET + material["target_sha256"])
                if target:
                    previous = self.runtime._meta(reads, INTENT + target)
                    require(previous["material"]["next_submission_id"] == material["prior_submission_id"]
                            and self.runtime._meta(reads, READY + target) is not None, "Serial predecessor is unresolved or differs")
                require(self.runtime._meta(reads, PREDECESSOR + material["prior_submission_id"]) is None
                        and self.runtime._meta(reads, DEPLOYMENT + a["deployment_execution_id"]) is None,
                        "A predecessor or deployment already belongs to a renewal")
                require(self.runtime._head(reads) == expected_head, "Stale event head")
        value = dict(schema_version=1, renewal_id=identifier, authority_id=authority_id, authority_sha256=digest(authority), material=material)
        def action(c):
            reads.verify_current(c); blobs.verify_current(); self._shape(a)
            require(time.time() < material["permission_expires_at"], "Renewal permission expired before preparation")
            _insert(c, INTENT + identifier, value); _insert(c, PREDECESSOR + material["prior_submission_id"], identifier)
            _insert(c, DEPLOYMENT + a["deployment_execution_id"], identifier)
            c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (TARGET + material["target_sha256"], canonical_json(identifier).decode()))
            return dict(renewal_id=identifier, duplicate=False, ready=False, **NO)
        return self.runtime._mutate("modal.renewal.prepared", dict(authority_id=authority_id), action,
                                    expected_head=expected_head, command_id=command_id)

    def _intent(self, c, identifier):
        value = self.runtime._meta(c, INTENT + identifier)
        require(type(value) is dict and value["renewal_id"] == identifier, "Original renewal intent required")
        authority = self._authority(c, value["authority_id"])
        require(identifier == "mrenew_" + digest(authority) and value["authority_sha256"] == digest(authority)
                and value["material"] == authority["material"], "Original renewal binding changed")
        return value, authority["declaration"]

    def status(self, identifier):
        """Private inert custody; no automatic repair, retry, or gate release."""
        with self.runtime._read() as c:
            value, _ = self._intent(c, identifier)
            consumed = self.runtime._meta(c, CONSUMED + identifier)
            observed = self.runtime._meta(c, READ + identifier)
            ready = self.runtime._meta(c, READY + identifier)
            run = self.runtime._row(c, "executions", value["material"]["deployment"]["execution_id"])
            resolved = (ready is not None and run["status"] == "completed" and not run["needs_reconciliation"]
                        and type(run["settled_spend_nano_usd"]) is int and run["reservation_nano_usd"] == 0
                        and run["accepted_result_id"] == ready["outcome_id"]
                        and self.runtime._ledger(c)[run["id"]]["effective_hold"] == 0)
            return dict(renewal_id=identifier, role=value["material"]["role"], consumed=consumed is not None,
                        readback_retained=observed is not None, retained_qualification=ready is not None,
                        qualified_and_settled=resolved, ready=False, deployment_obligation_released=resolved, **NO)

    def _consume(self, identifier, *, expected_head):
        """Only the exact lifecycle-v3 fenced route calls this before any SDK effect."""
        require_digest(expected_head)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                value, a = self._intent(reads, identifier)
                require(self.runtime._meta(reads, CONSUMED + identifier) is None, "Deployment intent already consumed; never retry")
                require(time.time() < a["expires_at"] and not self.runtime._meta(reads, "paused"), "Paused or expired renewal")
                require(self._gate(reads, a, fresh=True) == value["material"], "Renewal changed before consumption")
                require(self.runtime._head(reads) == expected_head, "Stale event head")
        def action(c):
            reads.verify_current(c); blobs.verify_current(); self._shape(a)
            require(time.time() < value["material"]["permission_expires_at"], "Renewal permission expired before consumption")
            _insert(c, CONSUMED + identifier, dict(renewal_id=identifier, intent_sha256=digest(value)))
            return dict(renewal_id=identifier, intent_sha256=digest(value), **NO)
        # No command ID: a stored response must never regrant a deployment.
        return self.runtime._mutate("modal.renewal.consumed", dict(renewal_id=identifier), action, expected_head=expected_head)

    async def _deploy(self, identifier, *, transport, expected_head):
        claim = self._consume(identifier, expected_head=expected_head)
        with self.runtime._read() as c: value, a = self._intent(c, identifier)
        return await self.effects.dispatch(a["deployment_execution_id"], release_sha256=a["deployment_release_sha256"],
                                          transport=transport, expected_head=claim["head"])

    def _expected(self, c, identifier):
        value, a = self._intent(c, identifier)
        require(self.runtime._meta(c, CONSUMED + identifier) is not None, "No consumed deployment exists")
        binding = value["material"]["deployment"]
        pointer = self.runtime._meta(c, effects.RECEIPT + binding["attempt_id"])
        require(type(pointer) is dict and pointer["snapshot_complete"] is True, "Complete actual deployment exchange required")
        manifest = self.effects._json_private(c, pointer["manifest_sha256"])
        self.effects._prior_receipt_closure(c, manifest, pointer)
        result = manifest["result"]
        require(manifest["binding"] == binding and type(result) is dict and result["phase"] == "B"
                and result["enrollment_sha256"] == value["material"]["enrollment_sha256"], "Actual renewed phase-B exchange differs")
        d = self.runtime._meta(c, effects.RELEASE + binding["release_id"])["declaration"]
        expected = dict(app_name=d["config"]["app_name"], environment_name=d["config"]["environment_name"],
            app_id=result["app_id"], function_id=result["function_id"], definition_id=result["definition_id"],
            modal_image_id=result["modal_image_id"], enrollment_sha256=result["enrollment_sha256"],
            deployment_manifest_sha256=pointer["manifest_sha256"])
        return value, readback.validate_expected(expected)

    async def _observe(self, identifier, *, transport):
        def claim(c):
            _, expected = self._expected(c, identifier)
            _insert(c, READ_CLAIM + identifier, dict(expected=expected))
            return expected
        # Bounded readback is also explicit and one-shot. A lost observation is
        # not silently replaced by a fresh one with a convenient current state.
        expected = self.runtime._mutate("modal.renewal.readback_claimed", dict(renewal_id=identifier), claim)
        expected = {key: value for key, value in expected.items() if key != "head"}
        original = None
        try: return await readback.read_once(expected, transport=transport)
        except BaseException as exc: original = exc; raise
        finally:
            try: self._retain_readback(identifier, expected, transport.receipts)
            except BaseException as cleanup:
                if original is None or isinstance(original, Exception) and not isinstance(cleanup, Exception): raise
                original.renewal_readback_retention_failed = True

    def _retain_readback(self, identifier, expected, receipts):
        require(type(receipts) is tuple and len(receipts) <= 3, "Bounded readback custody required")
        rows = []
        for r in receipts:
            require(type(r) is DeploymentReceipt, "Original receipt type required")
            row = {k: v for k, v in asdict(r).items() if k not in {"request_bytes", "response_bytes"}}
            for key in ("request", "response"):
                blob = getattr(r, key + "_bytes")
                row[key + "_sha256"] = None if blob is None else self.runtime.register_artifact(blob, purpose="private_continuation")["artifact"]["sha256"]
            rows.append(row)
        body = dict(expected=expected, receipts=rows)
        sha = self.runtime.register_artifact(canonical_json(body), purpose="private_continuation", media_type="application/json")["artifact"]["sha256"]
        def action(c):
            _, current = self._expected(c, identifier); require(current == expected, "Deployment changed during readback")
            _insert(c, READ + identifier, dict(sha256=sha))
            return dict(renewal_id=identifier, readback_sha256=sha, ready=False, **NO)
        self.runtime._mutate("modal.renewal.readback_retained", dict(renewal_id=identifier, sha256=sha), action)

    def _observed(self, c, identifier):
        value, expected = self._expected(c, identifier)
        pointer = self.runtime._meta(c, READ + identifier)
        require(type(pointer) is dict, "Retained readback required")
        body = self.effects._json_private(c, pointer["sha256"])
        require(body["expected"] == expected and type(body["receipts"]) is list and len(body["receipts"]) == 3, "Exact complete readback required")
        receipts = tuple(DeploymentReceipt(**{k: v for k, v in row.items() if k not in {"request_sha256", "response_sha256"}},
            request_sha256=hashlib.sha256(self._private(c, row["request_sha256"])).hexdigest(),
            request_bytes=self._private(c, row["request_sha256"]),
            response_bytes=None if row["response_sha256"] is None else self._private(c, row["response_sha256"])) for row in body["receipts"])
        facts = readback.facts(expected, receipts)
        identity = dict(renewal_id=identifier, intent_sha256=digest(value), deployment=value["material"]["deployment"],
                        expected=expected, readback_sha256=pointer["sha256"], readback_facts_sha256=digest(facts))
        return identity, facts

    def evidence_identity(self, identifier):
        with self.runtime._read() as c: identity, facts = self._observed(c, identifier)
        return dict(identity=identity, readback_facts=facts, ready=False, **NO)

    def authorize_reviewed_evidence(self, identifier, authority, *, expected_head, command_id):
        """Privileged explicit external authentication/qualification/final-bill review.

This is NOT exposed to workers/investigators or an SDK-derived proof. The trusted
reviewer must actually authenticate the referenced external source records.
        """
        require(type(authority) is readback.ReviewedRenewalEvidence, "Exact privileged evidence authority required")
        authority.__post_init__(); require_digest(expected_head); records._id(command_id)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                identity, _ = self._observed(reads, identifier)
                sources = {key: self._private(reads, sha) for key, sha in asdict(authority).items() if key != "authority_id"}
                readback.reviewed_claims(authority, sources, identity=identity)
        value = dict(authority=asdict(authority), identity=identity, command_id=command_id)
        def action(c):
            reads.verify_current(c); blobs.verify_current(); _insert(c, REVIEW + identifier, value)
            return dict(renewal_id=identifier, authority_sha256=digest(authority), ready=False, **NO)
        return self.runtime._mutate("modal.renewal.evidence_authorized", dict(renewal_id=identifier, authority=asdict(authority)), action,
                                    expected_head=expected_head, command_id=command_id)

    def finalize(self, identifier, *, expected_head, command_id):
        """Finalize ONLY exact readback plus explicitly enrolled external proofs.

No generic reconcile assertion is accepted as qualification. Missing reviewed
source/authentication/final-charge facts leaves the original hold untouched.
        """
        require_digest(expected_head); records._id(command_id)
        with self.runtime.artifacts.capture_reads() as blobs:
            with self.runtime._read() as c, ReadSet(c) as reads:
                old = self.runtime._meta(reads, READY + identifier)
                if old is not None: return dict(renewal_id=identifier, duplicate=True, ready=False, **NO)
                identity, _ = self._observed(reads, identifier)
                enrolled = self.runtime._meta(reads, REVIEW + identifier)
                require(type(enrolled) is dict and enrolled["identity"] == identity, "Explicit external review is missing or differs")
                authority = readback.ReviewedRenewalEvidence(**enrolled["authority"])
                records._command(reads, enrolled["command_id"], "modal.renewal.evidence_authorized",
                    dict(renewal_id=identifier, authority=asdict(authority)), dict(renewal_id=identifier, authority_sha256=digest(authority), ready=False, **NO))
                sources = {k: self._private(reads, sha) for k, sha in asdict(authority).items() if k != "authority_id"}
                proof = readback.reviewed_claims(authority, sources, identity=identity)
                binding = identity["deployment"]; run = self.runtime._row(reads, "executions", binding["execution_id"])
                attempt = self.runtime._row(reads, "attempts", binding["attempt_id"])
                require(run["status"] == attempt["status"] == "running" and not run["needs_reconciliation"]
                        and run["accepted_result_id"] is None and run["settled_spend_nano_usd"] is None and not attempt["settled"],
                        "Only unambiguous original deployment may finalize")
                outcomes = reads.execute("SELECT * FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchall()
                require(len(outcomes) == 1 and outcomes[0]["status"] == "running" and not outcomes[0]["accepted"]
                        and not outcomes[0]["anomaly"] and outcomes[0]["actual_cost_nano_usd"] is None
                        and json.loads(outcomes[0]["artifacts"]) == [identity["expected"]["deployment_manifest_sha256"]]
                        and json.loads(outcomes[0]["receipt"]) == dict(kind="modal_deployment_phase",
                            release_sha256=binding["release_sha256"], deployment_response_received=True, pending_verification=True,
                            private_receipts_retained=True, resource_qualified=False, scientific_result_accepted=False,
                            billing_closed=False, reservation_released=False, exact_pre_send_rpc_custody=False),
                        "Only the original unpriced deployment response may finalize")
                require(not self.runtime._meta(reads, "paused"), "Paused renewal cannot finalize")
        receipt = dict(kind="explicitly_reviewed_serial_renewal_v1", identity=identity, authority_sha256=digest(authority),
                       authentication_status=proof["authentication_status"], sdk_content_attestation=False)
        def action(c):
            reads.verify_current(c); blobs.verify_current()
            transaction = _Transaction(self.runtime, c)
            result = transaction.record_outcome(binding["attempt_id"], "completed", receipt=receipt,
                artifacts=[identity["expected"]["deployment_manifest_sha256"], identity["readback_sha256"]],
                actual_cost_nano_usd=proof["billing"]["actual_cost_nano_usd"])
            require(result["accepted"] and not result["anomaly"], "Original deployment completion required")
            transaction.settle(binding["execution_id"], proof["billing"]["actual_cost_nano_usd"])
            _insert(c, READY + identifier, dict(identity=identity, authority_sha256=digest(authority), outcome_id=result["outcome_id"]))
            return dict(renewal_id=identifier, qualified_and_settled=True, role_unfenced=False, ready=False, **NO)
        return self.runtime._mutate("modal.renewal.qualified_and_settled", dict(renewal_id=identifier, authority_sha256=digest(authority)), action,
                                    expected_head=expected_head, command_id=command_id)

    def _ready(self, c, identifier):
        value, a = self._intent(c, identifier); retained = self.runtime._meta(c, READY + identifier)
        identity, _ = self._observed(c, identifier)
        require(type(retained) is dict and retained["identity"] == identity, "Deployment qualification and settlement required")
        require(self._gate(c, a, fresh=False) == value["material"], "Original worker, science or financial lineage changed")
        enrolled = self.runtime._meta(c, REVIEW + identifier)
        require(type(enrolled) is dict and enrolled["identity"] == identity, "Explicit reviewed authority required")
        authority = readback.ReviewedRenewalEvidence(**enrolled["authority"])
        records._command(c, enrolled["command_id"], "modal.renewal.evidence_authorized",
            dict(renewal_id=identifier, authority=asdict(authority)), dict(renewal_id=identifier, authority_sha256=digest(authority), ready=False, **NO))
        proof = readback.reviewed_claims(authority, {k: self._private(c, sha) for k, sha in asdict(authority).items()
                                                   if k != "authority_id"}, identity=identity)
        require(retained["authority_sha256"] == digest(authority), "Qualification authority changed")
        run = self.runtime._row(c, "executions", a["deployment_execution_id"])
        require(run["status"] == "completed" and not run["needs_reconciliation"]
                and run["accepted_result_id"] == retained["outcome_id"] and type(run["settled_spend_nano_usd"]) is int
                and run["reservation_nano_usd"] == 0 and self.runtime._ledger(c)[run["id"]]["effective_hold"] == 0,
                "Deployment obligation is not resolved")
        require(run["settled_spend_nano_usd"] == proof["billing"]["actual_cost_nano_usd"], "Exact reviewed final deployment cost changed")
        outcome = records._row(c, "outcomes", retained["outcome_id"])
        require(outcome["accepted"] == 1 and outcome["anomaly"] == 0 and outcome["attempt_id"] == identity["deployment"]["attempt_id"]
                and outcome["status"] == "completed" and outcome["actual_cost_nano_usd"] == run["settled_spend_nano_usd"]
                and json.loads(outcome["receipt"]) == dict(kind="explicitly_reviewed_serial_renewal_v1", identity=identity,
                    authority_sha256=digest(authority), authentication_status=proof["authentication_status"], sdk_content_attestation=False),
                "Original reviewed deployment outcome differs")
        require(self.runtime._meta(c, TARGET + value["material"]["target_sha256"]) == identifier,
                "A newer renewal owns this role")
        return value

    def _send_gate(self, c, role, submission_id):
        acceptance = self.acceptance(role)
        identifier = self.runtime._meta(c, TARGET + digest(acceptance.observer.pins()["deployment_identity"]))
        if identifier is not None:
            value = self._ready(c, identifier)
            require(value["material"]["next_submission_id"] == submission_id, "Only the exact renewed submission may send")
