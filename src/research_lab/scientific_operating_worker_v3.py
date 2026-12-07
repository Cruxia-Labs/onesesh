"""Image-bound scientific preparation; new B readiness and sends remain closed.

No deployment admission, raw scientific preparation, automatic retry or claim
recovery is exposed. Preparation and send consumption are durable before effect;
an interrupted return is held, not permission to reconstruct an effect.
"""
import json
from pathlib import Path
import secrets
import time

from .contracts import canonical_json, digest, require, require_digest
from .investigators import _identifier
from .coordinator_composition_v1 import CoordinatorComposition
from .modal_coordinator_lifecycle_v3 import ModalCoordinatorLifecycleV3
from .modal_serial_renewal_v1 import ModalSerialRenewal, SOURCES as RENEWAL_SOURCES
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects
from .remote_evaluation_followup_v1 import RemoteEvaluationFollowup
from .remote_intervention_director import RemoteInterventionDirector
from .remote_admission import RemoteAdmission
from .scientific_execution_admission_v1 import ScientificExecutionAdmission, ADMISSION
from .scientific_worker_claim_v1 import ScientificWorkerClaim, CLAIM, SOURCE_FILES as CLAIM_SOURCES
from .research_operating_worker_v1 import OperatingWorker, _head, FIELDS as ORIGINAL_FIELDS
from .research_operating_queue_v1 import _configuration as queue_configuration
from .remote_worker_contracts import validate_request
from . import modal_tiny_worker as worker
from . import image_bound_enrollment_v2 as enrollment_builder
from .worker_image_enrollment_v1 import WorkerImageEnrollment, sources as enrollment_sources
from .worker_image_enrollment_v2 import HistoricalWorkerImageEnrollment, sources as history_sources
from .worker_image_release_v1 import ImageReleaseExpectation, require_worker_image_compatibility
from . import remote_intervention_records as records
from .source_phase import source_map

RELEASE = "scientific.operating.release.v3:"
CONSUMED = "scientific.operating.prepare.consumed.v1:"
PREPARED = "scientific.operating.prepared.v1:"
SEND = "scientific.operating.send.consumed.v1:"
SOURCES = tuple(sorted(set(CLAIM_SOURCES) | set(RENEWAL_SOURCES) | {
    "scientific_operating_worker_v3.py", "worker_image_enrollment_v2.py",
    "scientific_operating_worker_v1.py", "scientific_operating_worker_v2.py",
    "worker_image_enrollment_v1.py", "worker_image_release_v1.py",
    "image_bound_enrollment_v1.py", "image_bound_enrollment_v2.py", "research_operating_worker_v1.py",
    "research_operating_queue_v1.py", "research_cycle_driver_v1.py",
    "remote_tls_transport.py", "coordinator_composition_v1.py"}))
RECONCILIATION = frozenset({"remote_poll", "bootstrap_readback", "bootstrap_finalize",
                          "renewal_readback", "renewal_finalize"})
FIELDS = {k: ORIGINAL_FIELDS[k] for k in RECONCILIATION | {"worker_prepare", "remote_send"}}
GATE = {"branch_id", "plan_digest", "mode_version", "release_id"}
FIELDS["scientific_training_prepare"] = {"compilation_id", "expected_version"} | GATE
FIELDS["scientific_evaluation_prepare"] = {"compilation_id", "model_id", "policy_id"} | GATE


def _insert(c, key, value):
    require(c.execute("SELECT 1 FROM meta WHERE key=?", (key,)).fetchone() is None,
            "Scientific operation already consumed; reconcile without retry")
    c.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


def _image_references(value):
    require(type(value) is dict and set(value)=={"model","evaluation"}, "Both role image enrollments required")
    refs=json.loads(canonical_json(value))
    for ref in refs.values():
        require(type(ref) is dict and set(ref)=={"enrollment_id","enrollment_sha256"}, "Exact image enrollment reference required")
        _identifier(ref["enrollment_id"]); require_digest(ref["enrollment_sha256"])
    return refs

def _entrypoint_bytes():
    import os, stat
    path=Path(worker.__file__);fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    failure=None;raw=None
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=1024*1024,"Bounded genuine entrypoint source required")
        raw=os.read(fd,before.st_size+1);after=os.fstat(fd);named=os.stat(path,follow_symlinks=False)
        def identity(st):return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        require(len(raw)==before.st_size and identity(before)==identity(after)==identity(named),"Entrypoint changed")
    except BaseException as exc:failure=exc
    try:os.close(fd)
    except BaseException as exc:
        if failure is None or (isinstance(failure,Exception) and not isinstance(exc,Exception)):failure=exc
    if failure is not None:raise failure
    return raw


class _WorkerView:
    """Fixed genuine collaborator projection required by the frozen worker.

    This is not a CoordinatorComposition substitute and does not claim broker
    enrollment. It contains no caller-supplied operation or callback.
    """
    __slots__ = ("runtime", "director", "admission", "_followup")
    def __setattr__(self, k, v): raise AttributeError("Immutable worker view")
    def __delattr__(self, k): raise AttributeError("Immutable worker view")
    def __init__(self, director, remote_admission, followup):
        require(type(director) is RemoteInterventionDirector and type(remote_admission) is RemoteAdmission
                and type(followup) is RemoteEvaluationFollowup
                and director.runtime is remote_admission.runtime is followup.runtime
                and director.models is followup.models and director.investigators is followup.investigators,
                "Exact genuine scientific collaborator projection required")
        for k, v in dict(runtime=director.runtime, director=director, admission=remote_admission,
                         _followup=followup).items(): object.__setattr__(self, k, v)

    def binding(self):
        self.director._closed(); self._followup._closed()
        return dict(schema="scientific-worker-collaborators/1", coordinator_root=str(self.runtime.root),
            model_profile_sha256=digest(self.director.models._profile()),
            evaluation_profile_sha256=digest(self._followup.evaluations._profile()),
            model_observer_sha256=digest(self.director.models.acceptance.observer.pins()),
            evaluation_observer_sha256=digest(self._followup.evaluations.acceptance.observer.pins()))


class ImageBoundScientificWorkerV3:
    __slots__ = ("runtime", "_graph", "_owner", "_renewals", "_effects", "_admission",
                 "_claim", "_images", "_historical_images", "_image_refs", "_configuration_bytes", "_release_id", "_release_sha256", "_original")
    def __setattr__(self, k, v): raise AttributeError("Immutable scientific operating graph")
    def __delattr__(self, k): raise AttributeError("Immutable scientific operating graph")
    def __init_subclass__(cls, **kw): raise TypeError("Closed scientific operating worker")

    @staticmethod
    def source_fingerprints(): return source_map(Path(__file__).parent, SOURCES)

    @staticmethod
    def install_release(graph, claim, *, configuration, image_enrollments, release_id, expected_head, command_id):
        require(type(graph) is CoordinatorComposition and type(claim) is ScientificWorkerClaim
                and claim.admission.director is graph.director, "Exact scientific production graph required")
        graph.binding()
        return ImageBoundScientificWorkerV3.install_collaborator_release(graph.director, graph.admission,
            claim.admission.followup, claim, configuration=configuration, image_enrollments=image_enrollments, release_id=release_id,
            expected_head=expected_head, command_id=command_id)

    @staticmethod
    def install_collaborator_release(director, remote_admission, followups, claim, *, configuration, image_enrollments,
                                    release_id, expected_head, command_id):
        graph = _WorkerView(director, remote_admission, followups)
        require(type(claim) is ScientificWorkerClaim and claim.admission.director is director
                and claim.admission.followup is followups, "Exact scientific claim collaborators required")
        _identifier(release_id)
        config = queue_configuration(configuration, digest(configuration))
        refs = _image_references(image_enrollments)
        body = dict(schema_version=3, image_enrollments=refs, release_id=release_id,
                    source_sha256=ImageBoundScientificWorkerV3.source_fingerprints(),
                    composition_sha256=digest(graph.binding()), configuration_sha256=digest(config),
                    claim_release_id=claim._release_id, claim_release_sha256=claim._release_sha256)
        def action(c):
            claim._release(c)
            require(body["source_sha256"] == ImageBoundScientificWorkerV3.source_fingerprints(),
                    "Scientific operating source changed")
            _insert(c, RELEASE + release_id, body)
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return graph.runtime._mutate("scientific.operating.release.installed.v3", body, action,
                                    expected_head=expected_head, command_id=command_id)

    @classmethod
    def from_composition(cls, graph, owner, followups, renewals, deployment_effects, *,
                         admission, claim, configuration, image_enrollments, release_id, release_sha256):
        require(type(graph) is CoordinatorComposition, "Exact production coordinator required")
        graph.binding()
        return cls(graph.director, graph.admission, owner, followups, renewals, deployment_effects,
                   admission=admission, claim=claim, configuration=configuration, image_enrollments=image_enrollments,
                   release_id=release_id, release_sha256=release_sha256)

    def __init__(self, director, remote_admission, owner, followups, renewals, deployment_effects, *,
                 admission, claim, configuration, image_enrollments, release_id, release_sha256):
        graph = _WorkerView(director, remote_admission, followups)
        require(type(owner) is ModalCoordinatorLifecycleV3
                and owner._runtime is graph.runtime
                and type(followups) is RemoteEvaluationFollowup and followups.runtime is graph.runtime
                and followups.investigators is director.investigators and followups.models is director.models
                and type(renewals) is ModalSerialRenewal and renewals.runtime is graph.runtime
                and renewals.followups is followups and renewals.models is director.models
                and renewals.evaluations is followups.evaluations and owner._journal is renewals
                and type(deployment_effects) is InstalledModalDeploymentEffects
                and deployment_effects is renewals.effects
                and type(admission) is ScientificExecutionAdmission and admission.director is graph.director
                and admission.followup is followups and type(claim) is ScientificWorkerClaim
                and claim.admission is admission, "Exact same-owner scientific operating graph required")
        config = queue_configuration(configuration, digest(configuration))
        _identifier(release_id); require_digest(release_sha256)
        for k, v in dict(runtime=graph.runtime, _graph=graph, _owner=owner, _renewals=renewals,
            _effects=deployment_effects, _admission=admission, _claim=claim,
            _images=WorkerImageEnrollment(deployment_effects, expected_sources=enrollment_sources()),
            _historical_images=HistoricalWorkerImageEnrollment(deployment_effects, expected_sources=history_sources()),
            _image_refs=_image_references(image_enrollments),
            _configuration_bytes=canonical_json(config), _release_id=release_id,
            _release_sha256=release_sha256).items(): object.__setattr__(self, k, v)
        with self.runtime._read() as c: self._release(c)
        object.__setattr__(self, "_original", OperatingWorker(graph, owner, followups, renewals, deployment_effects, config))

    @property
    def _configuration(self): return json.loads(self._configuration_bytes)

    @property
    def ticket(self): return self._original.ticket

    def _release(self, c, *, current=True):
        body = self.runtime._meta(c, RELEASE + self._release_id)
        require(type(body) is dict and digest(body) == self._release_sha256
                and body["release_id"] == self._release_id
                and body["composition_sha256"] == digest(self._graph.binding())
                and body["schema_version"] == 3 and body["image_enrollments"] == self._image_refs
                and body["configuration_sha256"] == digest(self._configuration)
                and body["claim_release_id"] == self._claim._release_id
                and body["claim_release_sha256"] == self._claim._release_sha256,
                "Installed exact scientific operating release required")
        if current:
            require(body["source_sha256"] == self.source_fingerprints(), "Scientific operating source changed")
            self._claim._release(c)
        return body

    @staticmethod
    def _validate_arguments(operation, a):
        require(operation in FIELDS and type(a) is dict and set(a) == FIELDS[operation],
                "Closed scientific worker operation and exact fields required")
        if "role" in a: require(a["role"] in {"model", "evaluation"}, "Exact worker role required")


    def _image(self,c,role,release,deployment,*,historical=False):
        reader=self._historical_images if historical else self._images
        image=reader.require(c,**self._image_refs[role])
        require(image["oci_image"]==release["image"]==deployment["image"]
            and image["account_scope_sha256"]==deployment["account_scope_sha256"]
            and deployment["worker_release_sha256"]==digest(release),
            "Scientific role image/account/release differs from director enrollment")
        acceptance=self._renewals.acceptance(role)
        acceptance._release(c)
        require(acceptance.observer.pins()["deployment_identity"]==deployment,
                "Original installed role observer differs")
        descriptor=self._effects._private(c,image["descriptor_sha256"],32768)
        expected=ImageReleaseExpectation(image["descriptor_sha256"],image["oci_image"],
            image["modal_image_id"],image["account_scope_sha256"])
        require_worker_image_compatibility(descriptor,expected=expected,
            scientific_sources=release['source_sha256'],scientific_runtime_sha256=release['runtime_sha256'],
            entrypoint=worker.modal_worker,entrypoint_source=_entrypoint_bytes())
        return descriptor,expected

    def _consume_prepare(self, a, command, pointer):
        fresh = False
        def action(c):
            nonlocal fresh
            self._release(c)
            # Claim validation remains inside ScientificWorkerClaim's original
            # claim transaction. This consumes invocation, not send permission.
            _insert(c, CONSUMED + digest(command), dict(arguments=a, command_id=command,
                execution_id=pointer["execution_id"], release_sha256=self._release_sha256))
            fresh = True
            return dict(consumed=True, dispatch_authorized=False)
        self.runtime._mutate("scientific.operating.prepare.consumed.v1",
            dict(arguments=a, command_id=command, release_sha256=self._release_sha256), action,
            expected_head=_head(self.runtime), command_id=command + ":consume")
        require(fresh, "Preparation already consumed; reconcile without retry")

    def _validate_committed(self, c, a, command, result):
        release = self._release(c, current=False)
        require(release['source_sha256'] == self.source_fingerprints(),
                'Historical scientific operating source changed')
        role = "training" if a["role"] == "model" else "evaluation"
        proof = self.runtime._meta(c, CLAIM + result["execution_id"])
        require(type(proof) is dict and proof["role"] == role and proof["origin_id"] == a["origin_id"]
                and proof["execution_id"] == result["execution_id"] and proof["attempt_id"] == result["attempt_id"]
                and proof["claim_command_id"] == "scientific-claim-" + digest(command)
                and proof["release_id"] == self._claim._release_id
                and proof["release_sha256"] == self._claim._release_sha256,
                "Exact retained scientific claim proof required")
        admitted = self.runtime._meta(c, ADMISSION + result["execution_id"])
        require(digest(admitted) == proof["admission_sha256"], "Scientific admission changed")
        if role == "training":
            pointer = self.runtime._meta(c, records.PREPARED + a["origin_id"])
            original = records.require_compilation(self.runtime, c, a["origin_id"])
            compiled = original["envelope"]["compiled"]
        else:
            pointer, compiled, _ = self._admission.followup._retained(c, a["origin_id"])
        require(digest(pointer) == proof["pointer_sha256"], "Original scientific pointer changed")
        self._admission._retained_admission(c, pointer, admitted["gate"], pointer["prepare_command_id"])
        acceptance = self._renewals.acceptance(a["role"])
        intent, _ = acceptance._intent(c, result["submission_id"])
        request = intent["request"]
        require(intent["binding_id"] == result["binding_id"]
                and request["binding"]["execution_id"] == proof["execution_id"]
                and request["binding"]["attempt_id"] == proof["attempt_id"]
                and request["binding"]["spec_id"] == proof["scientific_spec_id"]
                and request["binding"]["claim_id"] == proof["claim_command_id"]
                and request["worker_spec_sha256"] == proof["worker_spec_sha256"] == digest(compiled["worker_spec"])
                and request["spec"] == compiled["worker_spec"]
                and intent["scientific_context"] == compiled["scientific_context"]
                and intent["release"]["release_id"] == a["release_id"]
                and digest(intent["release"]) == a["release_sha256"], "Original worker submission differs")
        enrollment = json.loads(self._effects._private(c, result["enrollment_sha256"]))
        retained_request = json.loads(self._effects._private(c, result["request_artifact_sha256"]))
        require(retained_request == request, "Original request custody differs")
        descriptor, expected = self._image(c, a["role"], intent["release"], intent["observer_pins"]["deployment_identity"],historical=True)
        token_bytes = self._effects._private(c, result["token_sha256"])
        enrollment_builder.require_enrollment(self._effects._private(c,result["enrollment_sha256"]),
            descriptor, expected=expected, scientific_release=intent["release"], request=request,
            token=token_bytes.decode("ascii"), deployment=intent["observer_pins"]["deployment_identity"],
            endpoint=self._configuration["endpoint"], entrypoint=worker.modal_worker,
            entrypoint_source=_entrypoint_bytes())
        token = self._effects._private(c, result["token_sha256"])
        require(len(token) == 64 and all(chr(v) in "0123456789abcdef" for v in token), "Retained token custody required")
        return proof, intent

    def _retain_prepared(self, a, command, result):
        def action(c):
            self._release(c)
            proof, intent = self._validate_committed(c, a, command, result)
            consumed = self.runtime._meta(c, CONSUMED + digest(command))
            require(consumed == dict(arguments=a, command_id=command, execution_id=result["execution_id"],
                    release_sha256=self._release_sha256), "Original consumed preparation required")
            _insert(c, PREPARED + result["submission_id"], dict(schema_version=1, arguments=a, command_id=command,
                result=result, claim_sha256=digest(proof), submission_sha256=digest(intent),
                release_id=self._release_id, release_sha256=self._release_sha256))
            return dict(submission_id=result["submission_id"], dispatch_authorized=False)
        return self.runtime._mutate("scientific.operating.prepared.v1",
            dict(submission_id=result["submission_id"], result_sha256=digest(result)), action,
            expected_head=_head(self.runtime), command_id=command + ":retained")

    def _owned_submission(self, c, role, submission_id):
        value = self.runtime._meta(c, PREPARED + submission_id)
        require(type(value) is dict and value["arguments"]["role"] == role
                and value["release_id"] == self._release_id and value["release_sha256"] == self._release_sha256,
                "Owned scientific worker submission required")
        proof, intent = self._validate_committed(c, value["arguments"], value["command_id"], value["result"])
        require(digest(proof) == value["claim_sha256"] and digest(intent) == value["submission_sha256"],
                "Scientific submission provenance changed")
        return value

    def invoke(self, operation, a, command):
        self._validate_arguments(operation, a); _identifier(command)
        a = json.loads(canonical_json(a))
        if operation == "worker_prepare": return self.prepare_worker(a, command)
        if operation in {"scientific_training_prepare", "scientific_evaluation_prepare"}:
            with self.runtime._read() as c: self._release(c)
            method = (self._admission.prepare_training if operation == "scientific_training_prepare"
                      else self._admission.prepare_evaluation)
            return method(**a, expected_head=_head(self.runtime), command_id=command)
        if operation == "remote_send":
            require(False, "Image-bound B readiness/send consumer is not installed")
        # Historical obligations remain reconcilable after mode exit; never
        # route a raw preparation/deployment capability through this facade.
        with self.runtime._read() as c:
            self._release(c, current=False)
            if operation == "remote_poll": self._owned_submission(c, a["role"], a["submission_id"])
        return self._original.invoke(operation, a, command)

    def prepare_worker(self, a, command):
        self._validate_arguments("worker_prepare", a); _identifier(command)
        a = json.loads(canonical_json(a))
        with self.runtime._read() as c: self._release(c)
        role = a["role"]; require(role in {"model", "evaluation"}, "Exact role required")
        pointer, compiled = self._original._origin(role, a["origin_id"])
        with self.runtime._read() as c:
            release = self._graph.admission._release(c, a["release_id"], a["release_sha256"])
        require(compiled["worker_spec"]["release_sha256"] == digest(release), "Original worker release differs")
        acceptance = self._renewals.acceptance(role)
        deployment = acceptance.observer.pins()["deployment_identity"]
        require(deployment["worker_release_sha256"] == digest(release) and deployment["image"] == release["image"],
                "Installed role deployment differs from compiled release")
        with self.runtime._read() as c: self._image(c, role, release, deployment)
        # Retain credentials before the claim; an interrupted consumed queue item
        # is held, never regenerated/reclaimed. The token is never a public return.
        self._consume_prepare(a, command, pointer)
        token = secrets.token_hex(32); token_sha = self._original._put(token.encode("ascii"))
        claim_id = "scientific-claim-" + digest(command)
        claimed = self._claim.claim("training" if role == "model" else "evaluation", a["origin_id"],
            pointer["execution_id"], self._configuration["worker_id"],
            lease_seconds=self._configuration["lease_seconds"], expected_head=_head(self.runtime), command_id=claim_id)
        require(claimed["dispatch_authorized"] is True and not claimed["command_replayed"], "Fresh original claim required")
        require(claimed["attempt_id"] == pointer["attempt_id"] and claimed["spec_id"] == pointer["scientific_spec_id"],
                "Claim differs from original scientific preparation")
        request = dict(schema_version=1, kind="remote_worker_request", binding=dict(execution_id=pointer["execution_id"],
            attempt_id=pointer["attempt_id"], spec_id=pointer["scientific_spec_id"], claim_id=claim_id, claim_head=claimed["head"]),
            spec=compiled["worker_spec"], worker_spec_sha256=digest(compiled["worker_spec"]))
        request["request_sha256"] = digest(request); request = validate_request(request, release=release)
        expires = min(int(claimed["lease_expires_at"]), int(time.time()) + self._configuration["binding_lifetime_seconds"],
                      int(time.time()) + release["caps"]["timeout_seconds"])
        bound = self._graph.admission.bind_claim(request, release_id=a["release_id"], release_sha256=digest(release),
            token_sha256=token_sha, expires_at=expires, expected_head=_head(self.runtime), command_id=command + ":bind")
        submitted = acceptance.prepare_submission(bound["binding_id"], scientific_context=compiled["scientific_context"],
            expected_head=_head(self.runtime), command_id=command + ":submit")
        if role == "model":
            with self.runtime._read() as c:
                records.require_prepared_origin(self.runtime, c, intent=acceptance._intent(c, submitted["submission_id"])[0])
        with self.runtime._read() as c:
            descriptor, expected = self._image(c, role, release, deployment)
        enrollment = enrollment_builder.prepare_enrollment(descriptor, expected=expected,
            scientific_release=release, request=request, token=token, deployment=deployment,
            endpoint=self._configuration["endpoint"], entrypoint=worker.modal_worker,
            entrypoint_source=_entrypoint_bytes())
        enrollment_sha = self._original._put(enrollment); request_sha = self._original._put(request)
        result = dict(role=role, origin_id=a["origin_id"], execution_id=pointer["execution_id"], attempt_id=pointer["attempt_id"],
            submission_id=submitted["submission_id"], binding_id=bound["binding_id"], enrollment_sha256=enrollment_sha,
            token_sha256=token_sha, request_artifact_sha256=request_sha, expires_at=expires,
            deployment_permission_required=True, dispatch_authorized=False)


        self._retain_prepared(a, command, result)
        return result
