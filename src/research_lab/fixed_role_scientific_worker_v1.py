"""Explicit scientific selector for the original fixed-role ownership path.

No SDK construction, deployment/renewal, authority installation, retry or old
phase-B manifest adoption. The caller supplies the genuine configured owner,
producer and coordinator. Effect acceptance is not catalog or financial truth.
"""
import hashlib
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .coordinator_composition_v1 import CoordinatorComposition
from .fixed_role_effect_ownership_v2 import FixedRoleEffectOwnershipV2
from . import fixed_role_effect_ownership_v2 as effects
from .fixed_role_execution_owner_v1 import FixedRoleExecutionOwner, FixedRoleObserver, _PrivateReadback
from . import fixed_role_execution_owner_v1 as execution
from . import fixed_role_target_fence_v2 as fence
from . import finite_stage_start_v4 as stage
from .modal_observer import ModalObservationUnavailable
from .modal_rpc import MAX_ACK_BYTES, MAX_RESPONSE_BYTES, OutputReceipt
from .remote_acceptance import RemoteAcceptance, SourcePinnedObserver
from .remote_catalog import RemoteCatalog
from .remote_evaluation_catalog import RemoteEvaluationCatalog
from .remote_evaluation_followup_v1 import RemoteEvaluationFollowup
from .scientific_execution_admission_v1 import ScientificExecutionAdmission
from .scientific_worker_claim_v1 import ScientificWorkerClaim
from .source_phase import NOFOLLOW, source_map
from .investigators import _identifier
from .runtime import Runtime

GATE = {"branch_id", "plan_digest", "mode_version", "release_id"}
FIELDS = {
    "scientific_training_prepare": {"compilation_id", "expected_version"} | GATE,
    "scientific_evaluation_prepare": {"compilation_id", "model_id", "policy_id"} | GATE,
    "scientific_worker_prepare": {"stage_id"},
    "scientific_wire_prepare": {"role", "submission_id"},
    **{name: {"role", "submission_id"} for name in (
        "remote_send", "remote_observe", "remote_poll", "remote_accept", "remote_mark_unknown")},
}
RECONCILIATION = frozenset({"remote_observe", "remote_poll", "remote_accept", "remote_mark_unknown"})
_METHODS = tuple((cls, name, getattr(cls, name)) for cls, names in (
    (FixedRoleEffectOwnershipV2, ("prepare", "prepare_wire", "observe_once", "accept_once", "mark_unknown", "_owned")),
    (FixedRoleExecutionOwner, ("send_once", "stop_requested")),
    (ScientificExecutionAdmission, ("prepare_training", "prepare_evaluation")),
) for name in names)


def source_fingerprints():
    """Actual local dependencies, plus each unchanged collaborator's closure."""
    result = {}
    local = source_map(Path(__file__).parent, (
        "fixed_role_scientific_worker_v1.py", "coordinator_composition_v1.py",
        "remote_evaluation_followup_v1.py", "source_phase.py"), policy=NOFOLLOW)
    maps = [execution.sources(), effects.sources(), fence.sources()]
    maps += [{"src/research_lab/" + k: v for k, v in value.items()} for value in (
        local, stage.sources(), ScientificWorkerClaim.source_fingerprints(), RemoteAcceptance.source_fingerprints(),
        RemoteCatalog.source_fingerprints(), RemoteEvaluationCatalog.source_fingerprints())]
    for mapping in maps:
        for name, sha in mapping.items():
            require(name not in result or result[name] == sha, "Conflicting scientific source closure")
            result[name] = sha
    return result


def validate_arguments(operation, arguments):
    require(operation in FIELDS and type(arguments) is dict and set(arguments) == FIELDS[operation],
            "Exact fixed-role scientific operation required")
    value = json.loads(canonical_json(arguments))
    for name, item in value.items():
        if name in {"expected_version", "mode_version"}:
            require(type(item) is int and 0 < item <= 100000, "Bounded scientific version required")
        elif name == "plan_digest":
            require_digest(item)
        else:
            _identifier(item)
    if "role" in value:
        require(value["role"] in {"model", "evaluation"}, "Exact scientific role required")
    return value


class FixedRoleScientificWorker:
    __slots__ = ("runtime", "_graph", "_owner", "_producer", "_admission", "_sources", "_composition")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed fixed-role scientific selector")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable scientific selector")

    def __delattr__(self, name):
        raise AttributeError("Immutable scientific selector")

    def __init__(self, composition, owner, producer, *, expected_source_sha256):
        require(type(composition) is CoordinatorComposition and type(composition.runtime) is Runtime
                and type(owner) is FixedRoleExecutionOwner and owner.runtime is composition.runtime
                and type(producer) is FixedRoleEffectOwnershipV2 and producer.runtime is composition.runtime
                and type(producer.science) is ScientificWorkerClaim
                and type(producer.science.admission) is ScientificExecutionAdmission,
                "Exact same-runtime fixed-role scientific collaborators required")
        sources = canonical_json(expected_source_sha256)
        require(json.loads(sources) == source_fingerprints(), "Reviewed scientific source closure differs")
        for name, value in dict(runtime=composition.runtime, _graph=composition, _owner=owner,
                _producer=producer, _admission=producer.science.admission, _sources=sources,
                _composition=canonical_json(composition.binding())).items():
            object.__setattr__(self, name, value)
        self.binding()

    source_fingerprints = staticmethod(source_fingerprints)

    @property
    def ticket(self):
        return self._owner.ticket

    def binding(self):
        require(all(getattr(cls, name) is method for cls, name, method in _METHODS),
                "Original scientific methods changed")
        require(json.loads(self._sources) == source_fingerprints()
                and canonical_json(self._graph.binding()) == self._composition,
                "Scientific source or composition changed")
        p, a, g = self._producer, self._admission, self._graph
        require(type(p) is FixedRoleEffectOwnershipV2 and p.runtime is self.runtime
                and p.science.admission is a and a.runtime is self.runtime and a.director is g.director
                and type(a.followup) is RemoteEvaluationFollowup and a.followup.runtime is self.runtime
                and a.followup.models is g.models and a.followup.evaluations is g.evaluations
                and a.followup.investigators is g.investigators and p.admission is g.admission
                and p._owner is self._owner and self._owner._producer is p
                and self._owner.runtime is self.runtime
                and dict(p._acceptances) == {"training": g.model_acceptance, "evaluation": g.evaluation_acceptance},
                "Original scientific collaborator identities changed")
        for role, acceptance in p._acceptances:
            impl = self._owner._observers.get(role)
            require(type(acceptance) is RemoteAcceptance and type(acceptance.observer) is SourcePinnedObserver
                    and type(impl) is FixedRoleObserver and impl._owner is self._owner
                    and impl._acceptance is acceptance and acceptance.observer._implementation is impl,
                    "Exact original role observer required")
        p._closed()
        return dict(schema="fixed-role-scientific-selector/1", source_sha256=digest(json.loads(self._sources)),
                    composition_sha256=digest(json.loads(self._composition)), dispatch_authorized=False,
                    retry_authorized=False, authority_installed=False)

    def _head(self):
        with self.runtime._read() as c:
            return self.runtime._head(c)

    def _submission(self, role, submission_id):
        expected = "training" if role == "model" else "evaluation"
        with self.runtime._read() as c:
            record, intent, _ = self._producer._owned(c, submission_id)
            require(record["body"]["role"] == expected, "Owned submission role differs")
            return intent

    def _poll(self, role, submission_id, command):
        """Only exact newly finished pending custody is a known pending return."""
        intent = self._submission(role, submission_id)
        impl = self._owner._observers["training" if role == "model" else "evaluation"]
        previous = impl.ticket
        try:
            return self._producer.observe_once(submission_id, expected_head=self._head(), command_id=command)
        except Exception:
            ticket = impl.ticket
            require(ticket is not None and ticket is not previous and ticket.snapshot()["lifecycle_finished"],
                    "No new completed fixed-role read custody")
            outcome = ticket.private_outcome()
            error = outcome.error
            require(type(error) is ModalObservationUnavailable and outcome.value is None,
                    "Read failed or is unknown, not pending")
            bound = error.readback
            require(type(bound) is _PrivateReadback and bound.submission_id == submission_id
                    and bound.intent_sha256 == digest(intent)
                    and bound.dispatch_request_sha256 == intent["dispatch_request_sha256"]
                    and type(bound.transport_receipt) is OutputReceipt
                    and bound.transport_receipt.state == "pending",
                    "Exact original fixed-role pending read required")
            receipt = bound.transport_receipt
            require(type(receipt.raw_response) is bytes and 0 < len(receipt.raw_response) <= MAX_RESPONSE_BYTES
                    and type(bound.dispatch_response) is bytes and 0 < len(bound.dispatch_response) <= MAX_ACK_BYTES,
                    "Complete pending ACK/output custody required")
            # The real owner retained these bytes before raising. Do not invent
            # old BoundReadback journal IDs or manufacture another observation.
            return dict(status="pending", submission_id=submission_id, intent_sha256=bound.intent_sha256,
                        request_sha256=receipt.request_sha256,
                        raw_response_sha256=hashlib.sha256(receipt.raw_response).hexdigest(),
                        dispatch_response_sha256=hashlib.sha256(bound.dispatch_response).hexdigest(),
                        retry_authorized=False, fresh_read_permitted=True)

    def invoke(self, operation, arguments, command):
        a = validate_arguments(operation, arguments); _identifier(command); self.binding()
        require(not self._owner.stop_requested(), "Scientific owner admission stopped")
        if operation in {"scientific_training_prepare", "scientific_evaluation_prepare"}:
            method = (self._admission.prepare_training if operation == "scientific_training_prepare"
                      else self._admission.prepare_evaluation)
            return method(**a, expected_head=self._head(), command_id=command)
        if operation == "scientific_worker_prepare":
            return self._producer.prepare(a["stage_id"], expected_head=self._head(), command_id=command)
        self._submission(a["role"], a["submission_id"])
        if operation == "scientific_wire_prepare":
            return self._producer.prepare_wire(a["submission_id"], expected_head=self._head())
        if operation == "remote_send":
            return self._owner.send_once(a["submission_id"], expected_head=self._head(), command_id=command)
        if operation == "remote_poll":
            return self._poll(a["role"], a["submission_id"], command)
        method = {"remote_observe": self._producer.observe_once, "remote_accept": self._producer.accept_once,
                  "remote_mark_unknown": self._producer.mark_unknown}[operation]
        return method(a["submission_id"], expected_head=self._head(), command_id=command)
