"""Verified terminal image-build completion, not runtime/scientific qualification.

No provider methods, scheduler, billing release, retry or source migration. The
completed-state reader uses actual rows and rechecks original private custody.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import time

from . import modal_image_recovery_effects_v1 as recovery
from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_hash

COMPLETE = "modal.image.operational_completion.v1:"
KIND = "modal.image.operational_completed"
REQUEST_FIELDS = {"schema_version", "execution_id", "original_manifest_sha256", "recovery_manifest_sha256",
                  "observation_id", "permission_sha256"}
FLAGS = dict(provider_build_completed=True, image_qualified=False, runtime_witness_completed=False,
             scientific_result_accepted=False, billing_closed=False, reservation_released=False, dispatch_authorized=False)
prior, old_wire, wire = recovery.prior, recovery.old_wire, recovery.wire
_exact, _id, outcome_receipt = recovery._exact, recovery._id, recovery.outcome_receipt
WORKER, RECEIPT = recovery.WORKER, recovery.RECEIPT
_REGISTER, _OUTCOME = Runtime.register_artifact, Runtime.record_outcome
_READER = recovery.ModalImageRecoveryEffects.read_import
_REUSED = {name: getattr(recovery.ModalImageRecoveryEffects, name) for name in
    ("_private", "_json", "_ref", "_command", "_closure", "_outcome", "_original", "_token",
     "_configuration", "_bound", "_obs_permission", "_observations", "_observation", "_closed")}


def source_fingerprints():
    return recovery.ModalImageRecoveryEffects.source_fingerprints() | {
        "src/research_lab/modal_image_completion.py": source_hash(Path(__file__))}


def _closed(runtime):
    require(type(runtime) is Runtime and Runtime.register_artifact is _REGISTER and Runtime.record_outcome is _OUTCOME,
            "Exact completion Runtime required")
    require(recovery.ModalImageRecoveryEffects.read_import is _READER and all(
        getattr(recovery.ModalImageRecoveryEffects, name) is method for name, method in _REUSED.items()),
        "Original immutable recovery methods changed")
    recovery.ModalImageRecoveryEffects(runtime)._closed()


def _request(execution_id, original_manifest_sha256, recovery_manifest_sha256, observation_id, permission_sha256):
    _id(execution_id)
    for sha in (original_manifest_sha256, recovery_manifest_sha256, permission_sha256): require_digest(sha)
    if observation_id is not None: _id(observation_id)
    return dict(schema_version=1, execution_id=execution_id, original_manifest_sha256=original_manifest_sha256,
                recovery_manifest_sha256=recovery_manifest_sha256, observation_id=observation_id,
                permission_sha256=permission_sha256)


def _permission(runtime, c, request, *, fresh):
    owner = recovery.ModalImageRecoveryEffects(runtime)
    p = owner._json(c, request["permission_sha256"])
    _exact(p, {"schema_version", "kind", "request_sha256", "source_sha256", "expires_at", "evidence_sha256"})
    require(canonical_json({k:v for k,v in p.items() if k not in {"expires_at", "evidence_sha256"}}) == canonical_json(dict(
        schema_version=1, kind="trusted_root_image_operational_completion_v1",
        request_sha256=digest({k:v for k,v in request.items() if k != "permission_sha256"}), source_sha256=source_fingerprints())),
        "Explicit completion permission/source required")
    require(type(p["expires_at"]) is int and 0 < p["expires_at"] < 4102444800, "Bounded completion expiry required")
    owner._private(c, p["evidence_sha256"])
    if fresh:
        require(0 < p["expires_at"] - time.time() <= 3600 and runtime._meta(c, "paused") is False
            and runtime._meta(c, "authority") is not None and runtime._budget(c)["available_nano_usd"] >= 0,
            "Current completion authority required")


class _Atomic(Runtime):
    def __init__(self, runtime, c, kind):
        super().__init__(runtime.root); self.c, self.kind = c, kind

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == self.kind, "Fixed atomic completion operation required")
        return action(self.c)


def _result(request, view, ref, outcome_id):
    return dict(execution_id=request["execution_id"], attempt_id=view["recovery_attempt_id"], outcome_id=outcome_id,
                certificate_sha256=ref["sha256"], operational_completion=True, **FLAGS)


def _completed(runtime, c, execution_id):
    """Authenticate terminal transition before allowing completed-state custody."""
    pointer = runtime._meta(c, COMPLETE + execution_id)
    _exact(pointer, {"certificate_sha256", "outcome_id", "command_id"})
    owner = recovery.ModalImageRecoveryEffects(runtime)
    ref = owner._ref(c, pointer["certificate_sha256"])
    certificate = owner._json(c, ref["sha256"])
    _exact(certificate, {"schema_version", "kind", "request", "source_sha256", "provenance",
        "prior_outcome_id", "prior_recovery_status", "observation_ids", *FLAGS})
    request = certificate["request"]; _exact(request, REQUEST_FIELDS)
    require(canonical_json(request) == canonical_json(_request(request["execution_id"], request["original_manifest_sha256"],
        request["recovery_manifest_sha256"], request["observation_id"], request["permission_sha256"]))
        and execution_id == request["execution_id"] and canonical_json({k:certificate[k] for k in FLAGS}) == canonical_json(FLAGS)
        and type(certificate["schema_version"]) is int and certificate["schema_version"] == 1
        and certificate["kind"] == "verified_image_build_completion_v1"
        and certificate["source_sha256"] == source_fingerprints()
        and certificate["prior_recovery_status"] in {"running", "uncertain"}, "Exact completion certificate required")
    _permission(runtime, c, request, fresh=False)
    view = certificate["provenance"]
    _exact(view, set(recovery.RecoveredImport.__dataclass_fields__))
    require(view["execution_id"] == execution_id and view["image_qualified"] is False
        and view["original_attempt_id"] != view["recovery_attempt_id"], "Honest split completion provenance required")
    command, reply, seq = owner._command(c, pointer["command_id"])
    expected = _result(request, view, ref, pointer["outcome_id"])
    event = c.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
    require(command["request_hash"] == digest(dict(kind=KIND, payload=request))
        and canonical_json({k:v for k,v in reply.items() if k != "head"}) == canonical_json(expected)
        and event["kind"] == KIND and event["payload"] == canonical_json({**request, "result": expected}).decode(),
        "Exact completion command/event required")
    outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (pointer["outcome_id"],)).fetchone()
    require(outcome is not None, "Original completion outcome required")
    payload = dict(attempt_id=view["recovery_attempt_id"], status="completed", receipt=certificate,
                   artifacts=[ref], actual_cost_nano_usd=None)
    run = runtime._row(c, "executions", execution_id)
    attempt = runtime._row(c, "attempts", view["recovery_attempt_id"])
    require(outcome["attempt_id"] == attempt["id"] and outcome["status"] == "completed"
        and outcome["accepted"] == 1 and outcome["anomaly"] == 0 and outcome["actual_cost_nano_usd"] is None
        and outcome["fingerprint"] == digest(payload) and outcome["receipt"] == canonical_json(certificate).decode()
        and outcome["artifacts"] == canonical_json([ref["sha256"]]).decode()
        and run["status"] == attempt["status"] == "completed" and attempt["execution_id"] == execution_id
        and run["accepted_result_id"] == pointer["outcome_id"] and not run["needs_reconciliation"]
        and not attempt["settled"] and run["settled_spend_nano_usd"] is None,
        "Current nonambiguous operational completion required")
    require(owner._observations(c, execution_id) == certificate["observation_ids"],
            "Post-completion observation inventory changed")
    return {**pointer, "event_seq": seq}, certificate, reply


class _CompletedReader:
    """Explicit revised read path; never changes or substitutes underlying rows."""
    __slots__ = ("runtime", "completed", "certificate")
    source_fingerprints = staticmethod(recovery.ModalImageRecoveryEffects.source_fingerprints)
    _private = recovery.ModalImageRecoveryEffects._private
    _json = recovery.ModalImageRecoveryEffects._json
    _ref = recovery.ModalImageRecoveryEffects._ref
    _command = recovery.ModalImageRecoveryEffects._command
    _closure = recovery.ModalImageRecoveryEffects._closure
    _outcome = recovery.ModalImageRecoveryEffects._outcome
    _original = recovery.ModalImageRecoveryEffects._original
    _token = recovery.ModalImageRecoveryEffects._token
    _configuration = recovery.ModalImageRecoveryEffects._configuration
    _bound = recovery.ModalImageRecoveryEffects._bound
    _obs_permission = recovery.ModalImageRecoveryEffects._obs_permission
    _observations = recovery.ModalImageRecoveryEffects._observations
    read_import = recovery.ModalImageRecoveryEffects.read_import

    def __init__(self, runtime, completed, certificate):
        self.runtime, self.completed, self.certificate = runtime, completed, certificate

    def _closed(self): _closed(self.runtime)

    def _hold(self, c, b, run, attempt):
        require(not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
            and run["accepted_result_id"] == self.completed["outcome_id"]
            and run["reservation_nano_usd"] == run["original_reservation_nano_usd"] + b["declaration"]["reservation_nano_usd"],
            "Both original and recovery holds required")

    def _observation(self, c, b, run, attempt, pointer, observation_id):
        result = _REUSED["_observation"](self, c, b, run, attempt, pointer, observation_id)
        _, _, seq = self._command(c, "modal-image-recovery-observed:" + b["execution_id"] + ":" + observation_id)
        require(seq < self.completed["event_seq"], "Completion cannot predate its observation")
        return result

    def _original_prefix(self, c, d):
        b = self.runtime._meta(c, prior.BINDING + d["original_execution_id"])
        _exact(b, {"schema_version", "execution_id", "attempt_id", "spec_id", "declaration", "declaration_sha256", "target_sha256"})
        old = b["declaration"]
        config = prior.ModalImageEffects(self.runtime)._configuration(c, old)
        require(b["schema_version"] == 1 and b["execution_id"] == d["original_execution_id"]
            and b["attempt_id"] == d["original_attempt_id"] and b["declaration_sha256"] == digest(old)
            and b["target_sha256"] == prior._target(old), "Original binding changed")
        run = self.runtime._row(c, "executions", b["execution_id"])
        attempt = self.runtime._row(c, "attempts", b["attempt_id"])
        spec = c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(spec is not None and json.loads(spec[0]) == prior.ModalImageEffects._spec(old)
            and run["spec_id"] == b["spec_id"] and run["resource"] == "cpu" and run["investigator_id"] is None
            and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == old["reservation_nano_usd"]
            and attempt["execution_id"] == b["execution_id"] and attempt["ordinal"] == 1
            and attempt["worker_id"] == prior.WORKER and attempt["status"] in {"uncertain", "failed"} and not attempt["settled"]
            and run["settled_spend_nano_usd"] is None and run["accepted_result_id"] == self.completed["outcome_id"],
            "Original unresolved app-only attempt required")
        command, reply, claim_seq = self._command(c, "modal-image-claim:" + b["execution_id"])
        require(command["request_hash"] == digest(dict(kind="attempt.claimed", payload=dict(execution_id=b["execution_id"],
            worker_id=prior.WORKER, lease_seconds=360, image_import_binding=b)))
            and reply.get("image_import_binding") == b and reply.get("attempt_id") == b["attempt_id"]
            and reply.get("dispatch_authorized") is True, "Original committed image claim required")
        pointer = dict(manifest_sha256=d["original_manifest_sha256"], receipt_count=1)
        require(self.runtime._meta(c, prior.RECEIPT + b["attempt_id"]) == pointer, "Exact original one-receipt custody required")
        body, rows = self._closure(c, pointer["manifest_sha256"])
        require(body["binding"] == b and body["snapshot_complete"] is True and body["observation_claim"] is None
            and body["observation"] is None and len(rows) == 1, "Only complete app-only prefix supported")
        r = rows[0]
        require(r.method == "AppGetOrCreate" and r.ordinal == 0 and r.wire_attempted is True
            and r.state == "unknown" and r.reason == "refused_or_unknown" and not r.stream_complete
            and r.elapsed_seconds >= 30
            and len(r.responses) == 1 and r.request_sha256 == d["original_request_sha256"]
            and hashlib.sha256(r.responses[0]).hexdigest() == d["original_response_sha256"], "Exact historical app ACK required")
        a = old_wire._sdk()
        expected = a.AppGetOrCreateRequest(app_name=config.app_name, environment_name=config.environment_name,
            object_creation_type=a.OBJECT_CREATION_TYPE_CREATE_IF_MISSING if config.create_if_missing else 0)
        ack = a.AppGetOrCreateResponse.FromString(r.responses[0])
        require(r.request_bytes == expected.SerializeToString(deterministic=True) and old_wire._id(ack.app_id, "ap")
            and ack.app_id == d["app_id"] and (config.expected_app_id is None or config.expected_app_id == ack.app_id),
            "Historical app target differs")
        command, reply, custody_seq = self._command(c, "modal-image-receipts:" + b["attempt_id"])
        require(command["request_hash"] == digest(dict(kind="modal.image.receipts_retained", payload=dict(
            attempt_id=b["attempt_id"], manifest_sha256=pointer["manifest_sha256"])))
            and {k:v for k,v in reply.items() if k != "head"} == pointer, "Original custody command changed")
        ref = self._ref(c, pointer["manifest_sha256"])
        original_id, outcome_seq = self._outcome(c, b, "modal-image-outcome:" + b["attempt_id"], "attempt.outcome_recorded", "uncertain",
            dict(kind="modal_image_import", pending_verification=True, private_receipts_retained=True, image_qualified=False,
                 billing_closed=False, exact_pre_send_rpc_custody=False), ref)
        require(claim_seq < custody_seq < outcome_seq
            and not (self.runtime._meta(c, prior.OBS_INDEX + b["execution_id"]) or [])
            and c.execute("SELECT 1 FROM meta WHERE substr(key,1,?)=?",(len(prior.OBS_CLAIM+b["execution_id"]+":"),
                prior.OBS_CLAIM+b["execution_id"]+":")).fetchone() is None, "Original app-only custody order required")
        return b, run, config, ref, original_id, outcome_seq

    def _custody(self, c, execution_id):
        b, run, attempt = self._bound(c, execution_id)
        old, _, config = self._configuration(c, b["declaration"])
        self._hold(c, b, run, attempt)
        require(b["spec_id"] == old["spec_id"] and b["target_sha256"] == old["target_sha256"]
            and run["status"] == attempt["status"] and run["status"] == "completed"
            and attempt["worker_id"] == WORKER, "Original unresolved recovery required")
        command, reply, claim_seq = self._command(c, "modal-image-recovery-claim:" + b["attempt_id"])
        require(command["request_hash"] == digest(dict(kind="attempt.claimed", payload=dict(execution_id=execution_id,
            worker_id=WORKER, lease_seconds=360, image_recovery_binding=b))) and reply.get("image_recovery_binding") == b
            and reply.get("dispatch_authorized") is True and reply.get("attempt_id") == b["attempt_id"], "Original recovery claim required")
        pointer = self.runtime._meta(c, RECEIPT + b["attempt_id"]); _exact(pointer, {"manifest_sha256", "receipt_count"})
        body, rows = self._closure(c, pointer["manifest_sha256"])
        require(body["binding"] == b and body["observation_claim"] is None and body["snapshot_complete"] is True
            and pointer["receipt_count"] == len(rows) and len(rows) in (3,4)
            and [r.method for r in rows[:3]] == list(wire.UNARY), "Complete remaining-phase creation custody required")
        command, reply, custody_seq = self._command(c, "modal-image-recovery-receipts:" + b["attempt_id"])
        require(command["request_hash"] == digest(dict(kind="modal.image.recovery_receipts", payload=dict(attempt_id=b["attempt_id"],
            manifest_sha256=pointer["manifest_sha256"]))) and {k:v for k,v in reply.items() if k != "head"} == pointer, "Original recovery custody command required")
        outcome_row = c.execute("SELECT * FROM outcomes WHERE attempt_id=?", (b["attempt_id"],)).fetchall()
        require({row["id"] for row in outcome_row} == {self.certificate["prior_outcome_id"], self.completed["outcome_id"]}, "Exact completed recovery outcome inventory required")
        _, outcome_seq = self._outcome(c, b, "modal-image-recovery-outcome:" + b["attempt_id"], "attempt.outcome_recorded", self.certificate["prior_recovery_status"],
            outcome_receipt(self.certificate["prior_recovery_status"] == "running", True), self._ref(c, pointer["manifest_sha256"]))
        require(claim_seq < custody_seq < outcome_seq < self.completed["event_seq"], "Original recovery/completion order required")
        a = old_wire._sdk(); messages = []
        for r in rows[:3]:
            require(r.state == "received" and r.reason == "response_received" and r.wire_attempted and len(r.responses) == 1,
                "Unambiguous remaining-phase ACK required")
            messages.append((getattr(a,r.method+"Request").FromString(r.request_bytes), getattr(a,r.method+"Response").FromString(r.responses[0])))
        secret, secret_ack = messages[0]; env, env_ack = messages[1]; request, ack = messages[2]
        require(secret == a.SecretGetOrCreateRequest(app_id=b["declaration"]["app_id"], environment_name=config.environment_name,
            object_creation_type=a.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP,
            env_dict={"REGISTRY_USERNAME":"AWS", "REGISTRY_PASSWORD":config.registry_password})
            and old_wire._id(secret_ack.secret_id,"st") and env == a.EnvironmentGetOrCreateRequest(deployment_name=config.environment_name)
            and old_wire._id(env_ack.environment_id,"en") and request == old_wire._image_request(a,b["declaration"]["app_id"],config.registry_image,secret_ack.secret_id)
            and old_wire._id(ack.image_id,"im")
            and all(r.request_bytes == req.SerializeToString(deterministic=True) for r,(req,_) in zip(rows[:3],messages)), "Exact split custody joins required")
        return b, run, attempt, old, pointer, rows, ack


def read_import(runtime, c, execution_id, *, original_manifest_sha256, recovery_manifest_sha256, observation_id=None):
    _closed(runtime); _id(execution_id)
    args = dict(original_manifest_sha256=original_manifest_sha256, recovery_manifest_sha256=recovery_manifest_sha256,
                observation_id=observation_id)
    if runtime._meta(c, COMPLETE + execution_id) is None:
        return recovery.ModalImageRecoveryEffects(runtime).read_import(c, execution_id, **args)
    completed, certificate, _ = _completed(runtime, c, execution_id)
    request = certificate["request"]
    require(all(request[k] == v for k,v in args.items()), "Original completion evidence selection required")
    view = _CompletedReader(runtime, completed, certificate).read_import(c, execution_id, **args)
    require(canonical_json(asdict(view)) == canonical_json(certificate["provenance"]), "Completion provenance changed")
    return view


def complete_once(runtime, execution_id, *, original_manifest_sha256, recovery_manifest_sha256,
                  observation_id=None, permission_sha256, expected_head, command_id):
    _closed(runtime); _id(command_id); require_digest(expected_head)
    request = _request(execution_id, original_manifest_sha256, recovery_manifest_sha256, observation_id, permission_sha256)
    args = dict(original_manifest_sha256=original_manifest_sha256, recovery_manifest_sha256=recovery_manifest_sha256,
                observation_id=observation_id)
    # Historical replay is a guarded read, never fresh execution authority.
    with runtime._read() as c:
        if runtime._meta(c, COMPLETE + execution_id) is not None:
            _, certificate, reply = _completed(runtime, c, execution_id)
            pointer = runtime._meta(c, COMPLETE + execution_id)
            require(pointer["command_id"] == command_id and canonical_json(certificate["request"]) == canonical_json(request),
                    "Completion already retained; no second transition")
            read_import(runtime, c, execution_id, **args)
            return {**reply, "command_replayed": True, "current_provenance_usable": True}

    def action(c):
        require(runtime._meta(c, COMPLETE + execution_id) is None, "Completion already retained")
        _permission(runtime, c, request, fresh=True)
        owner = recovery.ModalImageRecoveryEffects(runtime)
        view = owner.read_import(c, execution_id, **args)
        b, run, attempt = owner._bound(c, execution_id)
        previous = c.execute("SELECT id FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchall()
        require(len(previous) == 1, "Exact prior recovery outcome required")
        certificate = dict(schema_version=1, kind="verified_image_build_completion_v1", request=request,
            source_sha256=source_fingerprints(), provenance=asdict(view), prior_outcome_id=previous[0][0],
            prior_recovery_status=run["status"], observation_ids=owner._observations(c, execution_id), **FLAGS)
        ref = _REGISTER(_Atomic(runtime, c, "artifact.registered"), canonical_json(certificate),
            purpose="private_continuation", media_type="application/json")["artifact"]
        outcome = _OUTCOME(_Atomic(runtime, c, "attempt.outcome_recorded"), attempt["id"], "completed",
            receipt=certificate, artifacts=[ref], actual_cost_nano_usd=None)
        require(outcome["accepted"] is True and outcome["anomaly"] is False and outcome["duplicate"] is False,
                "One nonambiguous operational completion required")
        owner._insert(c, COMPLETE + execution_id, dict(certificate_sha256=ref["sha256"], outcome_id=outcome["outcome_id"],
                                                      command_id=command_id))
        return _result(request, asdict(view), ref, outcome["outcome_id"])
    reply = runtime._mutate(KIND, request, action, expected_head=expected_head, command_id=command_id)
    # A concurrent same-command replay must still revalidate current custody.
    with runtime._read() as c:
        read_import(runtime, c, execution_id, **args)
    return {**reply, "current_provenance_usable": True}
