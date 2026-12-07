"""One deliberate app-only continuation in the original Runtime execution.

Original late ACK is historical evidence, never relabelled success. Uses the
existing recovery/claim/CAS/hold mechanisms; no new ledger or automatic retry.
"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, replace
from datetime import datetime
import hashlib
import json
from pathlib import Path
import time

from . import modal_image_effects as prior
from . import modal_image_import as old_wire
from . import modal_image_import_recovery_v1 as wire
from . import docker_registry_transfer_effects as registry
from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_hash

BINDING = "modal.image.recovery.v1:"
RECEIPT = "modal.image.recovery.receipts.v1:"
OBS_INDEX = "modal.image.recovery.observations.v1:"
OBS_CLAIM = "modal.image.recovery.observation.claim.v1:"
OBS_RESULT = "modal.image.recovery.observation.result.v1:"
WORKER = "modal-image-app-recovery-v1"
FIELDS = {"schema_version", "original_execution_id", "original_attempt_id", "original_manifest_sha256",
    "original_request_sha256", "original_response_sha256", "app_id", "reconciliation_command_id", "reconciliation_outcome_id",
    "source_sha256", "permission_sha256", "reservation_nano_usd", "expires_at", "token_execution_id",
    "token_manifest_sha256", "pull_principal_arn"}
_RECOVER, _CLAIM, _OUTCOME = Runtime.authorize_recovery, Runtime.claim, Runtime.record_outcome
_CONTINUE, _OBSERVE = wire.continue_import, wire.observe_image
_exact, _id = prior._exact, prior._identifier
CONTROL = (asyncio.CancelledError, KeyboardInterrupt, SystemExit)


@dataclass(frozen=True, slots=True)
class RecoveredImport:
    execution_id: str
    original_attempt_id: str
    recovery_attempt_id: str
    app_id: str
    image_id: str
    account_scope_sha256: str
    environment_name: str
    registry_image: str
    original_manifest_sha256: str
    recovery_manifest_sha256: str
    observation_manifest_sha256: str | None
    image_qualified: bool = False


def reconciliation_receipt(manifest_sha256, response_sha256, app_id):
    return dict(kind="root_verified_app_only_import_failure_v1", original_manifest_sha256=manifest_sha256,
        original_response_sha256=response_sha256, app_id=app_id, late_ack_is_historical_identity=True,
        remaining_phases_not_started=True, original_dispatcher_stopped=True,
        image_qualified=False, billing_closed=False, recovery_authorized=False)


def outcome_receipt(complete, retained):
    return dict(kind="modal_image_app_recovery", phase_completed=complete, private_receipts_retained=retained,
        pending_verification=True, image_qualified=False, billing_closed=False, reservation_released=False)


class _Recovery(Runtime):
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root); self.connection, self.payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "recovery.authorized" and payload == self.payload, "Exact import recovery required")
        return action(self.connection)


class _Claim(Runtime):
    def __init__(self, owner, binding):
        super().__init__(owner.runtime.root); self.owner, self.binding = owner, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Exact recovery claim required")
        def guard(c):
            b, run, attempt = self.owner._bound(c, self.binding["execution_id"])
            require(b == self.binding, "Recovery binding changed")
            self.owner._eligible(c, b, run, attempt, "queued")
            return {**action(c), "image_recovery_binding": b}
        return super()._mutate(kind, {**payload, "image_recovery_binding": self.binding}, guard, **kwargs)


class ModalImageRecoveryEffects:
    __slots__ = ("runtime",)
    _private = prior.ModalImageEffects._private
    _json = prior.ModalImageEffects._json
    _insert = staticmethod(prior.ModalImageEffects._insert)
    _manifest = prior.ModalImageEffects._manifest
    _closure = prior.ModalImageEffects._closure
    _ref = registry.DockerTransferEffects._ref
    _command = registry.DockerTransferEffects._command

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    def __setattr__(self, name, value): raise AttributeError("Immutable recovery Runtime")
    def __init_subclass__(cls, **kwargs): raise TypeError("Recovery adapter is closed")

    @staticmethod
    def source_fingerprints():
        # Sibling files can be reviewed in a staging directory before root installs
        # identical bytes. Stable repository keys never depend on that directory.
        return prior.ModalImageEffects.source_fingerprints() | registry.DockerTransferEffects.source_fingerprints() | {
            "src/research_lab/" + n: source_hash(Path(__file__).with_name(n)) for n in
            ("modal_image_import_recovery_v1.py", "modal_image_recovery_effects_v1.py")}

    def _closed(self):
        prior.ModalImageEffects(self.runtime)._closed()
        require(Runtime.authorize_recovery is _RECOVER and Runtime.claim is _CLAIM and Runtime.record_outcome is _OUTCOME
            and wire.continue_import is _CONTINUE and wire.observe_image is _OBSERVE, "Recovery implementation changed")

    def _outcome(self, c, binding, command_id, kind, status, receipt, ref):
        command, reply, seq = self._command(c, command_id)
        payload = dict(attempt_id=binding["attempt_id"], status=status, receipt=receipt, artifacts=[ref], actual_cost_nano_usd=None)
        row = c.execute("SELECT * FROM outcomes WHERE id=?", (reply.get("outcome_id"),)).fetchone()
        require(row is not None and row["attempt_id"] == binding["attempt_id"] and row["status"] == status
            and row["accepted"] == row["anomaly"] == 0 and row["actual_cost_nano_usd"] is None
            and row["fingerprint"] == digest(payload) and json.loads(row["receipt"]) == receipt
            and json.loads(row["artifacts"]) == [ref["sha256"]]
            and command["request_hash"] == digest(dict(kind=kind, payload=payload))
            and reply.get("execution_id") == binding["execution_id"] and reply.get("status") == status
            and reply.get("accepted") is False and reply.get("anomaly") is False, "Original outcome closure required")
        return row["id"], seq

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
            and run["settled_spend_nano_usd"] is None and run["accepted_result_id"] is None,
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

    def read_late_app(self, c, execution_id, *, original_attempt_id, original_manifest_sha256,
                      original_request_sha256, original_response_sha256, app_id):
        """Pure pre-reconciliation proof and proposed receipt, never authority.

        A caller must separately establish that its original dispatcher stopped.
        The returned receipt is a proposal for that trusted root attestation; this
        reader proves the retained no-following-call prefix, not process liveness.
        """
        self._closed(); _id(execution_id); _id(original_attempt_id)
        for sha in (original_manifest_sha256, original_request_sha256, original_response_sha256): require_digest(sha)
        require(old_wire._id(app_id, "ap"), "Exact historical app identifier required")
        d = dict(original_execution_id=execution_id, original_attempt_id=original_attempt_id,
                 original_manifest_sha256=original_manifest_sha256, original_request_sha256=original_request_sha256,
                 original_response_sha256=original_response_sha256, app_id=app_id)
        b, run, _, _, original_id, _ = self._original_prefix(c, d)
        attempts = c.execute("SELECT * FROM attempts WHERE execution_id=?", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["status"] == run["status"] == "uncertain"
            and not run["needs_reconciliation"] and run["reservation_nano_usd"] == run["original_reservation_nano_usd"]
            and self.runtime._meta(c, BINDING + execution_id) is None
            and {r[0] for r in c.execute("SELECT id FROM outcomes WHERE attempt_id=?", (b["attempt_id"],))} == {original_id},
            "Original unreconciled one-attempt prefix required")
        return reconciliation_receipt(original_manifest_sha256, original_response_sha256, app_id)

    def _original(self, c, d):
        b, run, config, ref, original_id, outcome_seq = self._original_prefix(c, d)
        require(self.runtime._row(c, "attempts", b["attempt_id"])["status"] == "failed"
            and not run["needs_reconciliation"], "Original failed reconciled attempt required")
        reconciled_id, recon_seq = self._outcome(c, b, d["reconciliation_command_id"], "attempt.reconciled", "failed",
            reconciliation_receipt(ref["sha256"], d["original_response_sha256"], d["app_id"]), ref)
        require(reconciled_id == d["reconciliation_outcome_id"] and outcome_seq < recon_seq
            and {r[0] for r in c.execute("SELECT id FROM outcomes WHERE attempt_id=?", (b["attempt_id"],))} == {original_id, reconciled_id},
            "Original reconciliation closure required")
        return b, run, config

    def _token(self, c, d, old, *, fresh):
        owner = registry.DockerTransferEffects(self.runtime)
        td, body, (request, response), _ = owner._ecr(c, d["token_execution_id"], d["token_manifest_sha256"], "issue_token")
        target = td["target"]
        registry_uri = f'{target["account_id"]}.dkr.ecr.{target["region"]}.amazonaws.com'
        require(td["credential_phase"] == "pull" and target["principal_arn"] == d["pull_principal_arn"] and request == {}
            and old["config"]["registry_image"].startswith(registry_uri + "/" + target["repository"] + "@sha256:"), "Exact original pull target required")
        values = response.get("authorizationData")
        require(type(values) is list and len(values) == 1, "Single original pull token required")
        value = values[0]; expiry = datetime.fromisoformat(value["expiresAt"]["sdk_datetime_utc"])
        ref = owner._ref(c, old["password_sha256"])
        password = owner._private(c, ref["sha256"], 16384, "application/octet-stream")
        require(body["password"] == ref and expiry.utcoffset() is not None and value.get("proxyEndpoint") == "https://" + registry_uri
            and base64.b64decode(value["authorizationToken"], validate=True) == b"AWS:" + password
            and body["projection"] == dict(registry_id=target["account_id"], declared_repository=target["repository"],
                proxy_endpoint="https://" + registry_uri, expires_at=expiry.isoformat(), repository_scope_provider_verified=False),
            "Original pull password/expiry closure required")
        if fresh:
            require(expiry.timestamp() > max(time.time(), d["expires_at"]) + old_wire.MAX_PHASE_SECONDS,
                    "Existing token does not cover continuation; no renewal")

    def _configuration(self, c, d, *, fresh=False):
        _exact(d, FIELDS)
        require(type(d["schema_version"]) is int and d["schema_version"] == 1 and d["source_sha256"] == self.source_fingerprints(), "Reviewed recovery sources required")
        for k in ("original_execution_id", "original_attempt_id", "reconciliation_command_id", "reconciliation_outcome_id", "token_execution_id"):
            _id(d[k])
        for k in ("original_manifest_sha256", "original_request_sha256", "original_response_sha256", "permission_sha256", "token_manifest_sha256"):
            require_digest(d[k])
        require(old_wire._id(d["app_id"], "ap") and type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800
            and type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15, "Bounded recovery inputs required")
        p = self._json(c, d["permission_sha256"])
        _exact(p, {"schema_version", "kind", "declaration_sha256", "evidence_sha256"})
        require({k:v for k,v in p.items() if k != "evidence_sha256"} == dict(schema_version=1,
            kind="trusted_root_app_only_import_recovery_v1", declaration_sha256=digest({k:v for k,v in d.items() if k != "permission_sha256"})),
            "Explicit original app-only recovery permission required")
        self._private(c, p["evidence_sha256"])
        b, run, config = self._original(c, d)
        require(d["reservation_nano_usd"] >= run["original_reservation_nano_usd"], "Full fresh attempt allocation required")
        self._token(c, d, b["declaration"], fresh=fresh)
        return b, run, replace(config, expected_app_id=d["app_id"], create_if_missing=False)

    def _target_free(self, c, b):
        for row in c.execute("SELECT id FROM executions WHERE status IN ('queued','dispatching','running','uncertain') OR needs_reconciliation=1"):
            if row[0] == b["execution_id"]: continue
            for prefix in (prior.BINDING, prior.DEPLOYMENT_BINDING, BINDING, "modal.runtime.witness.v1:", "modal.runtime.witness.v2:"):
                other = self.runtime._meta(c, prefix + row[0])
                require(other is None or other["target_sha256"] != b["target_sha256"], "Unresolved target conflict")

    def prepare_recovery(self, execution_id, declaration, *, expected_head, command_id):
        self._closed(); _id(execution_id); _id(command_id); require_digest(expected_head)
        d = json.loads(canonical_json(declaration))
        def action(c):
            old, run, _ = self._configuration(c, d, fresh=True)
            require(execution_id == d["original_execution_id"] and run["status"] == "failed" and run["accepted_result_id"] is None
                and self.runtime._meta(c, BINDING + execution_id) is None
                and c.execute("SELECT count(*) FROM attempts WHERE execution_id=?", (execution_id,)).fetchone()[0] == 1
                and run["reservation_nano_usd"] == run["original_reservation_nano_usd"]
                and self.runtime._meta(c, "paused") is False and 0 < d["expires_at"] - time.time() <= 3600, "Fresh one-time recovery required")
            self._target_free(c, old)
            payload = dict(execution_id=execution_id, reason="Explicit app-only image continuation v1", additional_reservation_nano_usd=d["reservation_nano_usd"])
            job = _RECOVER(_Recovery(self.runtime, c, payload), **payload)
            b = dict(schema_version=1, execution_id=execution_id, attempt_id=job["attempt_id"], original_attempt_id=old["attempt_id"],
                spec_id=old["spec_id"], target_sha256=old["target_sha256"], declaration=d, prepare_command_id=command_id)
            self._insert(c, BINDING + execution_id, b)
            return {**job, "spec_id": old["spec_id"], "dispatch_authorized": False}
        return self.runtime._mutate("modal.image.recovery_prepared", dict(execution_id=execution_id, declaration_sha256=digest(d)),
            action, expected_head=expected_head, command_id=command_id)

    def _bound(self, c, execution_id):
        _id(execution_id); b = self.runtime._meta(c, BINDING + execution_id)
        _exact(b, {"schema_version", "execution_id", "attempt_id", "original_attempt_id", "spec_id", "target_sha256", "declaration", "prepare_command_id"})
        rows = c.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (execution_id,)).fetchall()
        run = self.runtime._row(c, "executions", execution_id)
        require(b["schema_version"] == 1 and b["execution_id"] == b["declaration"]["original_execution_id"] == execution_id
            and len(rows) == 2 and rows[0]["id"] == b["original_attempt_id"] == b["declaration"]["original_attempt_id"]
            and rows[1]["id"] == b["attempt_id"] and rows[1]["ordinal"] == 2 and run["spec_id"] == b["spec_id"]
            and rows[1]["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"], "Exact second attempt required")
        command, reply, _ = self._command(c, b["prepare_command_id"])
        require(command["request_hash"] == digest(dict(kind="modal.image.recovery_prepared", payload=dict(execution_id=execution_id,
            declaration_sha256=digest(b["declaration"])))) and {k:v for k,v in reply.items() if k != "head"} == dict(
            execution_id=execution_id, attempt_id=b["attempt_id"], status="queued", added_reservation_nano_usd=b["declaration"]["reservation_nano_usd"],
            spec_id=b["spec_id"], dispatch_authorized=False), "Original recovery admission command required")
        return b, run, rows[1]

    def _hold(self, c, b, run, attempt):
        require(not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
            and run["accepted_result_id"] is None and run["reservation_nano_usd"] == run["original_reservation_nano_usd"] + b["declaration"]["reservation_nano_usd"],
            "Both original and recovery holds required")

    def _eligible(self, c, b, run, attempt, state):
        self._closed(); old, _, config = self._configuration(c, b["declaration"], fresh=True)
        self._hold(c, b, run, attempt); self._target_free(c, b)
        if state == "dispatching":
            require(attempt["worker_id"] == WORKER and type(attempt["lease_expires_at"]) in (int, float)
                and time.time() < attempt["lease_expires_at"], "Exact current recovery claimant required")
        require(b["spec_id"] == old["spec_id"] and b["target_sha256"] == old["target_sha256"]
            and run["status"] == attempt["status"] == state and (state == "queued" or attempt["worker_id"] == WORKER)
            and c.execute("SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchone() is None
            and time.time() < b["declaration"]["expires_at"] and self.runtime._meta(c, "paused") is False
            and self.runtime._meta(c, "authority") is not None and self.runtime._budget(c)["available_nano_usd"] >= 0,
            "Current untouched recovery authority required")
        return config

    def _gate(self, b):
        with self.runtime._read() as c:
            current, run, attempt = self._bound(c, b["execution_id"])
            require(current == b, "Claimed recovery binding changed")
            return self._eligible(c, b, run, attempt, "dispatching")

    async def dispatch_once(self, execution_id, *, transport, expected_head):
        self._closed(); require_digest(expected_head); wire._fresh(transport, lambda: None)
        with self.runtime._read() as c: b, run, _ = self._bound(c, execution_id)
        if run["status"] != "queued": return self.status(execution_id)
        grant = _CLAIM(_Claim(self, b), execution_id, WORKER, lease_seconds=360, expected_head=expected_head,
            command_id="modal-image-recovery-claim:" + b["attempt_id"])
        if grant["dispatch_authorized"] is not True: return self.status(execution_id)
        error, control, ref, retained, outcome = None, None, None, False, False
        try:
            config = self._gate(b)
            await _CONTINUE(config, b["declaration"]["app_id"], transport=transport, before_call=lambda: self._gate(b))
            self._gate(b)
        except BaseException as exc:
            error = exc
            if isinstance(exc, CONTROL): control = exc
        finally:
            try:
                ref = self._manifest(b, transport.receipts, transport.observation)
                def retain(c):
                    require(self.runtime._meta(c, BINDING + execution_id) == b, "Recovery binding changed")
                    self._closure(c, ref["sha256"])
                    value = dict(manifest_sha256=ref["sha256"], receipt_count=len(transport.receipts))
                    self._insert(c, RECEIPT + b["attempt_id"], value); return value
                self.runtime._mutate("modal.image.recovery_receipts", dict(attempt_id=b["attempt_id"], manifest_sha256=ref["sha256"]),
                    retain, command_id="modal-image-recovery-receipts:" + b["attempt_id"])
                retained = True
            except BaseException as exc:
                if control is None and isinstance(exc, CONTROL): control = exc
            complete = error is None and retained and not transport.unknown
            try:
                _OUTCOME(self.runtime, b["attempt_id"], "running" if complete else "uncertain", receipt=outcome_receipt(complete, retained),
                    artifacts=[ref] if ref else [], actual_cost_nano_usd=None, command_id="modal-image-recovery-outcome:" + b["attempt_id"])
                outcome = True
            except BaseException as exc:
                if control is None and isinstance(exc, CONTROL): control = exc
        if control is not None:
            control.image_retention_failed = not (retained and outcome); raise control
        if error is not None or not (retained and outcome): raise prior.ModalImageEffectError() from None
        return self.status(execution_id)

    def _custody(self, c, execution_id):
        b, run, attempt = self._bound(c, execution_id)
        old, _, config = self._configuration(c, b["declaration"])
        self._hold(c, b, run, attempt)
        require(b["spec_id"] == old["spec_id"] and b["target_sha256"] == old["target_sha256"]
            and run["status"] == attempt["status"] and run["status"] in {"running", "uncertain"}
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
        require(len(outcome_row) == 1 and outcome_row[0]["status"] == run["status"], "Exact recovery outcome inventory required")
        _, outcome_seq = self._outcome(c, b, "modal-image-recovery-outcome:" + b["attempt_id"], "attempt.outcome_recorded", run["status"],
            outcome_receipt(run["status"] == "running", True), self._ref(c, pointer["manifest_sha256"]))
        require(claim_seq < custody_seq < outcome_seq, "Original recovery order required")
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

    def _obs_permission(self, c, sha, b, run, attempt, pointer, *, fresh):
        p = self._json(c, sha)
        _exact(p, {"schema_version","kind","execution_id","recovery_manifest_sha256","source_sha256","expires_at","evidence_sha256"})
        require({k:v for k,v in p.items() if k not in {"expires_at","evidence_sha256"}} == dict(schema_version=1,
            kind="trusted_root_recovered_image_observation_v1", execution_id=b["execution_id"],
            recovery_manifest_sha256=pointer["manifest_sha256"], source_sha256=self.source_fingerprints())
            and type(p["expires_at"]) is int, "Exact recovered observation authority required")
        self._private(c,p["evidence_sha256"])
        if fresh:
            self._hold(c,b,run,attempt); self._target_free(c,b)
            require(0 < p["expires_at"]-time.time() <= 3600 and self.runtime._meta(c,"paused") is False
                and self.runtime._meta(c,"authority") is not None and self.runtime._budget(c)["available_nano_usd"] >= 0,
                "Current image observation authority required")

    def _observations(self,c,execution_id):
        ids=self.runtime._meta(c,OBS_INDEX+execution_id) or []
        require(type(ids) is list and len(ids)<=16 and len(ids)==len(set(ids)),"Bounded observation index required")
        prefix=OBS_CLAIM+execution_id+":"
        keys=c.execute("SELECT key FROM meta WHERE substr(key,1,?)=?",(len(prefix),prefix)).fetchall()
        require({r[0] for r in keys}=={prefix+_id(i) for i in ids},"Original observation inventory required")
        return ids

    def _observation(self,c,b,run,attempt,pointer,observation_id):
        require(observation_id in self._observations(c,b["execution_id"]),"Original observation required")
        key=b["execution_id"]+":"+observation_id
        claim=self.runtime._meta(c,OBS_CLAIM+key)
        _exact(claim,{"execution_id","attempt_id","observation_id","recovery_manifest_sha256","permission_sha256"})
        require(claim["execution_id"]==b["execution_id"] and claim["attempt_id"]==b["attempt_id"] and claim["observation_id"]==observation_id
            and claim["recovery_manifest_sha256"]==pointer["manifest_sha256"],"Original observation binding required")
        self._obs_permission(c,claim["permission_sha256"],b,run,attempt,pointer,fresh=False)
        command,reply,claim_seq=self._command(c,"modal-image-recovery-observe:"+key)
        require(command["request_hash"]==digest(dict(kind="modal.image.recovery_observation_claimed",payload=claim))
            and {k:v for k,v in reply.items() if k!="head"}==claim,"Observation claim command changed")
        value=self.runtime._meta(c,OBS_RESULT+key)
        _exact(value,{"manifest_sha256","binding_usable_at_retention","transport_unknown"})
        require(type(value["binding_usable_at_retention"]) is bool and type(value["transport_unknown"]) is bool,"Typed observation disposition required")
        body,rows=self._closure(c,value["manifest_sha256"])
        require(body["binding"]==b and body["observation_claim"]==claim and body["snapshot_complete"] is True,"Original observation bytes required")
        command,reply,result_seq=self._command(c,"modal-image-recovery-observed:"+key)
        require(command["request_hash"]==digest(dict(kind="modal.image.recovery_observation_retained",payload=dict(claim=claim,result=value)))
            and {k:v for k,v in reply.items() if k!="head"}==value and claim_seq<result_seq,"Observation result closure required")
        return value,rows

    async def observe_once(self,execution_id,observation_id,*,permission_sha256,transport,expected_head):
        self._closed(); _id(observation_id); require_digest(expected_head)
        with self.runtime._read() as c:
            if observation_id in self._observations(c,execution_id): return self.status(execution_id)
        wire._fresh(transport,lambda:None)
        saved={}
        def claim(c):
            b,run,attempt,_,pointer,rows,_=self._custody(c,execution_id)
            self._obs_permission(c,permission_sha256,b,run,attempt,pointer,fresh=True)
            ids=self._observations(c,execution_id); require(observation_id not in ids and len(ids)<16,"One new bounded observation required")
            for previous in ids: self._observation(c,b,run,attempt,pointer,previous)
            value=dict(execution_id=execution_id,attempt_id=b["attempt_id"],observation_id=observation_id,
                recovery_manifest_sha256=pointer["manifest_sha256"],permission_sha256=permission_sha256)
            self._insert(c,OBS_CLAIM+execution_id+":"+observation_id,value)
            c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",(OBS_INDEX+execution_id,canonical_json(ids+[observation_id]).decode()))
            saved.update(binding=b,creation=rows[2]); return value
        # Payload is exactly the stored claim, allowing independent command closure.
        with self.runtime._read() as c:
            b,_,_,_,pointer,_,_=self._custody(c,execution_id)
            payload=dict(execution_id=execution_id,attempt_id=b["attempt_id"],observation_id=observation_id,
                recovery_manifest_sha256=pointer["manifest_sha256"],permission_sha256=permission_sha256)
        key=execution_id+":"+observation_id
        self.runtime._mutate("modal.image.recovery_observation_claimed",payload,claim,expected_head=expected_head,
            command_id="modal-image-recovery-observe:"+key)
        # A replayed/lost claim response cannot authorize a read.
        if not saved: return self.status(execution_id)
        def gate():
            with self.runtime._read() as c:
                cb,run,attempt,_,cp,rows,_=self._custody(c,execution_id)
                require(cb==saved["binding"] and rows[2]==saved["creation"] and self.runtime._meta(c,OBS_CLAIM+key)==payload
                    and self.runtime._meta(c,OBS_RESULT+key) is None,"Original unconsumed observation required")
                self._obs_permission(c,permission_sha256,cb,run,attempt,cp,fresh=True)
        error=control=None; retained=False
        try:
            gate(); await _OBSERVE(saved["creation"],transport=transport,before_call=gate); gate()
        except BaseException as exc:
            error=exc
            if isinstance(exc,CONTROL): control=exc
        finally:
            try:
                ref=self._manifest(saved["binding"],transport.receipts,transport.observation,observation_claim=payload)
                usable=True
                try: gate()
                except Exception: usable=False
                value=dict(manifest_sha256=ref["sha256"],binding_usable_at_retention=usable,transport_unknown=transport.unknown)
                def finish(c):
                    require(self.runtime._meta(c,OBS_CLAIM+key)==payload,"Original observation claim required")
                    if usable:
                        cb,run,attempt,_,cp,rows,_=self._custody(c,execution_id)
                        require(cb==saved["binding"] and rows[2]==saved["creation"],"Original observation inputs changed")
                        self._obs_permission(c,permission_sha256,cb,run,attempt,cp,fresh=True)
                    self._closure(c,ref["sha256"]); self._insert(c,OBS_RESULT+key,value); return value
                self.runtime._mutate("modal.image.recovery_observation_retained",dict(claim=payload,result=value),finish,
                    command_id="modal-image-recovery-observed:"+key)
                retained=True
            except BaseException as exc:
                if control is None and isinstance(exc,CONTROL): control=exc
        if control is not None:
            control.image_retention_failed=not retained; raise control
        if error is not None or not retained or not usable: raise prior.ModalImageEffectError() from None
        return self.status(execution_id)

    def read_import(self,c,execution_id,*,original_manifest_sha256,recovery_manifest_sha256,observation_id=None):
        """Private canonical reader -> public successful split-custody projection.

        Caller already owns its read/transaction; this method never opens a new
        connection, mutates state, reads a provider, or authorizes witness sends.
        """
        self._closed()
        b,run,attempt,old,pointer,rows,ack=self._custody(c,execution_id)
        require(b["declaration"]["original_manifest_sha256"]==original_manifest_sha256
            and pointer["manifest_sha256"]==recovery_manifest_sha256,"Exact split custody identities required")
        observation_manifest=None
        streams=rows[3:]
        history=[rows[3:]]
        observations={}
        for oid in self._observations(c,execution_id):
            observations[oid]=self._observation(c,b,run,attempt,pointer,oid)
            history.append(observations[oid][1])
        if observation_id is not None:
            _id(observation_id)
            require(observation_id in observations,"Original selected observation required")
            value,streams=observations[observation_id]
            require(value["binding_usable_at_retention"] is True and value["transport_unknown"] is False,"Usable original observation required")
            observation_manifest=value["manifest_sha256"]
        a=old_wire._sdk(); terminal=None; status=0
        def accept(message):
            nonlocal terminal,status
            value=message.result.status
            require(value in (0,1,2,3,4),"Known image result status required")
            if value:
                raw=message.result.SerializeToString(deterministic=True)
                require(terminal is None or terminal==raw,"Contradictory terminal image results")
                terminal,status=raw,value
                if value==1: require(message.HasField("metadata") and message.metadata.image_builder_version=="2025.06","Image builder metadata required")
        accept(ack)
        # Every retained terminal fact must agree, including incomplete prior
        # streams. Selecting a later read never hides a known failure/conflict.
        for previous in history:
            require(len(previous)<=1,"One bounded historical stream required")
            for receipt in previous:
                require(receipt.method==old_wire.STREAM and receipt.request_bytes==a.ImageJoinStreamingRequest(
                    image_id=ack.image_id,timeout=55).SerializeToString(deterministic=True),"Historical image target changed")
                for raw in receipt.responses:accept(a.ImageJoinStreamingResponse.FromString(raw))
        require(len(streams)<=1,"One bounded image stream required")
        selected_success=ack.result.status==a.GenericResult.GENERIC_STATUS_SUCCESS
        for receipt in streams:
            require(receipt.method==old_wire.STREAM and receipt.state=="received" and receipt.reason=="stream_finished"
                and receipt.stream_complete and receipt.wire_attempted and receipt.request_bytes==a.ImageJoinStreamingRequest(
                    image_id=ack.image_id,timeout=55).SerializeToString(deterministic=True),"Complete exact image stream required")
            for raw in receipt.responses:
                message=a.ImageJoinStreamingResponse.FromString(raw)
                accept(message)
                selected_success |= message.result.status==a.GenericResult.GENERIC_STATUS_SUCCESS
        require(selected_success and status==a.GenericResult.GENERIC_STATUS_SUCCESS,"Successful recovered image evidence required")
        return RecoveredImport(execution_id,old["attempt_id"],b["attempt_id"],b["declaration"]["app_id"],ack.image_id,
            old["declaration"]["account_scope_sha256"],old["declaration"]["config"]["environment_name"],old["declaration"]["config"]["registry_image"],
            original_manifest_sha256,recovery_manifest_sha256,observation_manifest)

    def status(self,execution_id):
        with self.runtime._read() as c:
            b,run,_=self._bound(c,execution_id)
            return dict(execution_id=execution_id,attempt_id=b["attempt_id"],original_attempt_id=b["original_attempt_id"],status=run["status"],
                private_receipts=self.runtime._meta(c,RECEIPT+b["attempt_id"]),observation_ids=self._observations(c,execution_id),
                reservation_nano_usd=run["reservation_nano_usd"],needs_reconciliation=bool(run["needs_reconciliation"]),
                image_qualified=False,billing_closed=False,retry_authorized=False,dispatch_authorized=False,read_only=True)
