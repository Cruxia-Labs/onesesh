"""One deliberate same-execution recovery from an exact read-only lookup prefix.

Frozen v2 history/specification is never rewritten. Prospective source/permission
and phase custody belong to the second attempt, with both reservations held.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path
import time
from types import SimpleNamespace, MethodType

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_hash
from . import modal_runtime_witness_effects_v2 as prior
from . import modal_runtime_witness_effects_v1 as legacy
from . import modal_runtime_witness_recovery_transport as wire
from . import modal_runtime_witness_deployment_v1 as profile
from . import modal_image_recovery_effects_v1 as recovery
from . import modal_image_effects as images
from . import modal_rpc as rpc
from . import runtime_witness_report as reports
from . import docker_registry_transfer_effects as registry
from . import modal_owned_loop as loop_bridge

BINDING = "modal.witness.recovery.v1:"
CLAIM = "modal.witness.recovery.claim.v1:"
RESULT = "modal.witness.recovery.result.v1:"
NONCE = "modal.witness.recovery.nonce.v1:"
READS = "modal.witness.recovery.reads.v1:"
WORKER = "modal-witness-recovery-v1"
WITNESS_SHA256 = prior.WITNESS_SHA256
LOOP_SHA256 = "07b554d99aa3f7f4d5c13925a151523b6b2fadd0d445d777caa112cd8f547911"
FIELDS = {"schema_version", "original_execution_id", "original_attempt_id", "original_manifest_sha256",
    "original_request_sha256", "original_response_sha256", "reconciliation_command_id", "reconciliation_outcome_id",
    "stopped_evidence_sha256", "loop_bridge_sha256", "source_sha256", "permission_sha256", "reservation_nano_usd", "expires_at"}
_RECOVER, _CLAIM, _OUTCOME = Runtime.authorize_recovery, Runtime.claim, Runtime.record_outcome
_DEPLOY = wire.deploy_fresh_runtime_witness
_same, _exact, _identifier = images._same, images._exact, images._identifier
_AtomicRuntime, _priority, _CONTROL = prior._AtomicRuntime, prior._priority, prior._CONTROL
WitnessEffectError = prior.WitnessEffectError


def _scope(binding):
    return binding["execution_id"] + ":" + binding["attempt_id"]


def reconciliation_receipt(manifest_sha256, request_sha256, response_sha256):
    return dict(kind="root_verified_read_only_witness_failure_v1", original_manifest_sha256=manifest_sha256,
        original_request_sha256=request_sha256, original_response_sha256=response_sha256,
        lookup_only=True, late_absence_is_historical=True, original_dispatcher_stopped=True,
        original_client_closed=True, operational_failure=True, billing_closed=False, recovery_authorized=False)


class ModalRuntimeWitnessRecovery:
    __slots__ = ("runtime",)
    def __init_subclass__(cls, **kwargs): raise TypeError("Closed witness recovery owner")
    def __setattr__(self, name, value): raise AttributeError("Immutable witness recovery owner")
    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    _private = images.ModalImageEffects._private
    _json = images.ModalImageEffects._json
    _insert = staticmethod(images.ModalImageEffects._insert)
    _ref = registry.DockerTransferEffects._ref
    _outcome = recovery.ModalImageRecoveryEffects._outcome

    @staticmethod
    def source_fingerprints():
        return prior.ModalRuntimeWitnessEffectsV2.source_fingerprints() | {
            "src/research_lab/" + n: source_hash(Path(__file__).with_name(n)) for n in
            ("modal_runtime_witness_recovery.py", "modal_runtime_witness_recovery_transport.py")} | {
            "src/research_lab/modal_owned_loop.py": source_hash(Path(loop_bridge.__file__))}

    def _closed(self):
        prior.ModalRuntimeWitnessEffectsV2(self.runtime)._closed()
        require(Runtime.authorize_recovery is _RECOVER and Runtime.claim is _CLAIM and Runtime.record_outcome is _OUTCOME
            and wire.deploy_fresh_runtime_witness is _DEPLOY and source_hash(Path(loop_bridge.__file__)) == LOOP_SHA256,
            "Witness recovery implementation changed")
        wire._owner(self)

    def _configuration(self, c, original_declaration):
        # Real original declaration/permission, with its unchanged source identity.
        # Expiry is checked only on the prospective recovery declaration.
        return prior.ModalRuntimeWitnessEffectsV2(self.runtime)._configuration(c, original_declaration)

    def _event(self, c, kind, payload, result):
        rows = c.execute("SELECT seq,payload FROM events WHERE kind=? AND payload=? LIMIT 2",
            (kind, canonical_json({**payload, "result":result}).decode())).fetchall()
        require(len(rows)==1, "Exact unique original event required")
        return rows[0]["seq"]

    def _command(self, c, command_id):
        row, reply, seq = registry.DockerTransferEffects._command(self, c, command_id)
        event = c.execute("SELECT kind,payload FROM events WHERE seq=?", (seq,)).fetchone()
        payload = json.loads(event["payload"])
        require(_same(payload.get("result"), {k:v for k,v in reply.items() if k!="head"})
            and row["request_hash"] == digest(dict(kind=event["kind"], payload={k:v for k,v in payload.items() if k!="result"})),
            "Original command/event response changed")
        return row, reply, seq

    def _prefix(self, c, execution_id, attempt_id, manifest_sha256):
        for value in (execution_id, attempt_id): _identifier(value)
        require_digest(manifest_sha256)
        b = self.runtime._meta(c, prior.BINDING+execution_id)
        _exact(b,{"schema_version","execution_id","attempt_id","spec_id","declaration","declaration_sha256","target_sha256","import_provenance"})
        d=b["declaration"]; config,_=self._configuration(c,d)
        owner=prior.ModalRuntimeWitnessEffectsV2(self.runtime)
        require(type(b["schema_version"]) is int and b["schema_version"]==2 and b["execution_id"]==execution_id
            and b["attempt_id"]==attempt_id and b["declaration_sha256"]==digest(d)
            and b["target_sha256"]==owner._target(d) and _same(b["import_provenance"],asdict(owner._import(c,d)))
            and config.mode=="create", "Exact original create-mode witness required")
        run=self.runtime._row(c,"executions",execution_id); attempt=self.runtime._row(c,"attempts",attempt_id)
        spec=c.execute("SELECT body FROM specifications WHERE id=?",(b["spec_id"],)).fetchone()
        require(spec is not None and _same(json.loads(spec[0]),owner._spec(d,b["import_provenance"]))
            and run["spec_id"]==b["spec_id"] and run["resource"]=="cpu" and run["investigator_id"] is None
            and run["original_reservation_nano_usd"]==attempt["reservation_nano_usd"]==d["reservation_nano_usd"]
            and attempt["execution_id"]==execution_id and attempt["ordinal"]==1 and attempt["worker_id"]==prior.WORKER
            and attempt["status"] in {"uncertain","failed"} and not attempt["settled"] and run["settled_spend_nano_usd"] is None,
            "Original unresolved witness attempt required")
        key=execution_id+":deploy"; claim=dict(key=key,phase="deploy",execution_id=execution_id,attempt_id=attempt_id)
        require(_same(self.runtime._meta(c,prior.CLAIM+key),claim),"Original deployment claim changed")
        claim_seq=self._event(c,"modal.witness.v2.deployment_claimed",dict(execution_id=execution_id),claim)
        pointer=dict(manifest_sha256=manifest_sha256,usable=False)
        require(_same(self.runtime._meta(c,prior.RESULT+key),pointer),"Original failed custody pointer changed")
        body=self._json(c,manifest_sha256)
        _exact(body,{"schema_version","kind","binding","claim","raw","detail","success","image_qualified","dispatch_authorized"})
        require(type(body["schema_version"]) is int and body["schema_version"]==2 and body["kind"]=="modal_runtime_witness_phase_v2"
            and _same(body["binding"],b) and _same(body["claim"],claim) and body["success"] is False
            and body["image_qualified"] is body["dispatch_authorized"] is False,"Original failed phase required")
        _exact(body["detail"],{"receipts","result"})
        require(body["detail"]["result"] is None and type(body["detail"]["receipts"]) is list
            and len(body["detail"]["receipts"])==1 and type(body["raw"]) is list and len(body["raw"])==2,"Only one complete read-only receipt allowed")
        row=body["detail"]["receipts"][0]
        _exact(row,{"ordinal","method","state","reason","request_sha256","response_size","elapsed_seconds","request_index","response_index"})
        require(type(row["ordinal"]) is int and row["ordinal"]==0 and row["method"]=="AppGetByDeploymentName"
            and row["state"]=="unknown" and row["reason"]=="deadline_expired"
            and type(row["request_index"]) is int and row["request_index"]==0
            and type(row["response_index"]) is int and row["response_index"]==1
            and type(row["elapsed_seconds"]) in (int,float) and math.isfinite(row["elapsed_seconds"])
            and row["elapsed_seconds"]>=30,"Exact original late lookup receipt required")
        raw=[]
        for ref in body["raw"]:
            _exact(ref,{"schema_version","sha256","size_bytes","media_type","visibility"})
            require(_same(ref,self._ref(c,ref["sha256"])),"Original raw artifact reference changed")
            blob=self._private(c,ref["sha256"],profile.base.MAX_RESPONSE_BYTES,media_type="application/octet-stream")
            require(type(ref["size_bytes"]) is int and len(blob)==ref["size_bytes"],"Original raw size changed")
            raw.append(blob)
        api=rpc._sdk(); request=api.AppGetByDeploymentNameRequest(name=config.app_name,environment_name=config.environment_name)
        response=api.AppGetByDeploymentNameResponse.FromString(raw[1])
        known=api.AppGetByDeploymentNameResponse();known.CopyFrom(response);known.DiscardUnknownFields()
        require(raw[0]==request.SerializeToString(deterministic=True) and row["request_sha256"]==hashlib.sha256(raw[0]).hexdigest()
            and type(row["response_size"]) is int and row["response_size"]==len(raw[1])
            and response.SerializeToString(deterministic=True)==raw[1]==known.SerializeToString(deterministic=True) and not response.app_id and not response.previous_app_id
            and response.environment_name==config.environment_name and not response.lifecycle.ListFields(),"Exact historical absence response required")
        custody_seq=self._event(c,"modal.witness.v2.custody_retained",dict(key=key,manifest_sha256=manifest_sha256),pointer)
        original_receipt=dict(kind="modal_runtime_witness_v2",phase="deploy",key=key,private_receipts_retained=True,
            operational_completion=False,image_qualified=False,scientific_result_accepted=False,billing_closed=False)
        ref=self._ref(c,manifest_sha256)
        outcome_id,outcome_seq=self._outcome(c,b,"witness-v2-outcome:"+key,"attempt.outcome_recorded","uncertain",original_receipt,ref)
        require(claim_seq<custody_seq<outcome_seq,"Original phase order changed")
        for prefix,allowed in ((prior.CLAIM,{prior.CLAIM+key}),(prior.RESULT,{prior.RESULT+key})):
            start=prefix+execution_id+":"
            keys={r[0] for r in c.execute("SELECT key FROM meta WHERE substr(key,1,?)=? LIMIT 4",(len(start),start))}
            require(keys==allowed,"A later original phase exists")
        require(self.runtime._meta(c,prior.NONCE+execution_id) is None and self.runtime._meta(c,prior.READS+execution_id) is None,
            "Original nonce/read inventory must be absent")
        return b,run,attempt,ref,outcome_id,outcome_seq,hashlib.sha256(raw[1]).hexdigest()

    def read_failed_lookup(self,c,execution_id,*,original_attempt_id,original_manifest_sha256):
        """Pure proposal; dispatcher/client-stopped assertion must be supplied by root."""
        self._closed()
        b,run,attempt,ref,outcome,_,response=self._prefix(c,execution_id,original_attempt_id,original_manifest_sha256)
        require(run["status"]==attempt["status"]=="uncertain" and not run["needs_reconciliation"]
            and run["accepted_result_id"] is None and run["reservation_nano_usd"]==run["original_reservation_nano_usd"]
            and c.execute("SELECT count(*) FROM attempts WHERE execution_id=?",(execution_id,)).fetchone()[0]==1
            and {r[0] for r in c.execute("SELECT id FROM outcomes WHERE attempt_id=?",(original_attempt_id,))}=={outcome},
            "Original unreconciled read-only attempt required")
        body=self._json(c,ref["sha256"])
        return reconciliation_receipt(ref["sha256"],body["detail"]["receipts"][0]["request_sha256"],response)

    def _original(self,c,d):
        b,run,attempt,ref,outcome,seq,response=self._prefix(c,d["original_execution_id"],d["original_attempt_id"],d["original_manifest_sha256"])
        require(response==d["original_response_sha256"] and attempt["status"]=="failed" and not run["needs_reconciliation"],"Original failed reconciliation required")
        receipt=reconciliation_receipt(ref["sha256"],d["original_request_sha256"],response)
        require(self._json(c,ref["sha256"])["detail"]["receipts"][0]["request_sha256"]==d["original_request_sha256"],"Original request digest changed")
        reconciled,recon_seq=self._outcome(c,b,d["reconciliation_command_id"],"attempt.reconciled","failed",receipt,ref)
        require(reconciled==d["reconciliation_outcome_id"] and seq<recon_seq
            and {r[0] for r in c.execute("SELECT id FROM outcomes WHERE attempt_id=? LIMIT 4",(b["attempt_id"],))}=={outcome,reconciled},
            "Exact original reconciliation inventory required")
        return b,run

    def _permission(self,c,d,*,fresh=False):
        _exact(d,FIELDS)
        require(type(d["schema_version"]) is int and d["schema_version"]==1
            and _same(d["source_sha256"],self.source_fingerprints()) and d["loop_bridge_sha256"]==LOOP_SHA256,
            "Prospective recovery release changed")
        for k in ("original_execution_id","original_attempt_id","reconciliation_command_id","reconciliation_outcome_id"):_identifier(d[k])
        for k in ("original_manifest_sha256","original_request_sha256","original_response_sha256","stopped_evidence_sha256","permission_sha256"):require_digest(d[k])
        require(type(d["reservation_nano_usd"]) is int and 0<d["reservation_nano_usd"]<=10**15
            and type(d["expires_at"]) is int and 0<d["expires_at"]<4102444800,"Bounded recovery allocation/expiry required")
        permission=self._json(c,d["permission_sha256"])
        _exact(permission,{"schema_version","kind","declaration_sha256","evidence_sha256"})
        require(_same({k:v for k,v in permission.items() if k!="evidence_sha256"},dict(schema_version=1,
            kind="trusted_root_read_only_witness_recovery_v1",declaration_sha256=digest({k:v for k,v in d.items() if k!="permission_sha256"}))),"Exact prospective permission required")
        self._private(c,permission["evidence_sha256"])
        stopped=self._json(c,d["stopped_evidence_sha256"])
        require(_same(stopped,dict(schema_version=1,kind="trusted_root_witness_dispatcher_stopped_v1",execution_id=d["original_execution_id"],
            attempt_id=d["original_attempt_id"],manifest_sha256=d["original_manifest_sha256"],dispatcher_stopped=True,client_closed=True)),"Explicit stopped dispatcher/client attestation required")
        if fresh:
            require(0<d["expires_at"]-time.time()<=3600 and self.runtime._meta(c,"paused") is False
                and self.runtime._meta(c,"authority") is not None and self.runtime._budget(c)["available_nano_usd"]>=0,"Current recovery authority/budget required")

    def prepare_recovery(self,execution_id,declaration,*,expected_head,command_id):
        self._closed();_identifier(execution_id);_identifier(command_id);require_digest(expected_head)
        require(type(declaration) is dict and len(canonical_json(declaration))<=images.MAX_PRIVATE,"Bounded declaration required")
        d=json.loads(canonical_json(declaration))
        def action(c):
            self._permission(c,d,fresh=True);old,run=self._original(c,d)
            require(execution_id==d["original_execution_id"] and run["status"]=="failed" and run["accepted_result_id"] is None
                and self.runtime._meta(c,BINDING+execution_id) is None and run["reservation_nano_usd"]==run["original_reservation_nano_usd"]
                and d["reservation_nano_usd"]>=run["original_reservation_nano_usd"]
                and c.execute("SELECT count(*) FROM attempts WHERE execution_id=?",(execution_id,)).fetchone()[0]==1,"One deliberate second attempt required")
            self._target_free(c,old)
            job=_RECOVER(_AtomicRuntime(self.runtime,c,"recovery.authorized"),execution_id,
                reason="Explicit read-only witness prefix recovery v1",additional_reservation_nano_usd=d["reservation_nano_usd"])
            b=dict(schema_version=1,execution_id=execution_id,attempt_id=job["attempt_id"],original_attempt_id=old["attempt_id"],
                spec_id=old["spec_id"],target_sha256=old["target_sha256"],declaration=old["declaration"],import_provenance=old["import_provenance"],
                recovery_declaration=d,prepare_command_id=command_id)
            self._insert(c,BINDING+execution_id,b)
            return {**job,"spec_id":old["spec_id"],"dispatch_authorized":False}
        return self.runtime._mutate("modal.witness.recovery.prepared",dict(execution_id=execution_id,declaration_sha256=digest(d)),action,
            expected_head=expected_head,command_id=command_id)

    def _bound(self,c,execution_id):
        _identifier(execution_id);b=self.runtime._meta(c,BINDING+execution_id)
        _exact(b,{"schema_version","execution_id","attempt_id","original_attempt_id","spec_id","target_sha256","declaration","import_provenance","recovery_declaration","prepare_command_id"})
        d=b["recovery_declaration"];self._permission(c,d);old,run=self._original(c,d)
        attempts=c.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 3",(execution_id,)).fetchall()
        require(type(b["schema_version"]) is int and b["schema_version"]==1 and len(attempts)==2
            and attempts[0]["id"]==b["original_attempt_id"]==old["attempt_id"] and attempts[1]["id"]==b["attempt_id"]
            and attempts[1]["ordinal"]==2 and b["execution_id"]==execution_id==d["original_execution_id"]
            and all(_same(b[k],old[k]) for k in ("spec_id","target_sha256","declaration","import_provenance")),"Exact two-attempt lineage required")
        attempt=dict(attempts[1])
        require(attempt["reservation_nano_usd"]==d["reservation_nano_usd"] and not attempt["settled"]
            and run["reservation_nano_usd"]==old["declaration"]["reservation_nano_usd"]+d["reservation_nano_usd"],"Both original and fresh holds required")
        command,reply,_=self._command(c,b["prepare_command_id"])
        expected=dict(execution_id=execution_id,attempt_id=b["attempt_id"],status="queued",added_reservation_nano_usd=d["reservation_nano_usd"],spec_id=b["spec_id"],dispatch_authorized=False)
        require(command["request_hash"]==digest(dict(kind="modal.witness.recovery.prepared",payload=dict(execution_id=execution_id,declaration_sha256=digest(d))))
            and _same({k:v for k,v in reply.items() if k!="head"},expected),"Original recovery admission changed")
        return b,run,attempt

    def _target_free(self,c,b):
        for row in c.execute("SELECT id FROM executions WHERE id<>? AND (status IN ('queued','dispatching','running','uncertain') OR needs_reconciliation=1)",(b["execution_id"],)):
            for prefix in (BINDING,prior.BINDING,legacy.BINDING,recovery.BINDING,images.BINDING,images.DEPLOYMENT_BINDING):
                other=self.runtime._meta(c,prefix+row["id"])
                require(other is None or other["target_sha256"]!=b["target_sha256"],"Unresolved target conflict")

    def _eligible(self,c,b,run,attempt,*,queued=False):
        self._permission(c,b["recovery_declaration"],fresh=True)
        config,worker=self._configuration(c,b["declaration"])
        require(run["status"]==attempt["status"] and run["status"] in ({"queued"} if queued else {"dispatching","running","uncertain"})
            and not run["needs_reconciliation"] and run["accepted_result_id"] is None and run["settled_spend_nano_usd"] is None,"Current recovery state required")
        if not queued:
            require(attempt["worker_id"]==WORKER and type(attempt["lease_expires_at"]) in (int,float)
                and time.time()<attempt["lease_expires_at"],"Exact current recovery claimant required")
        require(c.execute("SELECT 1 FROM events WHERE kind='attempt.reconciled' AND json_extract(payload,'$.attempt_id')=?",(attempt["id"],)).fetchone() is None,"Current attempt reconciliation fences sends")
        for row in c.execute("SELECT receipt,anomaly FROM outcomes WHERE attempt_id=?",(attempt["id"],)):
            require(not row["anomaly"] and json.loads(row["receipt"]).get("kind")=="modal_runtime_witness_recovery_v1","Current recovery outcome conflict")
        self._target_free(c,b)
        return config,worker
    def _wire_gate(self, binding, claim, method, request):
        self._closed()
        with self.runtime._read() as c:
            b, run, attempt = self._bound(c, binding["execution_id"])
            require(_same(binding, b), "Claimed witness binding changed")
            self._eligible(c, b, run, attempt)
            require(_same(self.runtime._meta(c, CLAIM + claim["key"]), claim)
                and self.runtime._meta(c, RESULT + claim["key"]) is None, "Exact unresolved local phase claim required")
            phase = claim["phase"]
            require((phase == "deploy" and method in profile.base.METHODS)
                or (phase in {"send", "read"} and method == ("FunctionMap" if phase == "send" else "FunctionGetOutputs")
                    and hashlib.sha256(request).hexdigest() == claim["request_sha256"]), "Exact committed witness request required")

    def _put(self, raw, *, json_value=False):
        return self.runtime.register_artifact(canonical_json(raw) if json_value else raw, purpose="private_continuation",
            media_type="application/json" if json_value else "application/octet-stream")["artifact"]

    def _phase(self, c, b, key, *, allow_unusable_read=False):
        claim = self.runtime._meta(c, CLAIM + key)
        pointer = self.runtime._meta(c, RESULT + key)
        require(type(claim) is dict and type(pointer) is dict and type(pointer.get("usable")) is bool
            and claim.get("key") == key and claim.get("execution_id") == b["execution_id"]
            and claim.get("attempt_id") == b["attempt_id"], "Exact retained phase claim required")
        if allow_unusable_read:
            require(claim.get("phase") == "read" and key.startswith(_scope(b) + ":read:"),
                    "Only prior reads may retain an unusable result")
        else:
            require(pointer["usable"] is True, "Successful retained phase required")
        body = self._json(c, pointer["manifest_sha256"])
        require(body["kind"] == "modal_runtime_witness_recovery_phase_v1" and _same(body["binding"], b)
            and _same(body["claim"], claim) and type(body["success"]) is bool
            and (allow_unusable_read or body["success"] is True), "Original witness phase custody required")
        joined = False
        for row in c.execute("SELECT receipt,artifacts FROM outcomes WHERE attempt_id=? AND anomaly=0", (b["attempt_id"],)):
            receipt = json.loads(row["receipt"])
            joined |= (pointer["manifest_sha256"] in json.loads(row["artifacts"])
                       and receipt.get("kind") == "modal_runtime_witness_recovery_v1" and receipt.get("key") == key
                       and receipt.get("phase") == claim["phase"] and receipt.get("private_receipts_retained") is True)
        require(joined, "Witness outcome/custody join missing")
        for ref in body["raw"]:
            raw = self._private(c, ref["sha256"], profile.base.MAX_CAPTURE_BYTES)
            require(len(raw) == ref["size_bytes"], "Private witness closure changed")
        return body

    def _deployment(self, c, b):
        """Replay only frozen pure profile validators over canonical originals.

        This local state object is not an SDK client and makes no external call.
        It verifies the entire successful request/ACK sequence, not just a result
        dictionary or a selected FunctionCreate response.
        """
        body = self._phase(c, b, _scope(b) + ":deploy")
        config, _ = self._configuration(c, b["declaration"])
        api = rpc._sdk()
        from google.protobuf.message_factory import GetMessageClass
        from modal._serialization import get_callable_schema
        from .modal_runtime_witness import modal_runtime_witness
        state = SimpleNamespace(_api=api, _witness=config, _client_mount=None, _definition=None,
            _client_dependencies=None, _schema=get_callable_schema(modal_runtime_witness, is_web_endpoint=False),
            _counts={}, _graph_lookup=False, _graph_ready=False, _graph_app=config.expected_app_id,
            _graph_function=config.expected_function_id, _unknown=False, unknown=False)
        state._formats = MethodType(profile.RuntimeWitnessDeploymentTransport._formats, state)
        state._function = MethodType(profile.RuntimeWitnessDeploymentTransport._function, state)
        receipts, used = [], []
        rows = body["detail"]["receipts"]
        require(type(rows) is list and 0 < len(rows) <= profile.base.MAX_CALLS, "Bounded complete deployment closure required")
        service = api.DESCRIPTOR.services_by_name["ModalClient"]
        for index, row in enumerate(rows):
            _exact(row, {"ordinal", "method", "state", "reason", "request_sha256", "response_size", "elapsed_seconds",
                         "request_index", "response_index"})
            name = row["method"]
            require(row["ordinal"] == index and row["state"] == "response_received"
                and row["reason"] == "bounded_response_received" and name in profile.base.METHODS,
                "Original successful deployment receipt required")
            raw = []
            for position in (row["request_index"], row["response_index"]):
                require(type(position) is int and 0 <= position < len(body["raw"]) and position not in used,
                        "Unique original deployment bytes required")
                used.append(position)
                raw.append(self._private(c, body["raw"][position]["sha256"], profile.base.MAX_RESPONSE_BYTES))
            require(hashlib.sha256(raw[0]).hexdigest() == row["request_sha256"] and len(raw[1]) == row["response_size"],
                    "Deployment receipt byte bindings changed")
            method = service.methods_by_name[name]
            request = GetMessageClass(method.input_type).FromString(raw[0])
            response = GetMessageClass(method.output_type).FromString(raw[1])
            require(request.SerializeToString(deterministic=True) == raw[0], "Canonical original deployment request required")
            profile.base._request_policy(api, name, request)
            profile.RuntimeWitnessDeploymentTransport._graph_request(state, name, request)
            state._counts[name] = state._counts.get(name, 0) + 1
            require(profile.base._ack_policy(name, request, response) is None
                and profile.RuntimeWitnessDeploymentTransport._graph_ack(state, name, response) is None,
                "Original deployment ACK sequence changed")
            receipts.append(profile.base.DeploymentReceipt(**{k: v for k, v in row.items() if k not in {"request_index", "response_index"}},
                                                          request_bytes=raw[0], response_bytes=raw[1]))
        require(set(used) == set(range(len(body["raw"]))), "No unattached deployment bytes allowed")
        state.receipts = tuple(receipts)
        result = body["detail"]["result"]
        actual = profile._result(config, result["app_id"], result["function_id"], state)
        require(_same(asdict(actual), result), "Retained deployment result differs from original closure")
        return body

    def _finish(self, b, claim, raw, detail, error, *, completed=False):
        """Retain originals even on cancellation; pointer last, full hold always."""
        retained = outcome = False
        ref = None
        try:
            refs = [self._put(blob) for blob in raw]
            ref = self._put(dict(schema_version=1, kind="modal_runtime_witness_recovery_phase_v1", binding=b, claim=claim,
                raw=refs, detail=detail, success=error is None, image_qualified=False, dispatch_authorized=False), json_value=True)
            def save(c):
                require(_same(self.runtime._meta(c, CLAIM + claim["key"]), claim), "Phase claim changed")
                current = False
                if error is None:
                    current_b, run, attempt = self._bound(c, b["execution_id"])
                    require(_same(current_b, b), "Original witness binding changed")
                    self._eligible(c, b, run, attempt)
                    current = True
                value = dict(manifest_sha256=ref["sha256"], usable=current)
                self._insert(c, RESULT + claim["key"], value)
                return value
            self.runtime._mutate("modal.witness.recovery.custody_retained", dict(key=claim["key"], manifest_sha256=ref["sha256"]), save)
            retained = True
        except BaseException as exc:
            error = _priority(error, exc)
        disposition = "completed" if completed and error is None and retained else "running" if error is None and retained else "uncertain"
        try:
            _OUTCOME(self.runtime, b["attempt_id"], disposition, receipt=dict(kind="modal_runtime_witness_recovery_v1", phase=claim["phase"],
                key=claim["key"], private_receipts_retained=retained, operational_completion=disposition == "completed",
                image_qualified=False, scientific_result_accepted=False, billing_closed=False), artifacts=[ref] if ref else [],
                actual_cost_nano_usd=None, command_id="witness-recovery-outcome:" + claim["key"])
            outcome = True
        except BaseException as exc:
            error = _priority(error, exc)
        if isinstance(error, _CONTROL):
            error.witness_retention_failed = not (retained and outcome)
            raise error
        status = self.status(b["execution_id"])
        if error is not None or not (retained and outcome): raise WitnessEffectError(status) from None
        return status

    async def deploy_once(self, execution_id, *, client, expected_head):
        self._closed(); require_digest(expected_head)
        with self.runtime._read() as c:
            b, run, _ = self._bound(c, execution_id)
        if run["status"] != "queued": return self.status(execution_id)
        key = _scope(b) + ":deploy"
        def action(c):
            current, run, attempt = self._bound(c, execution_id)
            require(_same(b, current), "Witness binding changed")
            self._eligible(c, b, run, attempt, queued=True)
            grant = _CLAIM(_AtomicRuntime(self.runtime, c, "attempt.claimed"), execution_id, WORKER, lease_seconds=3600)
            require(grant["dispatch_authorized"] is True, "Fresh witness claim required")
            claim = dict(key=key, phase="deploy", execution_id=execution_id, attempt_id=b["attempt_id"])
            self._insert(c, CLAIM + key, claim)
            return claim
        claim = self.runtime._mutate("modal.witness.recovery.deployment_claimed", dict(execution_id=execution_id), action, expected_head=expected_head)
        claim.pop("head", None)
        transport = None; error = None; result = None
        try:
            with self.runtime._read() as c: config, _ = self._configuration(c, b["declaration"])
            transport = wire.GatedWitnessDeploymentTransport(client, owner=self, binding=b, claim=claim)
            result = await wire.deploy_fresh_runtime_witness(config, transport=transport)
        except BaseException as exc: error = exc
        raw, rows = [], []
        if transport is not None:
            for receipt in transport.receipts:
                row = {k: v for k, v in asdict(receipt).items() if k not in {"request_bytes", "response_bytes"}}
                row["request_index"] = len(raw); raw.append(receipt.request_bytes)
                row["response_index"] = None
                if receipt.response_bytes is not None: row["response_index"] = len(raw); raw.append(receipt.response_bytes)
                rows.append(row)
        return self._finish(b, claim, raw, dict(receipts=rows, result=asdict(result) if result else None), error)

    def prepare_nonce(self, execution_id, nonce, *, expected_head):
        self._closed(); require_digest(nonce); require_digest(expected_head)
        def action(c):
            b, run, attempt = self._bound(c, execution_id)
            self._eligible(c, b, run, attempt)
            deployed = self._deployment(c, b)
            result = deployed["detail"]["result"]
            # The fixed helper result is joined to original create/publish ACKs,
            # never a caller-supplied function ID or hydrated SDK object.
            entries = {r["method"]: r for r in deployed["detail"]["receipts"]}
            api = rpc._sdk()
            def message(name, side):
                row = entries[name]
                require(row["state"] == "response_received", "Successful deployment ACK required")
                blob = self._private(c, deployed["raw"][row[side + "_index"]]["sha256"], profile.base.MAX_RESPONSE_BYTES)
                return getattr(api, name + ("Request" if side == "request" else "Response")).FromString(blob)
            create, ack, publish = message("FunctionCreate", "request"), message("FunctionCreate", "response"), message("AppPublish", "request")
            require(result["app_id"] == create.app_id == publish.app_id and result["function_id"] == ack.function_id == create.existing_function_id
                and result["definition_id"] == ack.handle_metadata.definition_id
                and ack.handle_metadata.function_name == profile.FUNCTION and create.function.module_name == profile.MODULE
                and create.function.function_name == profile.FUNCTION and create.function.image_id == result["candidate_modal_image_id"]
                and dict(publish.function_ids) == {profile.FUNCTION: result["function_id"]}
                and dict(publish.definition_ids) == {result["function_id"]: result["definition_id"]}, "Original deployment/function/definition join changed")
            prepared = rpc.prepare_send(result["function_id"], nonce.encode("ascii"))
            previous = self.runtime._meta(c, NONCE + _scope(b))
            require(previous is None, "Nonce already committed; never prepare a replacement send")
            ref = Runtime.register_artifact(_AtomicRuntime(self.runtime, c, "artifact.registered"), prepared, purpose="private_continuation")["artifact"]
            value = dict(nonce=nonce, prepared_sha256=ref["sha256"], deployment_manifest_sha256=self.runtime._meta(c, RESULT + _scope(b) + ":deploy")["manifest_sha256"],
                         app_id=result["app_id"], function_id=result["function_id"], definition_id=result["definition_id"])
            self._insert(c, NONCE + _scope(b), value)
            return dict(execution_id=execution_id, prepared_sha256=ref["sha256"], dispatch_authorized=False)
        return self.runtime._mutate("modal.witness.recovery.nonce_prepared", dict(execution_id=execution_id, nonce_sha256=hashlib.sha256(nonce.encode()).hexdigest()), action, expected_head=expected_head)

    async def send_once(self, execution_id, *, client, expected_head):
        return await self._rpc_once(execution_id, "send", client=client, expected_head=expected_head)

    async def read_once(self, execution_id, observation_id, *, client, expected_head):
        _identifier(observation_id)
        return await self._rpc_once(execution_id, "read", client=client, expected_head=expected_head, observation_id=observation_id)

    async def _rpc_once(self, execution_id, phase, *, client, expected_head, observation_id=None):
        self._closed(); require_digest(expected_head)
        with self.runtime._read() as c:
            b, _, _ = self._bound(c, execution_id)
            key = _scope(b) + ":" + ("send" if phase == "send" else "read:" + observation_id)
            if self.runtime._meta(c, CLAIM + key) is not None: return self.status(execution_id)
        selected = {}
        def action(c):
            b, run, attempt = self._bound(c, execution_id)
            _, worker = self._eligible(c, b, run, attempt)
            nonce = self.runtime._meta(c, NONCE + _scope(b))
            require(type(nonce) is dict, "Original committed nonce required")
            deployed = self._deployment(c, b)
            require(nonce["deployment_manifest_sha256"] == self.runtime._meta(c, RESULT + _scope(b) + ":deploy")["manifest_sha256"], "Nonce deployment changed")
            prepared = self._private(c, nonce["prepared_sha256"], rpc.MAX_REQUEST_BYTES)
            require(prepared == rpc.prepare_send(deployed["detail"]["result"]["function_id"], nonce["nonce"].encode()), "Committed nonce request changed")
            if phase == "read":
                sent = self._phase(c, b, _scope(b) + ":send")
                detail = sent["detail"]["receipt"]
                require(type(sent["raw"]) is list and len(sent["raw"]) == 2 and sent["claim"]["phase"] == "send",
                        "Exactly one original send request and ACK required")
                actual_request = self._private(c, sent["raw"][0]["sha256"], rpc.MAX_REQUEST_BYTES,
                                               media_type="application/octet-stream")
                require(actual_request == prepared and hashlib.sha256(actual_request).hexdigest()
                    == sent["claim"]["request_sha256"] == detail["request_sha256"] == nonce["prepared_sha256"]
                    and detail["state"] == "accepted", "Original sent bytes must match the committed nonce and claim")
                actual_ack = self._private(c, sent["raw"][1]["sha256"], rpc.MAX_ACK_BYTES,
                                           media_type="application/octet-stream")
                require(detail["raw_response_size"] == len(actual_ack), "Original send ACK size changed")
                ack = rpc._sdk().FunctionMapResponse.FromString(actual_ack)
                require(len(ack.pipelined_inputs) == 1 and ack.pipelined_inputs[0].idx == 0
                    and ack.function_call_id == detail["call_id"] and ack.pipelined_inputs[0].input_id == detail["input_id"]
                    and not ack.retry_policy.retries and not ack.sync_client_retries_enabled, "Original call/input ACK changed")
                ids = self.runtime._meta(c, READS + _scope(b)) or []
                require(len(ids) < 16 and len(ids) == len(set(ids)) and observation_id not in ids
                    and all(self.runtime._meta(c, RESULT + _scope(b) + ":read:" + i) is not None for i in ids), "Prior read unresolved or exhausted")
                for prior in ids:
                    old_key = _scope(b) + ":read:" + prior
                    # A retained unknown read permits an explicit later read,
                    # but its claim, full raw custody AND normal outcome must
                    # all exist. A pointer alone is not completed finalization.
                    old_body = self._phase(c, b, old_key, allow_unusable_read=True)
                    previous_receipt = old_body["detail"]["receipt"]
                    require(previous_receipt is None or previous_receipt["state"] not in {"failed", "completed"},
                            "A terminal output already exists; reconcile instead of replacing it")
                c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (READS + _scope(b), canonical_json(ids + [observation_id]).decode()))
                prepared = rpc._sdk().FunctionGetOutputsRequest(function_call_id=detail["call_id"], max_values=2, timeout=15,
                    last_entry_id="0-0", clear_on_success=False, start_idx=0, end_idx=0).SerializeToString(deterministic=True)
                selected.update(call_id=detail["call_id"], input_id=detail["input_id"])
            require(self.runtime._meta(c, CLAIM + key) is None, "Phase already claimed")
            claim = dict(key=key, phase=phase, execution_id=execution_id, attempt_id=b["attempt_id"], request_sha256=hashlib.sha256(prepared).hexdigest())
            self._insert(c, CLAIM + key, claim)
            selected.update(binding=b, nonce=nonce, worker=worker, prepared=prepared, claim=claim)
            return dict(key=key, dispatch_authorized=False)
        self.runtime._mutate("modal.witness.recovery.rpc_claimed", dict(key=key), action, expected_head=expected_head)
        b, claim = selected["binding"], selected["claim"]
        boundary = receipt = None; error = None; report = None
        try:
            boundary = wire.GatedWitnessRpc(client, owner=self, binding=b, claim=claim)
            if phase == "send": receipt = await boundary.send_prepared(selected["prepared"], 30)
            else: receipt = await boundary.read_once(selected["call_id"], selected["input_id"], 30)
            require(receipt.state in ({"accepted"} if phase == "send" else {"pending", "completed"}), "Witness RPC unresolved or failed")
            if phase == "read" and receipt.state == "completed":
                report = reports.validate_remote_report(receipt.payload, nonce=selected["nonce"]["nonce"],
                    worker_sources=selected["worker"], witness_sha256=WITNESS_SHA256,
                    versions=b["declaration"]["versions"], package_root=b["declaration"]["package_root"])
        except BaseException as exc:
            error = exc
            if isinstance(exc, rpc.ModalRpcCancelled): receipt = exc.receipt
        raw = [selected["prepared"]]
        if boundary is not None and boundary.raw_response is not None: raw.append(boundary.raw_response)
        if receipt is not None and getattr(receipt, "payload", None) is not None: raw.append(receipt.payload)
        detail = dict(receipt={k: v for k, v in asdict(receipt).items() if k not in {"raw_response", "payload"}} if receipt else None,
                      transport_reason=boundary.reason if boundary else "not_constructed", report=report)
        return self._finish(b, claim, raw, detail, error, completed=report is not None)

    def status(self, execution_id):
        with self.runtime._read() as c:
            b, run, _ = self._bound(c, execution_id)
            ids = self.runtime._meta(c, READS + _scope(b)) or []
            keys = [_scope(b) + ":deploy", _scope(b) + ":send"] + [_scope(b) + ":read:" + i for i in ids]
            return dict(execution_id=execution_id, attempt_id=b["attempt_id"], status=run["status"],
                import_provenance=b["import_provenance"], original_attempt_id=b["original_attempt_id"],
                recovery_attempt_id=b["attempt_id"],
                reservation_nano_usd=run["reservation_nano_usd"], needs_reconciliation=bool(run["needs_reconciliation"]),
                phases=[dict(key=k, claimed=self.runtime._meta(c, CLAIM + k) is not None,
                    custody=self.runtime._meta(c, RESULT + k)) for k in keys],
                operational_completion=run["status"] == "completed", read_only=True,
                dispatch_authorized=False, retry_authorized=False, image_qualified=False,
                scientific_result_accepted=False, reservation_released=False, billing_closed=False, head=self.runtime._head(c))
