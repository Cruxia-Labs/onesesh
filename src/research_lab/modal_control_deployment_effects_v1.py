"""Explicit Phase-A control dispatch, no owner construction/readback/settlement.

Consumes once before original control claim; loss anywhere thereafter is held,
never a resend grant. Caller retains actual SDK loop/client lifetime custody.
"""
from dataclasses import asdict
from pathlib import Path
import hashlib
import json
import time

from .contracts import canonical_json, digest, require, require_digest
from .deployment_control_v1 import DeploymentControl, BINDING as CONTROL_BINDING, WORKER
from . import modal_deployment_effects as original
from .modal_deployment_transport import ModalDeploymentTransport, DeploymentReceipt
from .source_phase import source_map

CAPABILITY='modal.control.dispatch.capability.v1:'
INTENT='modal.control.dispatch.intent.v1:'
RECEIPT='modal.control.dispatch.receipts.v1:'
_DEPLOY=original._DEPLOY
_CLAIM=DeploymentControl.claim


class ModalControlDeploymentEffects:
    __slots__=('control','effects','runtime')
    def __init_subclass__(cls,**kw):raise TypeError('Closed control dispatch')
    def __setattr__(self,name,value):raise AttributeError('Immutable control dispatch')
    def __init__(self,control):
        require(type(control) is DeploymentControl,'Exact control preparation owner required')
        for name,value in dict(control=control,effects=control.effects,runtime=control.runtime).items():
            object.__setattr__(self,name,value)

    def sources(self):
        self.effects._closed()
        require(DeploymentControl.claim is _CLAIM and original.helper.deploy_fresh_worker is _DEPLOY,
                'Closed control claim/deployment function changed')
        return dict(dispatch=source_map(Path(__file__).parent,('modal_control_deployment_effects_v1.py',)),
                    control=self.control._sources())

    def _cap(self,c,release_id,release_sha256):
        cap,release=self.control._admitted(c,release_id,release_sha256)
        return dict(schema='modal-control-dispatch-capability/1',release_id=release_id,
                    release_sha256=release_sha256,control_capability_sha256=digest(cap),
                    source_sha256=self.sources(),permitted_phase='A',sdk_send_implemented=True,
                    qualification_implemented=False,billing_implemented=False),release

    def install_capability(self,release_id,*,release_sha256,expected_head,command_id):
        original._identifier(release_id);self.control._command(expected_head,command_id)
        def action(c):
            cap,_=self._cap(c,release_id,release_sha256)
            require(self.runtime._meta(c,CAPABILITY+release_id) is None,'Dispatch capability already installed')
            c.execute('INSERT INTO meta VALUES(?,?)',(CAPABILITY+release_id,canonical_json(cap).decode()))
            return dict(capability_sha256=digest(cap),dispatch_authorized=False)
        return self.runtime._mutate('modal.control.dispatch.capability_installed.v1',
            dict(release_id=release_id,release_sha256=release_sha256),action,
            expected_head=expected_head,command_id=command_id)

    def _bound(self,c,execution_id,release_sha256,state):
        b=self.runtime._meta(c,CONTROL_BINDING+execution_id)
        require(type(b) is dict and b['execution_id']==execution_id and b['release_sha256']==release_sha256,'Exact control binding required')
        cap,release=self._cap(c,b['release_id'],release_sha256)
        require(canonical_json(self.runtime._meta(c,CAPABILITY+b['release_id']))==canonical_json(cap),'Exact dispatch capability required')
        run=self.runtime._row(c,'executions',execution_id);a=self.runtime._row(c,'attempts',b['attempt_id'])
        require(run['status']==a['status']==state and run['resource']=='deployment_control'
                and run['spec_id']==b['spec_id'] and a['execution_id']==execution_id and a['ordinal']==1
                and not a['settled'] and not run['needs_reconciliation'] and run['accepted_result_id'] is None
                and run['settled_spend_nano_usd'] is None
                and run['reservation_nano_usd']==a['reservation_nano_usd']==release['declaration']['reservation_nano_usd'],
                'Untouched control attempt and hold required')
        require(c.execute('SELECT COUNT(*) FROM attempts WHERE execution_id=?',(execution_id,)).fetchone()[0]==1
                and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,'Original first attempt only')
        body=c.execute('SELECT body FROM specifications WHERE id=?',(b['spec_id'],)).fetchone()
        require(body is not None and body[0]==canonical_json(self.effects._spec(release['declaration'])).decode(),'Control spec differs')
        if state=='dispatching':
            require(a['worker_id']==WORKER and time.time()<a['lease_expires_at'],'Live original control claim required')
            claim=c.execute('SELECT request_hash,response FROM commands WHERE id=?',('modal-control-claim:'+execution_id,)).fetchone()
            require(claim is not None,'Retained original control claim required')
            receipt=json.loads(claim['response'])
            expected=dict(**b,status='dispatching',lease_expires_at=a['lease_expires_at'],dispatch_authorized=True,command_replayed=False)
            require(receipt==dict(**expected,head=receipt['head'])
                    and claim['request_hash']==digest(dict(kind='deployment.control.claimed.v1',payload=dict(execution_id=execution_id,lease_seconds=360))),
                    'Exact control claim receipt required')
            consume=c.execute('SELECT request_hash,response FROM commands WHERE id=?',('modal-control-dispatch:'+execution_id,)).fetchone()
            require(consume is not None,'Retained consumed intent command required')
            consumed=json.loads(consume['response']);intent=self.runtime._meta(c,INTENT+execution_id)
            require(consumed==dict(**intent,head=consumed['head']) and intent['control_binding']==b
                    and intent['dispatch_capability_sha256']==digest(cap)
                    and consume['request_hash']==digest(dict(kind='modal.control.dispatch.consumed.v1',payload=dict(execution_id=execution_id,release_sha256=release_sha256))),
                    'Exact consumed dispatch command required')
            event=c.execute('SELECT * FROM events WHERE hash=?',(receipt['head'],)).fetchone()
            require(event is not None and event['kind']=='deployment.control.claimed.v1' and event['previous_hash']==consumed['head']
                    and json.loads(event['payload'])==dict(execution_id=execution_id,lease_seconds=360,result=expected),
                    'Original claim must immediately follow exact dispatch intent')
            event_body={k:event[k] for k in ('seq','id','kind','previous_hash','created_at')};event_body['payload']=json.loads(event['payload'])
            require(digest(event_body)==receipt['head'],'Control claim event digest changed')
        _,config=self.effects._release(c,b['release_id'],release_sha256)
        return b,cap,config

    def _retain(self,intent,transport,result):
        receipts=transport.receipts
        require(type(receipts) is tuple and len(receipts)<=original.MAX_CALLS,'Bounded complete transport snapshot required')
        rows=[];refs=[];size=0
        for index,r in enumerate(receipts):
            require(type(r) is DeploymentReceipt and r.ordinal==index and type(r.request_bytes) is bytes
                    and len(r.request_bytes)<=original.MAX_REQUEST_BYTES and hashlib.sha256(r.request_bytes).hexdigest()==r.request_sha256
                    and (r.response_bytes is None or type(r.response_bytes) is bytes and len(r.response_bytes)<=original.MAX_RESPONSE_BYTES),
                    'Exact transport capture required')
            row={k:v for k,v in asdict(r).items() if k not in ('request_bytes','response_bytes')}
            for role,blob in (('request',r.request_bytes),('response',r.response_bytes)):
                row[role+'_artifact_sha256']=None
                if blob is not None:
                    size+=len(blob);require(size<=original.MAX_CAPTURE_BYTES,'Capture bound exceeded')
                    ref=self.runtime.register_artifact(blob,purpose='private_continuation')['artifact']
                    refs.append(ref);row[role+'_artifact_sha256']=ref['sha256']
            rows.append(row)
        body=dict(schema='modal-control-private-receipts/1',intent=intent,receipts=rows,
            snapshot_complete=all(r.reason!='in_flight' for r in receipts),transport_unknown=transport.unknown,
            result=asdict(result) if result is not None else None,dispatch_authorized=False,
            exact_pre_send_rpc_custody=False)
        raw=canonical_json(body);require(len(raw)<=original.MAX_PRIVATE,'Bounded private manifest required')
        ref=self.runtime.register_artifact(raw,purpose='private_continuation',media_type='application/json')['artifact']
        def action(c):
            require(self.runtime._meta(c,INTENT+intent['execution_id'])==intent,'Dispatch intent changed')
            for value in refs+[ref]:self.effects._private(c,value['sha256'])
            pointer=dict(manifest_sha256=ref['sha256'],receipt_count=len(rows),snapshot_complete=body['snapshot_complete'])
            self.effects._insert(c,RECEIPT+intent['attempt_id'],pointer);return pointer
        self.runtime._mutate('modal.control.dispatch.receipts_retained.v1',dict(attempt_id=intent['attempt_id'],manifest_sha256=ref['sha256']),
            action,command_id='modal-control-receipts:'+intent['attempt_id'])
        return ref

    async def dispatch(self,execution_id,*,release_sha256,transport,expected_head):
        original._identifier(execution_id);require_digest(release_sha256);require_digest(expected_head)
        require(type(transport) is ModalDeploymentTransport and not transport.receipts and not transport.unknown
                and transport._graph is None,'Exact fresh deployment transport required')
        transport._check_client();fresh=False
        def consume(c):
            nonlocal fresh
            b,cap,_=self._bound(c,execution_id,release_sha256,'queued')
            require(self.runtime._meta(c,INTENT+execution_id) is None,'Dispatch already consumed')
            intent=dict(schema='modal-control-dispatch-intent/1',execution_id=execution_id,attempt_id=b['attempt_id'],
                        control_binding=b,dispatch_capability_sha256=digest(cap))
            c.execute('INSERT INTO meta VALUES(?,?)',(INTENT+execution_id,canonical_json(intent).decode()))
            fresh=True;return intent
        value=self.runtime._mutate('modal.control.dispatch.consumed.v1',dict(execution_id=execution_id,release_sha256=release_sha256),
            consume,expected_head=expected_head,command_id='modal-control-dispatch:'+execution_id)
        if not fresh:return self.status(execution_id)
        intent={k:v for k,v in value.items() if k!='head'}
        error=None;result=None;ref=None;retention_failed=False;outcome_retained=False;claimed=False
        def preserve(exc):
            nonlocal error
            if error is None or isinstance(error,Exception) and not isinstance(exc,Exception):error=exc
        try:
            grant=_CLAIM(self.control,execution_id,lease_seconds=360,expected_head=value['head'],command_id='modal-control-claim:'+execution_id)
            require(grant['dispatch_authorized'] is True and grant['command_replayed'] is False,'Fresh control claim required')
            claimed=True
            with self.runtime._read() as c:
                b,cap,config=self._bound(c,execution_id,release_sha256,'dispatching')
                require(b==intent['control_binding'] and digest(cap)==intent['dispatch_capability_sha256'],'Claimed dispatch identity changed')
            result=await _DEPLOY(config,transport=transport)
            with self.runtime._read() as c:self._bound(c,execution_id,release_sha256,'dispatching')
        except BaseException as exc:preserve(exc)
        finally:
            try:ref=self._retain(intent,transport,result)
            except BaseException as exc:retention_failed=True;preserve(exc)
            disposition='running' if error is None and not transport.unknown and not retention_failed else 'uncertain'
            try:
                # Lost claim return may have committed: inspect exact durable
                # original attempt, never reclaim or infer cancellation.
                with self.runtime._read() as c:
                    attempt=self.runtime._row(c,'attempts',intent['attempt_id'])
                    claimed=claimed or attempt['status']=='dispatching' and attempt['worker_id']==WORKER
                if claimed:
                    self.runtime.record_outcome(intent['attempt_id'],disposition,receipt=dict(kind='modal_control_deployment_phase_v1',
                        release_sha256=release_sha256,deployment_response_received=result is not None,pending_verification=True,
                        private_receipts_retained=not retention_failed,resource_qualified=False,billing_closed=False,
                        reservation_released=False,scientific_result_accepted=False),artifacts=[ref] if ref is not None else [],
                        actual_cost_nano_usd=None,command_id='modal-control-outcome:'+intent['attempt_id'])
                    outcome_retained=True
            except BaseException as exc:preserve(exc)
        if error is not None and not isinstance(error,Exception):raise error
        status=dict(self.status(execution_id),outcome_retained=outcome_retained,private_receipts_retained=not retention_failed,
                    pending_verification=True,dispatch_consumed=True)
        if error is not None or not outcome_retained:raise original.ModalDeploymentEffectError(status) from None
        return status

    def status(self,execution_id):
        original._identifier(execution_id)
        with self.runtime._read() as c:
            intent=self.runtime._meta(c,INTENT+execution_id);require(type(intent) is dict,'Unknown dispatch intent')
            run=self.runtime._row(c,'executions',execution_id)
            return dict(execution_id=execution_id,attempt_id=intent['attempt_id'],status=run['status'],
                reservation_nano_usd=run['reservation_nano_usd'],needs_reconciliation=bool(run['needs_reconciliation']),
                private_receipts=self.runtime._meta(c,RECEIPT+intent['attempt_id']),dispatch_authorized=False,retry_authorized=False,
                resource_qualified=False,billing_closed=False,scientific_result_accepted=False,reservation_released=False,
                read_only=True,head=self.runtime._head(c))
