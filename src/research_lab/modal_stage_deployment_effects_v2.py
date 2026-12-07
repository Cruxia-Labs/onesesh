"""One-shot V2 stage-bound A deployment; no B or installation adoption.

Shared consumed namespaces forbid retry or adoption of old capabilities. Sources
are bound by the installed capability and V2 root/claim release, not a mutable
pin. This is not a selector for a frozen V1 release.
"""
from pathlib import Path
import json
from . import modal_control_deployment_effects_v3 as prior
from . import finite_stage_claim_v2 as allocation
from .contracts import canonical_json,digest,require,require_digest
from .modal_deployment_transport import ModalDeploymentTransport
from .deployment_control_v1 import DeploymentControl, WORKER
from .source_phase import source_map
original=prior.original
CAPABILITY,INTENT,RECEIPT=prior.CAPABILITY,prior.INTENT,prior.RECEIPT
CAPABILITY_SCHEMA='modal-stage-dispatch-capability/2'
_OLD=prior.ModalControlDeploymentEffectsV3
_METHODS={n:vars(_OLD)[n] for n in ('__init__','sources','_cap','install_capability','_bound','_retain','dispatch','status')}
_CLAIM=DeploymentControl.claim
_REQUIRE=allocation.require_fresh
_ROOT=allocation.base._policy
_BINDINGS=allocation.base._bindings
_RELEASE=allocation._release
_BUDGET=allocation._budget
_DEPLOY=original._DEPLOY

class ModalStageDeploymentEffects:
    __slots__=('control','effects','runtime')
    def __init_subclass__(cls,**kw):raise TypeError('Closed allocated effects')
    def __setattr__(self,name,value):raise AttributeError('Immutable allocated effects')
    __init__=_METHODS['__init__']
    install_capability=_METHODS['install_capability']
    _retain=_METHODS['_retain']
    status=_METHODS['status']

    def sources(self):
        require(all(vars(_OLD)[n] is f for n,f in _METHODS.items())
            and DeploymentControl.claim is _CLAIM and allocation.require_fresh is _REQUIRE
            and allocation.base._policy is _ROOT and allocation.base._bindings is _BINDINGS
            and allocation._release is _RELEASE and allocation._budget is _BUDGET,
            'Captured stage methods changed')
        files=source_map(Path(__file__).parent,('modal_control_deployment_effects_v3.py',
            'modal_stage_deployment_effects_v2.py','finite_stage_claim_v2.py',
            'finite_stage_preparation_v2.py','finite_stage_allocation_v2.py','runtime.py'))
        require(files['modal_control_deployment_effects_v3.py']=='4355e2864669fa6653a3f9bea0ff8e46972306fb560051fc4dda8715424ec3b4',
            'Frozen effects source differs')
        return dict(original=_METHODS['sources'](self),stage_dispatch=files,
                    stage_claim=allocation.sources())

    def _allocation(self,c,release_id,release_sha256):
        p=_ROOT(self.runtime,c);require(p is not None,'Installed stage root required')
        claim_release=_RELEASE(self.runtime,c,p)
        bindings=_BINDINGS(self.runtime,c,p)
        entries=[value for value in bindings.values()
            if value['binding']['kind']=='phase_a'
            and value['binding']['release_id']==release_id
            and value['binding']['release_sha256']==release_sha256]
        require(len(entries)==1,'One exact consumed stage per release required')
        entry=entries[0]
        _BUDGET(self.runtime,c,p)
        return p,entry,claim_release

    def _cap(self,c,release_id,release_sha256):
        cap,release=_METHODS['_cap'](self,c,release_id,release_sha256)
        p,entry,claim_release=self._allocation(c,release_id,release_sha256)
        return dict(cap,schema=CAPABILITY_SCHEMA,stage_policy_sha256=digest(p),
            stage_execution_id=entry['binding']['execution_id'],
            stage_binding_sha256=digest(entry),claim_protocol_sha256=digest(claim_release)),release

    def _bound(self,c,execution_id,release_sha256,state):
        b,cap,config=_METHODS['_bound'](self,c,execution_id,release_sha256,state)
        p,entry,claim_release=self._allocation(c,b['release_id'],release_sha256)
        require(entry['binding']['execution_id']==execution_id
            and entry['binding']['attempt_id']==b['attempt_id']
            and entry['binding']['spec_id']==b['spec_id'],'Stage/control binding differs')
        if state=='dispatching':
            proof=_REQUIRE(self.runtime,c,execution_id)
            require(proof['root_sha256']==cap['stage_policy_sha256']
                and proof['entry']==entry
                and proof['claim_release_sha256']==cap['claim_protocol_sha256']
                and proof['original']['control_binding']==b
                and proof['command_id']=='modal-control-claim:'+execution_id
                and proof['payload']['lease_seconds']==360
                and proof['fresh_send_checks_passed'] is True
                and proof['dispatch_authorized'] is False,
                'Exact current stage claim required')
        return b,cap,config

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
