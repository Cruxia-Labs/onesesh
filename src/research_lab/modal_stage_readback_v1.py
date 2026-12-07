"""One fixed three-RPC readback on an existing single-execution owner.

Historical identity does not renew deployment permission. No completion,
settlement, fence publication, owner opening or automatic repeat is provided.
"""
import asyncio
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from .contracts import canonical_json,digest,require,require_digest
from .modal_stage_owner_v1 import ModalStageOwner,CONSUMED as OWNER_CONSUMED,life,_prefer
from . import modal_control_deployment_effects_v3 as effects_v3
from . import modal_stage_deployment_effects_v1 as effects_v4
from . import finite_stage_claim_v1 as allocation
from .deployment_control_v1 import BINDING,WORKER,CAPABILITY as CONTROL_CAP, deployment_identity
from .modal_deployment_transport import ModalDeploymentTransport,DeploymentReceipt
from .modal_deployment_effects import _identifier
from .source_phase import source_map,NOFOLLOW

RELEASE='modal.stage.readback.release.v1:'
CONSUMED='modal.control.readback.consumed.v1:'
RESULT='modal.control.readback.result.v1:'
NAMES=('AppGetByDeploymentName','AppGetLayout','FunctionGet')
_HISTORICAL=allocation.require_historical


def _same(a,b):return canonical_json(a)==canonical_json(b)


def _event(c,head,kind,payload,previous=None):
    row=c.execute('SELECT * FROM events WHERE hash=?',(head,)).fetchone()
    require(row is not None and row['kind']==kind and _same(json.loads(row['payload']),payload)
            and (previous is None or row['previous_hash']==previous),'Exact historical event required')
    body={k:row[k] for k in ('seq','id','kind','previous_hash','created_at')};body['payload']=payload
    require(digest(body)==head,'Historical event digest changed')


class _Captured:
    def __init__(self,receipts):self.receipts,self.unknown=tuple(receipts),False


class ModalStageReadback:
    def __init_subclass__(cls,**kw):raise TypeError('Closed control readback')
    def __init__(self,owner):
        require(type(owner) is ModalStageOwner,'Exact existing control owner required')
        self.owner,self.runtime=owner,owner.runtime
        self.adapter=owner._adapter;self.effects=self.adapter.effects

    def sources(self):
        from .modal_stage_owner_v1 import source_fingerprints
        require(allocation.require_historical is _HISTORICAL,'Historical stage validator changed')
        return dict(owner=source_fingerprints(self.adapter),readback=source_map(Path(__file__).parent,
            ('modal_stage_readback_v1.py',),policy=NOFOLLOW))

    def install_release(self,release_id,*,source_sha256,expected_head,command_id):
        _identifier(release_id);_identifier(command_id);require_digest(expected_head)
        sources=json.loads(canonical_json(source_sha256))
        def action(c):
            require(_same(sources,self.sources()),'Readback source differs')
            require(self.runtime._meta(c,RELEASE+release_id) is None,'Readback release exists')
            body=dict(schema='modal-stage-readback-release/1',source_sha256=sources)
            c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE+release_id,canonical_json(body).decode()))
            return dict(release_id=release_id,release_sha256=digest(body),dispatch_authorized=False)
        return self.runtime._mutate('modal.stage.readback.installed.v1',dict(release_id=release_id,source_sha256=sources),action,expected_head=expected_head,command_id=command_id)

    def _release(self,c,name,sha):
        require_digest(sha);body=self.runtime._meta(c,RELEASE+name)
        require(_same(body,dict(schema='modal-stage-readback-release/1',source_sha256=self.sources())) and digest(body)==sha,'Readback release changed')
        self.owner._release(c)

    def _identity(self,c,execution):
        require(self.owner._execution_id==execution,'Readback must use the dispatched owner/execution')
        b=self.runtime._meta(c,BINDING+execution);require(type(b) is dict and b['execution_id']==execution,'Control binding missing')
        owner=self.runtime._meta(c,OWNER_CONSUMED+execution)
        require(type(owner) is dict and owner['control_binding']==b and owner['owner_release_id']==self.owner._release_id
            and owner['owner_release_sha256']==self.owner._release_sha256 and owner['release_sha256']==b['release_sha256'],'Same-owner consumption changed')
        owner_events=c.execute("SELECT hash FROM events WHERE kind='modal.control.owner.consumed.v1' AND json_extract(payload,'$.execution_id')=? LIMIT 2",(execution,)).fetchall()
        require(len(owner_events)==1,'Original owner consumption event required')
        _event(c,owner_events[0]['hash'],'modal.control.owner.consumed.v1',dict(execution_id=execution,release_sha256=b['release_sha256'],result=owner))
        release=self.runtime._meta(c,effects_v3.original.RELEASE+b['release_id'])
        require(type(release) is dict and digest(release)==b['release_sha256'],'Original release changed')
        d=release['declaration'];require(d['phase']=='A','Only historical phase A')
        # Configuration checks private permission/image/source joins, but unlike
        # _release it deliberately does not demand a new send-time expiry.
        self.effects._closed();config=self.effects._configuration(c,d);spec=self.effects._spec(d)
        identity=deployment_identity(spec)
        cap=self.runtime._meta(c,CONTROL_CAP+b['release_id'])
        require(type(cap) is dict and digest(cap)==b['capability_sha256'] and cap['release_id']==b['release_id']
            and cap['release_sha256']==b['release_sha256'] and _same(cap['source_sha256'],self.adapter.control._sources()),'Historical control capability changed')
        dispatchcap=self.runtime._meta(c,effects_v3.CAPABILITY+b['release_id'])
        require(type(dispatchcap) is dict and dispatchcap['release_sha256']==b['release_sha256']
            and dispatchcap['control_capability_sha256']==digest(cap) and _same(dispatchcap['source_sha256'],self.adapter.sources())
            and digest(dispatchcap)==owner['dispatch_capability_sha256'],'Historical dispatch capability changed')
        intent=self.runtime._meta(c,effects_v3.INTENT+execution)
        require(_same(intent,dict(schema='modal-control-dispatch-intent/1',execution_id=execution,attempt_id=b['attempt_id'],control_binding=b,dispatch_capability_sha256=digest(dispatchcap))),'Dispatch intent changed')
        run=self.runtime._row(c,'executions',execution)
        rows=c.execute('SELECT * FROM attempts WHERE execution_id=? LIMIT 2',(execution,)).fetchall()
        require(len(rows)==1,'Recovery unsupported');a=rows[0]
        require(b['spec_id']=='spec_'+digest(spec) and b['semantic_sha256']==identity['semantic_sha256']
            and b['target_sha256']==identity['target_sha256'] and run['spec_id']==b['spec_id']
            and run['resource']=='deployment_control' and run['replication_of'] is None and run['investigator_id'] is None
            and run['status']==a['status']=='running' and a['id']==b['attempt_id'] and a['ordinal']==1 and a['worker_id']==WORKER
            and run['original_reservation_nano_usd']==run['reservation_nano_usd']==a['reservation_nano_usd']==d['reservation_nano_usd']
            and not a['settled'] and run['settled_spend_nano_usd'] is None and not run['needs_reconciliation'] and run['accepted_result_id'] is None,'Original unpriced running control required')
        stored=c.execute('SELECT body FROM specifications WHERE id=?',(b['spec_id'],)).fetchone()
        require(stored is not None and stored[0]==canonical_json(spec).decode(),'Original spec changed')
        def command(name,kind,payload):
            row=c.execute('SELECT * FROM commands WHERE id=?',(name+execution,)).fetchone()
            require(row is not None and row['request_hash']==digest(dict(kind=kind,payload=payload)),'Original command missing')
            return json.loads(row['response'])
        consumed=command('modal-control-dispatch:','modal.control.dispatch.consumed.v1',dict(execution_id=execution,release_sha256=b['release_sha256']))
        require(_same(consumed,{**intent,'head':consumed['head']}),'Consume receipt changed')
        _event(c,consumed['head'],'modal.control.dispatch.consumed.v1',dict(execution_id=execution,release_sha256=b['release_sha256'],result=intent))
        claim=command('modal-control-claim:','deployment.control.claimed.v1',dict(execution_id=execution,lease_seconds=360))
        expected=dict(**b,status='dispatching',lease_expires_at=a['lease_expires_at'],dispatch_authorized=True,command_replayed=False)
        require(_same(claim,{**expected,'head':claim['head']}),'Claim receipt changed')
        _event(c,claim['head'],'deployment.control.claimed.v1',dict(execution_id=execution,lease_seconds=360,result=expected),consumed['head'])
        # Historical allocation joins only: no fresh claim, pause, capacity,
        # current budget, or renewed expiry gate may strand committed collection.
        proof=_HISTORICAL(self.runtime,c,execution)
        entry=proof['entry']
        require(proof['kind']==allocation.CONTROL_CLAIM
            and proof['original']['control_binding']==b
            and proof['command_id']=='modal-control-claim:'+execution
            and proof['payload']==dict(execution_id=execution,lease_seconds=360)
            and proof['expected_head']==consumed['head']
            and proof['result']==expected,'Historical stage claim differs')
        require(dispatchcap['schema']==effects_v4.CAPABILITY_SCHEMA
            and dispatchcap['stage_policy_sha256']==proof['root_sha256']
            and dispatchcap['stage_execution_id']==execution
            and dispatchcap['stage_binding_sha256']==digest(entry)
            and dispatchcap['claim_protocol_sha256']==proof['claim_release_sha256'],
            'Stage dispatch capability differs')
        claim_event=c.execute('SELECT created_at FROM events WHERE hash=?',(claim['head'],)).fetchone()
        consume_event=c.execute('SELECT created_at FROM events WHERE hash=?',(consumed['head'],)).fetchone()
        require(type(a['lease_expires_at']) in (int,float)
            and consume_event['created_at']<a['lease_expires_at']<=min(d['expires_at'],claim_event['created_at']+360),
            'Original allocated lease publication differs')
        pointer=self.runtime._meta(c,effects_v3.RECEIPT+a['id'])
        require(type(pointer) is dict and pointer['snapshot_complete'] is True,'Complete private dispatch required')
        manifest=self.effects._json_private(c,pointer['manifest_sha256'])
        require(set(manifest)=={'schema','intent','receipts','snapshot_complete','transport_unknown','result','dispatch_authorized','exact_pre_send_rpc_custody'}
            and manifest['schema']=='modal-control-private-receipts/1' and _same(manifest['intent'],intent)
            and manifest['snapshot_complete'] is True and manifest['transport_unknown'] is False
            and manifest['dispatch_authorized'] is False and manifest['exact_pre_send_rpc_custody'] is False,'Original private manifest changed')
        receipts=[]
        require(type(manifest['receipts']) is list and 0<len(manifest['receipts'])<=effects_v3.original.MAX_CALLS
            and type(pointer['receipt_count']) is int and pointer['receipt_count']==len(manifest['receipts']),'Bounded complete receipts required')
        with self.runtime.artifacts.capture_reads(max_bytes=effects_v3.original.MAX_CAPTURE_BYTES,max_artifacts=2*effects_v3.original.MAX_CALLS):
            for i,row in enumerate(manifest['receipts']):
                require(set(row)=={'ordinal','method','state','reason','request_sha256','response_size','elapsed_seconds','request_artifact_sha256','response_artifact_sha256'},'Exact captured receipt fields')
                req=self.effects._private(c,row['request_artifact_sha256'],effects_v3.original.MAX_REQUEST_BYTES)
                res=self.effects._private(c,row['response_artifact_sha256'],effects_v3.original.MAX_RESPONSE_BYTES)
                require(hashlib.sha256(req).hexdigest()==row['request_sha256'],'Captured request hash changed')
                receipt=DeploymentReceipt(**{k:v for k,v in row.items() if k not in ('request_artifact_sha256','response_artifact_sha256')},request_bytes=req,response_bytes=res)
                effects_v3._VALIDATE(receipt,i);require(receipt.state=='response_received','Complete deployment response required');receipts.append(receipt)
        result=manifest['result'];require(type(result) is dict,'Original helper result required')
        actual=effects_v3.original.helper._result(config,result['app_id'],result['function_id'],_Captured(receipts),None)
        require(_same(asdict(actual),result),'Actual helper result differs')
        outcomes=c.execute('SELECT * FROM outcomes WHERE attempt_id=? LIMIT 2',(a['id'],)).fetchall()
        receipt=dict(kind='modal_control_deployment_phase_v1',release_sha256=b['release_sha256'],deployment_response_received=True,pending_verification=True,private_receipts_retained=True,resource_qualified=False,billing_closed=False,reservation_released=False,scientific_result_accepted=False)
        require(len(outcomes)==1 and outcomes[0]['status']=='running' and not outcomes[0]['accepted'] and not outcomes[0]['anomaly'] and outcomes[0]['actual_cost_nano_usd'] is None and _same(json.loads(outcomes[0]['receipt']),receipt) and json.loads(outcomes[0]['artifacts'])==[pointer['manifest_sha256']],'Original running outcome differs')
        # Authenticate the exact original publishers, not merely current rows.
        capture_payload=dict(attempt_id=a['id'],manifest_sha256=pointer['manifest_sha256'])
        def published(command_id,kind,payload):
            row=c.execute('SELECT * FROM commands WHERE id=?',(command_id,)).fetchone()
            require(row is not None and row['request_hash']==digest(dict(kind=kind,payload=payload)),
                    'Original publication command required')
            value=json.loads(row['response'])
            require(type(value) is dict and 'head' in value,'Original publication response required')
            _event(c,value['head'],kind,{**payload,'result':{k:v for k,v in value.items() if k!='head'}})
            return value
        captured=published('modal-control-receipts:'+a['id'],
            'modal.control.dispatch.receipts_retained.v1',capture_payload)
        require(_same(captured,{**pointer,'head':captured['head']}),'Published capture pointer differs')
        artifact=c.execute('SELECT * FROM artifacts WHERE sha256=?',(pointer['manifest_sha256'],)).fetchone()
        require(artifact is not None and artifact['purpose']=='private_continuation'
            and artifact['visibility']=='private_continuation' and artifact['media_type']=='application/json',
            'Original private manifest artifact required')
        from .runtime import SCHEMA_VERSION
        ref={k:artifact[k] for k in ('sha256','size_bytes','media_type','visibility')}
        ref['schema_version']=SCHEMA_VERSION
        payload=dict(attempt_id=a['id'],status='running',receipt=receipt,artifacts=[ref],actual_cost_nano_usd=None)
        outcome=outcomes[0]
        require(outcome['fingerprint']==digest(payload) and outcome['attempt_id']==a['id']
            and outcome['accepted']==0 and outcome['anomaly']==0,'Original outcome fingerprint differs')
        recorded=published('modal-control-outcome:'+a['id'],'attempt.outcome_recorded',payload)
        expected=dict(execution_id=execution,outcome_id=outcome['id'],accepted=False,anomaly=False,
            duplicate=False,enrichment=False,status='running')
        require(_same(recorded,{**expected,'head':recorded['head']}),'Published outcome response differs')
        sequences=[c.execute('SELECT seq FROM events WHERE hash=?',(h,)).fetchone()[0]
            for h in (claim['head'],captured['head'],recorded['head'])]
        require(sequences[0]<sequences[1]<sequences[2],'Original publication order differs')
        return dict(control_binding=b,stage_policy_sha256=proof['root_sha256'],stage_entry_sha256=digest(entry),stage_claim_sha256=digest({k:v for k,v in proof.items() if k not in ('historical_validation_only','dispatch_authorized')}),
            manifest_sha256=pointer['manifest_sha256'],account_scope_sha256=d['account_scope_sha256'],oci_image=d['oci_image'],app_name=config.app_name,environment_name=config.environment_name,app_id=actual.app_id,function_id=actual.function_id,definition_id=actual.definition_id,modal_image_id=actual.modal_image_id)

    def inspect(self,execution_id):
        _identifier(execution_id)
        with self.runtime._read() as c:
            return dict(consumed=self.runtime._meta(c,CONSUMED+execution_id),result=self.runtime._meta(c,RESULT+execution_id),retry_authorized=False,deployment_qualified=False,settled=False,head=self.runtime._head(c))

    @staticmethod
    def _requests(api,i):
        return (api.AppGetByDeploymentNameRequest(name=i['app_name'],environment_name=i['environment_name']),
            api.AppGetLayoutRequest(app_id=i['app_id']),api.FunctionGetRequest(app_name=i['app_name'],object_tag='modal_worker',environment_name=i['environment_name']))

    @staticmethod
    def _matches(api,identity,receipts):
        requests=ModalStageReadback._requests(api,identity);replies=[]
        require(len(receipts)==3,'Three exact readback receipts required')
        for index,(r,name,request) in enumerate(zip(receipts,NAMES,requests)):
            effects_v3._VALIDATE(r,index)
            require(r.method==name and r.state=='response_received' and r.request_bytes==request.SerializeToString(deterministic=True),'Exact readback request/response required')
            replies.append(getattr(api,name+'Response').FromString(r.response_bytes))
        lookup,layout,function=replies
        require(lookup.app_id==identity['app_id'] and not layout.app_layout.class_ids
            and dict(layout.app_layout.function_ids)=={'modal_worker':identity['function_id']}
            and function.function_id==identity['function_id'] and function.handle_metadata.function_name=='modal_worker'
            and function.handle_metadata.definition_id==identity['definition_id'],'Readback mapping differs')
        matches=[o for o in layout.app_layout.objects if o.object_id==identity['function_id']]
        require(len(matches)<=1 and (not matches or matches[0].HasField('function_handle_metadata') and matches[0].function_handle_metadata.definition_id==identity['definition_id']),'Contradictory layout metadata')

    def collect_once(self,execution_id,*,release_id,release_sha256,expected_head):
        _identifier(execution_id);_identifier(release_id);require_digest(release_sha256);require_digest(expected_head)
        life.base._synchronous_caller();require(self.owner._sequential.acquire(blocking=False),'Sequential owner occupied')
        try:return self._collect(execution_id,release_id,release_sha256,expected_head)
        finally:self.owner._sequential.release()

    def _collect(self,execution,release_id,release_sha,head):
        actual=self.owner._owner
        with self.runtime._read() as c:require(self.runtime._meta(c,CONSUMED+execution) is None,'Readback consumed; no retry')
        lease=actual.client_user();lease.__enter__();registered=False;attempted=False;failure=None;value=None
        try:
            def consume(c):
                self._release(c,release_id,release_sha)
                require(self.runtime._meta(c,CONSUMED+execution) is None,'Readback consumed; no retry')
                record=dict(identity=self._identity(c,execution),release_id=release_id,release_sha256=release_sha)
                c.execute('INSERT INTO meta VALUES(?,?)',(CONSUMED+execution,canonical_json(record).decode()));return record
            attempted=True
            consumed=self.runtime._mutate('modal.control.readback.consumed.v1',dict(execution_id=execution),consume,expected_head=head)
            record={k:v for k,v in consumed.items() if k!='head'}
            with actual._users:
                rpc,loop=actual._context();operation=life._Operation(life.bridge.LifecycleTicket(loop));key=object()
                actual._operations[key]=operation;self.owner.ticket=operation.ticket;registered=True
            async def use():
                with self.runtime._read() as c:
                    self._release(c,release_id,release_sha)
                    require(_same(self._identity(c,execution),record['identity']),'Historical deployment changed')
                transport=ModalDeploymentTransport(rpc._client,timeout_seconds=60);error=None;matched=False
                try:
                    for name,request in zip(NAMES,self._requests(transport._api,record['identity'])):
                        await getattr(transport.client.stub,name)(request)
                    self._matches(transport._api,record['identity'],transport.receipts);matched=True
                except BaseException as exc:error=exc
                try:result=self._retain(execution,record,transport,matched)
                except BaseException as exc:
                    error=_prefer(error,exc)
                if error is not None:raise error
                return result
            def completed(_):
                lease.__exit__(None,None,None)
                with actual._users:actual._operations.pop(key,None);actual._users.notify_all()
            try:
                operation.ticket._completion.add_done_callback(completed);operation.driver=operation.ticket._drive(use)
                operation.scheduled=asyncio.run_coroutine_threadsafe(operation.driver,loop)
                outcome=operation.ticket._completion.result(self.owner._wait)
            except BaseException as error:
                for cleanup in (actual.request_stop,operation.ticket._cancel_once):
                    try:cleanup()
                    except BaseException as secondary:error=_prefer(error,secondary)
                if not isinstance(error,Exception):
                    try:error.loop_ticket=operation.ticket
                    except BaseException as secondary:error=_prefer(error,secondary)
                    raise error
                raise life.ModalClientUseError('control_readback_wait_unknown',actual,operation.ticket) from None
            if outcome.error is not None:raise outcome.error
            value=outcome.value
        except BaseException as error:
            failure=error
            if attempted:
                try:actual.request_stop()
                except BaseException as secondary:failure=_prefer(failure,secondary)
        finally:
            if not registered:
                try:lease.__exit__(None,None,None)
                except BaseException as secondary:failure=_prefer(failure,secondary)
        if failure is not None:raise failure
        return value

    def _retain(self,execution,record,transport,matched):
        rows=[];size=0;receipts=transport.receipts
        require(len(receipts)<=3,'Bounded fixed readback capture')
        for index,r in enumerate(receipts):
            effects_v3._VALIDATE(r,index);require(r.method==NAMES[index] and hashlib.sha256(r.request_bytes).hexdigest()==r.request_sha256,'Readback order/hash changed')
            row={k:v for k,v in asdict(r).items() if k not in ('request_bytes','response_bytes')}
            for role,blob in (('request',r.request_bytes),('response',r.response_bytes)):
                row[role+'_artifact_sha256']=None
                if blob is not None:
                    size+=len(blob);require(size<=effects_v3.original.MAX_CAPTURE_BYTES,'Readback capture bound')
                    row[role+'_artifact_sha256']=self.runtime.register_artifact(blob,purpose='private_continuation')['artifact']['sha256']
            rows.append(row)
        complete=len(rows)==3 and not transport.unknown and all(r.state=='response_received' for r in receipts)
        body=dict(schema='modal-control-readback-capture/1',identity=record['identity'],receipts=rows,transport_complete=complete,response_identity_matched=bool(matched),deployment_qualified=False,settled=False)
        ref=self.runtime.register_artifact(canonical_json(body),purpose='private_continuation',media_type='application/json')['artifact']
        def publish(c):
            require(_same(self.runtime._meta(c,CONSUMED+execution),record),'Readback consumption changed')
            self._release(c,record['release_id'],record['release_sha256'])
            require(_same(self._identity(c,execution),record['identity']),'Deployment changed during readback')
            result=dict(capture_sha256=ref['sha256'],transport_complete=complete,response_identity_matched=bool(matched),deployment_qualified=False,settled=False,retry_authorized=False)
            require(self.runtime._meta(c,RESULT+execution) is None,'Readback result exists')
            c.execute('INSERT INTO meta VALUES(?,?)',(RESULT+execution,canonical_json(result).decode()));return result
        return self.runtime._mutate('modal.control.readback.retained.v1',dict(execution_id=execution,capture_sha256=ref['sha256']),publish)


