"""Fixed stage-claim hook successor, reusing original preparation protocol.

No Runtime adoption or SDK dispatch is performed here. The independently
installed claim release binds this executed code to the existing singleton root.
"""
import copy
import json
import math
import time
from pathlib import Path
from weakref import WeakKeyDictionary

from .contracts import canonical_json, digest, require
from .runtime import Runtime, LIMITS, CapacityExceeded
from .source_phase import source_map
from . import finite_stage_preparation_v1 as base
from . import finite_stage_allocation_v1 as contract
from .control_allocation_v3 import _publication
from .deployment_control_v1 import DeploymentControl, BINDING as CONTROL_BINDING, CAPABILITY, WORKER
from .modal_deployment_effects import ModalDeploymentEffects
from .scientific_worker_claim_v1 import ScientificWorkerClaim, CLAIM as SCIENCE_CLAIM
from .scientific_execution_admission_v1 import ADMISSION
from . import remote_intervention_records as records
from .remote_evaluation_followup_v1 import PREPARED as EVALUATION_PREPARED
from .investigation_modes_v1 import _state, _get, _check_scope

RELEASE = 'finite.stage.claim.release.v1'
INSTALL = 'finite.stage.claim.release.installed.v1'
PROOF = 'finite.stage.claim.proof.v1:'
CONTROL_CLAIM = 'deployment.control.claimed.v1'
CLAIMS = {CONTROL_CLAIM, 'attempt.claimed'}
_INSTALLING = WeakKeyDictionary()


def sources():
    return {**base.sources(), **source_map(Path(__file__).parent,
        ('finite_stage_claim_v1.py','scientific_worker_claim_v1.py',
         'scientific_execution_admission_v1.py','investigation_modes_v1.py',
         'remote_intervention_records.py','remote_evaluation_followup_v1.py','modal_deployment_effects.py'))}


def register(runtime, *, control=None, science=None):
    return base.register(runtime,control=control,science=science)


def _release(runtime,c,p):
    value=runtime._meta(c,RELEASE)
    require(type(value) is dict and set(value)=={'schema','root_sha256','source_sha256','command_id'},
            'Installed exact claim protocol required')
    require(value['schema']=='finite-stage-claim-release/1' and value['root_sha256']==digest(p)
            and value['source_sha256']==sources(),'Claim protocol source/root changed')
    _publication(c,INSTALL,dict(root_sha256=digest(p)),value['command_id'],value)
    return value


def install(runtime, *, expected_head, command_id):
    require(type(runtime) is Runtime,'Exact Runtime required')
    with runtime._read() as c:
        p=base._policy(runtime,c);require(p is not None,'Preparation root required')
    def action(c):
        require(_INSTALLING.get(runtime) is c,'Claim hooks must participate on same connection')
        require(runtime._meta(c,RELEASE) is None,'No claim release overwrite/adoption')
        current=base._policy(runtime,c);require(current==p,'Root changed')
        for stage in p['root']['stages']:base._release(runtime,c,stage)
        value=dict(schema='finite-stage-claim-release/1',root_sha256=digest(p),
                   source_sha256=sources(),command_id=command_id)
        c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE,canonical_json(value).decode()))
        return value
    return runtime._mutate(INSTALL,dict(root_sha256=digest(p)),action,
                           expected_head=expected_head,command_id=command_id)


def _proof_rows(c):
    rows=c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? LIMIT 65',(len(PROOF),PROOF)).fetchall()
    require(len(rows)<=64,'Finite claim proof bound')
    return {r['key']:r['value'] for r in rows}


def _meta_rows(c):
    rows=c.execute('SELECT key,value FROM meta ORDER BY key LIMIT 4097').fetchall()
    require(len(rows)<=4096,'Bounded claim metadata snapshot')
    return {r['key']:r['value'] for r in rows}


def _entry(runtime,c,p,eid):
    values=base._bindings(runtime,c,p)
    found=[(sid,v) for sid,v in values.items() if v['binding']['execution_id']==eid]
    require(len(found)==1,'One consumed stage member required')
    sid,value=found[0]
    stage=next(s for s in p['root']['stages'] if s['id']==sid)
    return stage,value


def _budget(runtime,c,p):
    require(not runtime._meta(c,'paused') and runtime._budget(c)['available_nano_usd']>=0,
            'Original pause/global budget gate')
    values=base._bindings(runtime,c,p);ledger=runtime._ledger(c)
    require(sum(ledger[v['binding']['execution_id']]['effective_hold'] for v in values.values())
            <=p['root']['max_total_reservation_nano_usd'],'Aggregate stage exposure exceeds root')


def _capacity(c,resource,*,after):
    limit=1 if resource=='deployment_control' else LIMITS[resource]
    count=c.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')",(resource,)).fetchone()[0]
    if count>(limit if after else limit-1):raise CapacityExceeded('Original capacity including unknown work')


def _payload(kind,payload):
    keys={'execution_id','lease_seconds'} | ({'worker_id'} if kind=='attempt.claimed' else set())
    require(type(payload) is dict and set(payload)==keys,'Closed original claim request')
    lease=payload['lease_seconds']
    require(type(lease) in (int,float) and math.isfinite(lease) and 0<lease<=86400,'Bounded finite lease')
    if kind=='attempt.claimed':
        require(type(payload['worker_id']) is str and 0<len(payload['worker_id'].strip())<=256,'Bounded worker identity')


def before(runtime,c,*,kind,payload,command_id):
    previous=base.before(runtime,c,kind=kind,payload=payload,command_id=command_id)
    _INSTALLING[runtime]=c if kind==INSTALL else None
    if previous is None or previous.get('install'):return previous
    p=previous['policy'];cap=runtime._meta(c,RELEASE)
    if cap is not None:_release(runtime,c,p)
    previous['claim_release']=cap;previous['claim_proofs']=_proof_rows(c)
    if kind==INSTALL:
        require(cap is None and payload==dict(root_sha256=digest(p)),'Exact fresh claim release installation')
        previous['claim_install']=True
        return previous
    if kind not in CLAIMS:return previous
    cap=_release(runtime,c,p);_payload(kind,payload)
    require(type(command_id) is str and bool(command_id.strip()),'Explicit claim command required')
    eid=payload['execution_id'];stage,entry=_entry(runtime,c,p,eid)
    require((kind==CONTROL_CLAIM)==(stage['kind']=='phase_a'),'Claim producer/resource mismatch')
    existing=c.execute('SELECT request_hash FROM commands WHERE id=?',(command_id,)).fetchone()
    if existing is not None:
        require(existing[0]==digest(dict(kind=kind,payload=payload)),'Claim ID reused differently')
        proof=require_historical(runtime,c,eid)
        require(proof['command_id']==command_id,'Replay is not new permission')
        previous['claim_replay']=True
        return previous
    producer=base._release(runtime,c,stage)
    b=entry['binding'];origin=None if stage['kind']=='phase_a' else entry['publication']['result'][
        'compilation_id' if stage['kind']=='training' else 'followup_id']
    current=contract.prepared(producer,c,execution_id=eid,origin_id=origin)
    require(all(current[k]==b[k] for k in current if k!='provenance_sha256'), 'Original stage identity changed')
    require(runtime._meta(c,PROOF+b['attempt_id']) is None,'Claim already consumed')
    run=runtime._row(c,'executions',eid);_budget(runtime,c,p);_capacity(c,run['resource'],after=False)
    if type(producer) is DeploymentControl:
        control_binding=runtime._meta(c,CONTROL_BINDING+eid)
        control_cap,release=producer._admitted(c,b['release_id'],b['release_sha256'])
        producer._target_free(c,control_binding,eid)
        original=dict(control_binding=control_binding,capability_sha256=digest(control_cap),
                      expires_at=release['declaration']['expires_at'])
    else:
        original=producer._bound(c,stage['kind'],origin,eid,command_id)
        require(runtime._meta(c,SCIENCE_CLAIM+eid) is None,'Original science claim already exists')
    previous['claim']=dict(stage=stage,entry=entry,origin=origin,original=original,
        release_sha256=digest(cap),checked_at=time.time())
    previous['claim_meta']=_meta_rows(c)
    return previous


def _current_claim(runtime,c,previous):
    claim=previous['claim'];b=claim['entry']['binding'];eid=b['execution_id']
    p=previous['policy'];stage=claim['stage'];producer=base._release(runtime,c,stage)
    run=runtime._row(c,'executions',eid);a=runtime._row(c,'attempts',b['attempt_id'])
    lease=previous['payload']['lease_seconds'];expiry=a['lease_expires_at'];now=time.time()
    require(type(expiry) in (int,float) and math.isfinite(expiry) and now<expiry<=now+lease,
            'Exact fresh bounded expiry required')
    worker=WORKER if stage['kind']=='phase_a' else previous['payload']['worker_id']
    require(a['worker_id']==worker and run['status']==a['status']=='dispatching'
            and not a['settled'] and not run['needs_reconciliation'] and run['accepted_result_id'] is None
            and run['settled_spend_nano_usd'] is None and run['replication_of'] is None
            and run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']==b['reservation_nano_usd'],
            'Exact current claimed identity/hold required')
    if type(producer) is DeploymentControl:
        cap,release=producer._admitted(c,b['release_id'],b['release_sha256'])
        require(digest(cap)==claim['original']['capability_sha256'] and expiry<=release['declaration']['expires_at'],
                'Current control cap/expiry changed')
        producer._target_free(c,claim['original']['control_binding'],eid)
    else:
        require(runtime._meta(c,SCIENCE_CLAIM+eid)==claim['original'],'Genuine scientific producer sidecar required')
        gate=runtime._meta(c,ADMISSION+eid)['gate'];mode=_state(c,gate['branch_id'])
        require(mode['mode']=='Execution' and mode['plan_digest']==gate['plan_digest']
                and mode['version']==claim['original']['mode_version'],'Scientific mode changed during claim')
        _check_scope(c,run,dict(branch_id=gate['branch_id'],plan_digest=gate['plan_digest'],execution_id=eid))
    _budget(runtime,c,p);_capacity(c,run['resource'],after=True)
    return run,a


def after(runtime,c,previous):
    if previous is None or previous.get('install'):
        if previous is not None:
            require(runtime._meta(c,RELEASE) is None and not _proof_rows(c),
                    'Root installation cannot adopt a claim release or proofs')
        return base.after(runtime,c,previous)
    require(runtime._meta(c,RELEASE)==previous['claim_release'] or previous.get('claim_install'),
            'Claim release is immutable')
    require(_proof_rows(c)==previous['claim_proofs'],'Stage claim proofs changed outside finalizer')
    if 'claim' not in previous:
        require(not previous.get('claim_replay'),'Replay cannot execute an action')
        base.after(runtime,c,previous)
        if previous.get('claim_install'):
            expected=dict(schema='finite-stage-claim-release/1',root_sha256=digest(previous['policy']),
                source_sha256=sources(),command_id=previous['command_id'])
            require(runtime._meta(c,RELEASE)==expected,'Exact claim release required')
            for stage in previous['policy']['root']['stages']:base._release(runtime,c,stage)
        return
    require(runtime._meta(c,base.POLICY)==previous['policy'] and runtime._head(c)==previous['head']
            and base._bindings(runtime,c,previous['policy'])==previous['stored'],'Root/publication changed')
    run,a=_current_claim(runtime,c,previous)
    expected=copy.deepcopy(previous['state'])
    expected['executions'][run['id']]['status']='dispatching'
    expected['attempts'][a['id']].update(status='dispatching',worker_id=a['worker_id'],lease_expires_at=a['lease_expires_at'])
    require(contract.before(runtime,c)==expected,'Only exact original claim row delta permitted')
    metadata=dict(previous['claim_meta'])
    if previous['claim']['stage']['kind']!='phase_a':
        metadata[SCIENCE_CLAIM+run['id']]=canonical_json(previous['claim']['original']).decode()
    require(_meta_rows(c)==metadata,'Claim cannot change unrelated metadata, authority or capabilities')


def finalize(runtime,c,previous,*,result):
    if previous is None or previous.get('install'):return base.finalize(runtime,c,previous,result=result)
    if 'claim' not in previous:
        base.finalize(runtime,c,previous,result=result)
        if previous.get('claim_install'):_release(runtime,c,previous['policy']);_INSTALLING[runtime]=None
        return
    run,a=_current_claim(runtime,c,previous);claim=previous['claim'];b=claim['entry']['binding']
    body={k:v for k,v in result.items() if k!='head'}
    if claim['stage']['kind']=='phase_a':
        expected=dict(**claim['original']['control_binding'],status='dispatching',lease_expires_at=a['lease_expires_at'],
            dispatch_authorized=True,command_replayed=False)
    else:
        spec=json.loads(c.execute('SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0])
        expected=dict(execution_id=run['id'],attempt_id=a['id'],spec_id=run['spec_id'],status='dispatching',
            lease_expires_at=a['lease_expires_at'],spec=spec,dispatch_authorized=True,command_replayed=False)
    require(body==expected and result['head']==runtime._head(c),'Exact original claim response required')
    _publication(c,previous['kind'],previous['payload'],previous['command_id'],body)
    event=c.execute('SELECT previous_hash,created_at FROM events WHERE hash=?',(result['head'],)).fetchone()
    require(event[0]==previous['head'] and a['lease_expires_at']<=event[1]+previous['payload']['lease_seconds'],
            'Original claim predecessor/lease publication')
    proof=dict(schema='finite-stage-claim/1',root_sha256=digest(previous['policy']),
        claim_release_sha256=claim['release_sha256'],entry=claim['entry'],original=claim['original'],
        kind=previous['kind'],payload=previous['payload'],command_id=previous['command_id'],
        expected_head=previous['head'],result=body,
        execution_identity={k:run[k] for k in ('id','spec_id','resource','original_reservation_nano_usd',
            'investigator_id','replication_of','created_at')},
        attempt_identity={k:a[k] for k in ('id','execution_id','ordinal','reservation_nano_usd','created_at')})
    c.execute('INSERT INTO meta VALUES(?,?)',(PROOF+a['id'],canonical_json(proof).decode()))
    require_historical(runtime,c,run['id'])


def require_historical(runtime,c,execution_id):
    """Original immutable grant proof, never current send or recovery authority."""
    p=base._policy(runtime,c);require(p is not None,'Stage root required')
    cap=_release(runtime,c,p);stage,entry=_entry(runtime,c,p,execution_id);b=entry['binding']
    proof=runtime._meta(c,PROOF+b['attempt_id'])
    require(type(proof) is dict and set(proof)=={'schema','root_sha256','claim_release_sha256','entry',
        'original','kind','payload','command_id','expected_head','result','execution_identity','attempt_identity'}
        and proof['schema']=='finite-stage-claim/1' and proof['root_sha256']==digest(p)
        and proof['claim_release_sha256']==digest(cap) and proof['entry']==entry,'Retained exact stage claim required')
    _payload(proof['kind'],proof['payload']);require(proof['kind'] in CLAIMS,'Original claim kind')
    require(proof['payload']['execution_id']==execution_id,'Claim execution changed')
    _publication(c,proof['kind'],proof['payload'],proof['command_id'],proof['result'])
    response=json.loads(c.execute('SELECT response FROM commands WHERE id=?',(proof['command_id'],)).fetchone()[0])
    event=c.execute('SELECT previous_hash,created_at FROM events WHERE hash=?',(response['head'],)).fetchone()
    run=runtime._row(c,'executions',execution_id);a=runtime._row(c,'attempts',b['attempt_id'])
    require(proof['execution_identity']=={k:run[k] for k in ('id','spec_id','resource','original_reservation_nano_usd',
        'investigator_id','replication_of','created_at')} and proof['attempt_identity']=={
        k:a[k] for k in ('id','execution_id','ordinal','reservation_nano_usd','created_at')},
        'Retained original row identity changed')
    require(event[0]==proof['expected_head'] and a['lease_expires_at']==proof['result']['lease_expires_at']
            and type(a['lease_expires_at']) in (int,float) and math.isfinite(a['lease_expires_at'])
            and a['lease_expires_at']<=event[1]+proof['payload']['lease_seconds']
            and run['spec_id']==b['spec_id'] and run['original_reservation_nano_usd']==a['reservation_nano_usd']==b['reservation_nano_usd']
            and a['execution_id']==execution_id and a['ordinal']==1
            and c.execute('SELECT COUNT(*) FROM attempts WHERE execution_id=?',(execution_id,)).fetchone()[0]==1,
            'Historical original identity/lease changed')
    require(run['replication_of'] is None and run['resource']==('deployment_control' if stage['kind']=='phase_a' else 'cpu'),
            'Historical resource/replication changed')
    if stage['kind']=='phase_a':
        release=runtime._meta(c,'modal.deployment.release.v1:'+b['release_id'])
        require(digest(release)==b['release_sha256'] and release['declaration']['expires_at']==proof['original']['expires_at']
                and a['lease_expires_at']<=proof['original']['expires_at'],'Retained control release changed')
        spec=ModalDeploymentEffects._spec(release['declaration'])
        require(run['spec_id']=='spec_'+digest(spec) and c.execute('SELECT body FROM specifications WHERE id=?',
            (run['spec_id'],)).fetchone()[0]==canonical_json(spec).decode(),'Retained control spec differs from release')
        require(proof['kind']==CONTROL_CLAIM and a['worker_id']==WORKER
            and run['investigator_id'] is None
            and runtime._meta(c,CONTROL_BINDING+execution_id)==proof['original']['control_binding']
            and digest(runtime._meta(c,CAPABILITY+b['release_id']))==proof['original']['capability_sha256'],
            'Retained original control commitment changed')
        expected=dict(**proof['original']['control_binding'],status='dispatching',lease_expires_at=a['lease_expires_at'],
            dispatch_authorized=True,command_replayed=False)
    else:
        require(digest(runtime._meta(c,'scientific.worker.release.v1:'+b['release_id']))==b['release_sha256'],
                'Retained scientific release changed')
        require(proof['kind']=='attempt.claimed' and a['worker_id']==proof['payload']['worker_id']
                and runtime._meta(c,SCIENCE_CLAIM+execution_id)==proof['original'], 'Retained scientific claim changed')
        admitted=runtime._meta(c,ADMISSION+execution_id)
        pointer=runtime._meta(c,(records.PREPARED if stage['kind']=='training' else EVALUATION_PREPARED)+proof['original']['origin_id'])
        require(digest(admitted)==proof['original']['admission_sha256'] and digest(pointer)==proof['original']['pointer_sha256'],
                'Original scientific admission/pointer changed')
        spec=json.loads(c.execute('SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0])
        require(proof['result']['spec']==spec and run['spec_id']=='spec_'+digest(spec), 'Historical scientific spec changed')
        expected=dict(execution_id=run['id'],attempt_id=a['id'],spec_id=run['spec_id'],status='dispatching',
            lease_expires_at=a['lease_expires_at'],spec=spec,dispatch_authorized=True,command_replayed=False)
    require(proof['result']==expected,'Historical full original result shape changed')
    return {**proof,'historical_validation_only':True,'dispatch_authorized':False}


def require_fresh(runtime,c,execution_id):
    """Pre-send current gate; caller still needs an explicit one-shot send consumer."""
    proof=require_historical(runtime,c,execution_id);p=base._policy(runtime,c)
    stage,entry=_entry(runtime,c,p,execution_id);producer=base._release(runtime,c,stage)
    run=runtime._row(c,'executions',execution_id);a=runtime._row(c,'attempts',entry['binding']['attempt_id'])
    require(run['status']==a['status']=='dispatching' and not a['settled'] and not run['needs_reconciliation']
            and run['accepted_result_id'] is None and run['settled_spend_nano_usd'] is None
            and run['reservation_nano_usd']==run['original_reservation_nano_usd']
            and time.time()<a['lease_expires_at']
            and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,
            'Unobserved current leased first claim required')
    if type(producer) is DeploymentControl:
        cap,release=producer._admitted(c,stage['release_id'],stage['release_sha256'])
        require(digest(cap)==proof['original']['capability_sha256']
                and time.time()<release['declaration']['expires_at'], 'Current control capability/expiry')
        producer._target_free(c,proof['original']['control_binding'],execution_id)
    else:
        gate=runtime._meta(c,ADMISSION+execution_id)['gate'];mode=_state(c,gate['branch_id'])
        binding=dict(branch_id=gate['branch_id'],plan_digest=gate['plan_digest'],execution_id=execution_id)
        require(mode['mode']=='Execution' and mode['plan_digest']==gate['plan_digest']
                and _get(c,'binding:'+execution_id)==binding,'Current accepted scientific mode/plan')
        _check_scope(c,run,binding)
    _budget(runtime,c,p);_capacity(c,run['resource'],after=True)
    return {**proof,'fresh_send_checks_passed':True,'dispatch_authorized':False}
