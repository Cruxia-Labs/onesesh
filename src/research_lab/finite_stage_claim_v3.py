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
from . import finite_stage_preparation_v3 as base
from . import finite_stage_allocation_v3 as contract
from .control_allocation_v3 import _publication
from .deployment_control_v1 import DeploymentControl, BINDING as CONTROL_BINDING, CAPABILITY, WORKER
from .modal_deployment_effects import ModalDeploymentEffects
from .scientific_worker_claim_v1 import ScientificWorkerClaim, CLAIM as SCIENCE_CLAIM
from .scientific_execution_admission_v1 import ADMISSION
from . import remote_intervention_records as records
from .remote_evaluation_followup_v1 import PREPARED as EVALUATION_PREPARED
from .investigation_modes_v1 import _state, _get, _check_scope

RELEASE = 'finite.stage.claim.release.v4'
INSTALL = 'finite.stage.claim.release.installed.v4'
PROOF = 'finite.stage.claim.proof.v4:'
CONTROL_CLAIM = 'deployment.control.claimed.v1'
GENERATION_CLAIM = 'fixed.role.generation.claimed.v1'
GENERATION_WORKER = 'fixed-role-configured-generation-v1'
CLAIMS = {CONTROL_CLAIM, GENERATION_CLAIM, 'attempt.claimed'}
_INSTALLING = WeakKeyDictionary()


def sources():
    return {**base.sources(), **source_map(Path(__file__).parent,
        ('finite_stage_claim_v3.py','scientific_worker_claim_v1.py',
         'scientific_execution_admission_v1.py','investigation_modes_v1.py',
         'remote_intervention_records.py','remote_evaluation_followup_v1.py','modal_deployment_effects.py'))}


def register(runtime, *, control=None, science=None, assembly=None, bootstrap=None, generation=None):
    return base.register(runtime,control=control,science=science,assembly=assembly,bootstrap=bootstrap,generation=generation)


def _release(runtime,c,p):
    value=runtime._meta(c,RELEASE)
    require(type(value) is dict and set(value)=={'schema','root_sha256','source_sha256','command_id'},
            'Installed exact claim protocol required')
    require(value['schema']=='finite-stage-claim-release/4' and value['root_sha256']==digest(p)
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
        for stage in p['root']['stages']:
            if 'group_id' not in stage:base._release(runtime,c,stage)
        value=dict(schema='finite-stage-claim-release/4',root_sha256=digest(p),
                   source_sha256=sources(),command_id=command_id)
        c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE,canonical_json(value).decode()))
        return value
    return runtime._mutate(INSTALL,dict(root_sha256=digest(p)),action,
                           expected_head=expected_head,command_id=command_id)


def _proof_rows(c):
    rows=c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? LIMIT 129',(len(PROOF),PROOF)).fetchall()
    require(len(rows)<=128,'Finite scientific plus director claim proof bound')
    return {r['key']:r['value'] for r in rows}


def _meta_rows(c):
    rows=c.execute('SELECT key,value FROM meta ORDER BY key LIMIT 4097').fetchall()
    require(len(rows)<=4096,'Bounded claim metadata snapshot')
    return {r['key']:r['value'] for r in rows}


def _entry(runtime,c,p,eid):
    values=base._bindings(runtime,c,p)
    found=[(sid,v) for sid,v in values.items() if v['binding']['execution_id']==eid]
    if not found:
        from .finite_director_continuation_v1 import entry
        return entry(runtime,c,p,eid)
    require(len(found)==1,'One consumed stage member required')
    sid,value=found[0]
    stage=next(s for s in p['root']['stages'] if s['id']==sid)
    from .finite_stage_activation_v2 import resolve
    stage,_=resolve(runtime,c,p['root'],stage)
    return stage,value


def _budget(runtime,c,p):
    require(not runtime._meta(c,'paused') and runtime._budget(c)['available_nano_usd']>=0,
            'Original pause/global budget gate')
    values=base._bindings(runtime,c,p);ledger=runtime._ledger(c)
    from .finite_director_continuation_v1 import bindings
    directors=bindings(runtime,c,p)
    require(sum(ledger[v['binding']['execution_id']]['effective_hold'] for v in values.values())
            +sum(ledger[eid]['effective_hold'] for eid in directors)
            <=p['root']['max_total_reservation_nano_usd'],'Aggregate stage exposure exceeds root')


def _capacity(c,resource,*,after):
    limit=1 if resource=='deployment_control' else LIMITS[resource]
    count=c.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')",(resource,)).fetchone()[0]
    if count>(limit if after else limit-1):raise CapacityExceeded('Original capacity including unknown work')


def _payload(kind,payload):
    keys={'execution_id','lease_seconds'} | ({'worker_id'} if kind=='attempt.claimed' else set())
    if type(payload) is dict:
        extras=set(payload)&{'provider_binding','deployment_binding'}
        require(len(extras)<=1 and (not extras or kind=='attempt.claimed'),'One typed original claim binding only')
        keys|=extras
    require(type(payload) is dict and set(payload)==keys,'Closed original claim request')
    lease=payload['lease_seconds']
    require(type(lease) in (int,float) and math.isfinite(lease) and 0<lease<=86400,'Bounded finite lease')
    if kind==GENERATION_CLAIM:
        require(type(lease) is int and 1<=lease<=360,'Exact configured generation lease ceiling')
    if kind=='attempt.claimed':
        require(type(payload['worker_id']) is str and 0<len(payload['worker_id'].strip())<=256,'Bounded worker identity')


def _provider_proofs(assembly,c,original,*,fresh):
    """Read-only revalidation of the exact original guarded-claim sidecars."""
    from .onesesh_assembly_v1 import DISPATCH as ROLE
    from .onesesh_composition_v2 import DISPATCH as V2
    from .onesesh_composition_v3 import DISPATCH as V3,ADMISSION as WA,INTENT as WI
    from .human_initial_input_v1 import HumanInitialInput,BINDING as INITIAL
    from .human_initial_delivery_v1 import HumanInitialDelivery
    from .onesesh_provider_v1 import OneSeshProvider
    r=assembly._graph.runtime;b=original['binding'];eid=b['execution_id']
    assembly._validated(c)
    release=assembly._conversation._validated(c)
    OneSeshProvider(assembly._graph.provider,release_id=release['provider_release_id'],
        release_sha256=release['provider_release_sha256'])._guard(c,b)
    item=assembly._conversation._owner(c,b['session_id'],release)
    initial=r._meta(c,INITIAL+item)
    if b['request_session_version']==1:
        require(initial==original['initial_binding'],'Original queued-validated initial binding changed')
    else:
        HumanInitialDelivery(assembly._graph.investigators).validate_ack(c,item)
    role=assembly._purpose(b['session_id'])
    values={
        ROLE+eid:dict(configuration_sha256=assembly._configuration_sha256,purpose=role,session_id=b['session_id'],
                      execution_id=eid,attempt_id=b['attempt_id']),
        V2+eid:dict(schema_version=2,execution_id=eid,attempt_id=b['attempt_id'],request_sha256=b['request_sha256'],
            initial_item_id=item,initial_binding_sha256=digest(initial),composition_release_id=release['release_id'],
            composition_release_sha256=digest(release),graph_binding_sha256=release['graph_binding_sha256'],
            provider_release_id=release['provider_release_id'],provider_release_sha256=release['provider_release_sha256'],
            initial_release_id=release['initial_release_id'],initial_release_sha256=release['initial_release_sha256'])}
    if role=='worker':
        admission=r._meta(c,WA+eid);require(type(admission) is dict,'Original worker admission required')
        intent=r._meta(c,WI+admission['intent_id'])
        require(type(intent) is dict and digest(intent)==admission['intent_sha256']
                and intent['release_sha256']==assembly._worker._release_sha256
                and admission['execution_id']==eid and admission['attempt_id']==b['attempt_id'],
                'Original worker intent changed')
        state,_=assembly._graph.investigators._load(c,b['session_id'])
        mode=_state(c,intent['branch_id'])
        expected=dict(branch_id=intent['branch_id'],plan_digest=intent['plan_digest'],execution_id=eid)
        require(state['branch_id']==intent['branch_id'] and b['session_id']==intent['session_id']
                and mode['mode']=='Execution' and mode['plan_digest']==intent['plan_digest']
                and _get(c,'binding:'+eid)==expected,'Original worker claim scope changed')
        _check_scope(c,r._row(c,'executions',eid),expected)
        plan=_get(c,'plan:'+intent['plan_digest'])
        if plan is not None and plan.get('schema_version')==2:
            spec=json.loads(c.execute('SELECT body FROM specifications WHERE id=?',
                (r._row(c,'executions',eid)['spec_id'],)).fetchone()[0])
            assembly._worker._validate_adaptive(c,plan,state,spec,intent)
        values[V3+eid]=dict(admission=admission,release_id=assembly._worker._release_id,
            release_sha256=assembly._worker._release_sha256,execution_id=eid,attempt_id=b['attempt_id'],mode_version=mode['version'])
    else:
        require(r._meta(c,WA+eid) is None and _get(c,'binding:'+eid) is None,'Discussion is not plan-bound worker work')
    require(all(r._meta(c,k)==v for k,v in values.items()),'Original guarded owner/role/mode claim provenance required')
    return values


def _historical_provider_proofs(runtime,c,stage,entry,original):
    """Closed retained owner proofs; no queued request or current mode checks."""
    from .onesesh_assembly_v1 import DISPATCH as ROLE,CONFIGURATION,PURPOSE
    from .onesesh_composition_v2 import DISPATCH as V2,RELEASE as R2
    from .onesesh_composition_v3 import DISPATCH as V3,RELEASE as R3,ADMISSION as WA,INTENT as WI
    from .human_initial_input_v1 import OWNER,INTENT,BINDING as INITIAL,OCCURRENCE,RELEASE as IR
    from .onesesh_provider_v1 import RELEASE as PR
    from .finite_provider_submission_v2 import PREFIX
    require(type(original) is dict and set(original)=={
        'binding','submission_sha256','scope','initial_binding','provenance'},
        'Historical provider original shape changed')
    b=original['binding'];scope=stage['scope'];eid=entry['execution_id'];aid=entry['attempt_id']
    require(type(b) is dict and set(b)=={'schema_version','preparation_payload','session_id',
        'request_session_version','policy_id','policy_sha256','request_sha256','execution_id',
        'attempt_id','bound_session_version'} and original['scope']==scope
        and b['execution_id']==eid and b['attempt_id']==aid and b['session_id']==scope['session_id']
        and b['policy_id']==stage['release_id'] and b['policy_sha256']==stage['release_sha256'],
        'Historical provider original scope/binding changed')
    required={ROLE+eid,V2+eid} | ({V3+eid} if scope['purpose']=='worker' else set())
    values=original['provenance']
    require(type(values) is dict and set(values)==required
            and all(runtime._meta(c,key)==value for key,value in values.items()),
            'Historical provider complete owner provenance required')
    config=runtime._meta(c,CONFIGURATION+scope['assembly_sha256'])
    require(type(config) is dict and digest(config)==scope['assembly_sha256']
            and config['human_session_id']==scope['human_session_id']
            and (b['session_id']==config['discussion_session_id'] if scope['purpose']=='discussion'
                 else b['session_id'] in config['worker_session_ids'])
            and runtime._meta(c,PURPOSE+b['session_id'])==dict(session_id=b['session_id'],
                human_session_id=scope['human_session_id'],purpose=scope['purpose'])
            and values[ROLE+eid]==dict(configuration_sha256=scope['assembly_sha256'],purpose=scope['purpose'],
                session_id=b['session_id'],execution_id=eid,attempt_id=aid),
            'Historical provider assembly/session purpose changed')
    release=runtime._meta(c,R2+config['conversation_release']['release_id'])
    require(type(release) is dict and digest(release)==config['conversation_release']['release_sha256'],
            'Historical provider conversation release changed')
    require(digest(runtime._meta(c,PR+release['provider_release_id']))==release['provider_release_sha256']
            and digest(runtime._meta(c,IR+release['initial_release_id']))==release['initial_release_sha256'],
            'Historical provider owner releases changed')
    item=runtime._meta(c,OWNER+b['session_id'])
    require(type(item) is str,'Historical provider initial owner missing')
    intent=runtime._meta(c,INTENT+item);initial=runtime._meta(c,INITIAL+item)
    occurrence=runtime._meta(c,OCCURRENCE+item)
    require(type(intent) is dict and type(initial) is dict and type(occurrence) is dict
            and intent['destination_id']==b['session_id'] and intent['source']['session_id']==scope['human_session_id']
            and intent['source']['branch_id']==stage['branch_id']
            and intent['release_id']==release['initial_release_id']
            and intent['release_sha256']==release['initial_release_sha256']
            and occurrence['intent_sha256']==digest(intent) and occurrence['source']==intent['source']
            and occurrence['destination_id']==b['session_id'] and initial==original['initial_binding']
            and initial['occurrence_sha256']==digest(occurrence) and initial['destination_id']==b['session_id']
            and initial['item_id']==item and initial['destination_version']==1,
            'Historical provider initial ownership/binding changed')
    if b['request_session_version']==1:
        require(initial['execution_id']==eid and initial['attempt_id']==aid
                and initial['request_sha256']==b['request_sha256'], 'Historical provider first request changed')
    require(values[V2+eid]==dict(schema_version=2,execution_id=eid,attempt_id=aid,
        request_sha256=b['request_sha256'],initial_item_id=item,initial_binding_sha256=digest(initial),
        composition_release_id=release['release_id'],composition_release_sha256=digest(release),
        graph_binding_sha256=release['graph_binding_sha256'],provider_release_id=release['provider_release_id'],
        provider_release_sha256=release['provider_release_sha256'],initial_release_id=release['initial_release_id'],
        initial_release_sha256=release['initial_release_sha256']), 'Historical provider V2 owner proof changed')
    submission=runtime._meta(c,PREFIX+eid)
    require(type(submission) is dict and digest(submission)==original['submission_sha256']==entry['provenance_sha256']
            and submission['scope']==scope and submission['branch_id']==stage['branch_id']
            and submission['execution_id']==eid and submission['attempt_id']==aid
            and submission['request_sha256']==b['request_sha256']
            and submission['request_session_version']==b['request_session_version'],
            'Historical provider scoped submission changed')
    if scope['purpose']=='worker':
        worker=values[V3+eid];admission=runtime._meta(c,WA+eid)
        require(type(worker) is dict and set(worker)=={'admission','release_id','release_sha256',
            'execution_id','attempt_id','mode_version'} and type(admission) is dict
            and set(admission)=={'intent_id','intent_sha256','execution_id','attempt_id'}
            and worker['admission']==admission and worker['execution_id']==admission['execution_id']==eid
            and worker['attempt_id']==admission['attempt_id']==aid
            and type(worker['mode_version']) is int and worker['mode_version']>0
            and dict(release_id=worker['release_id'],release_sha256=worker['release_sha256'])==config['worker_release'],
            'Historical provider V3 admission changed')
        worker_release=runtime._meta(c,R3+worker['release_id'])
        require(type(worker_release) is dict and digest(worker_release)==worker['release_sha256']
                and worker_release['base_release_id']==release['release_id']
                and worker_release['base_release_sha256']==digest(release),
                'Historical provider worker release changed')
        intent=runtime._meta(c,WI+admission['intent_id'])
        require(type(intent) is dict and digest(intent)==admission['intent_sha256']
                and intent==submission['worker_intent'] and intent['session_id']==b['session_id']
                and intent['branch_id']==stage['branch_id'] and intent['release_sha256']==worker['release_sha256']
                and _get(c,'binding:'+eid)==dict(branch_id=stage['branch_id'],plan_digest=intent['plan_digest'],execution_id=eid),
                'Historical provider worker intent/plan binding changed')
    else:
        require(submission['worker_intent'] is None and runtime._meta(c,WA+eid) is None
                and runtime._meta(c,V3+eid) is None and _get(c,'binding:'+eid) is None,
                'Historical provider discussion acquired worker provenance')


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
    require((kind==CONTROL_CLAIM)==(stage['kind']=='phase_a')
            and (kind==GENERATION_CLAIM)==(stage['kind']=='configured_generation'),
            'Claim producer/resource mismatch')
    existing=c.execute('SELECT request_hash FROM commands WHERE id=?',(command_id,)).fetchone()
    if existing is not None:
        require(existing[0]==digest(dict(kind=kind,payload=payload)),'Claim ID reused differently')
        proof=require_historical(runtime,c,eid)
        require(proof['command_id']==command_id,'Replay is not new permission')
        previous['claim_replay']=True
        return previous
    from . import finite_director_continuation_v1 as director
    producer=director.composition(runtime,stage) if stage['kind']=='director_continuation' else base._release(runtime,c,stage)
    b=entry['binding'];origin=entry['publication']['result'][
        'compilation_id' if stage['kind']=='training' else 'followup_id'] if stage['kind'] in ('training','evaluation') else None
    current=b if stage['kind']=='director_continuation' else contract.prepared(producer,c,execution_id=eid,origin_id=origin)
    require(all(current[k]==b[k] for k in current if k!='provenance_sha256'), 'Original stage identity changed')
    require(runtime._meta(c,PROOF+b['attempt_id']) is None,'Claim already consumed')
    run=runtime._row(c,'executions',eid);_budget(runtime,c,p);_capacity(c,run['resource'],after=False)
    if stage['kind']=='director_continuation':
        from .provider_execution import _grant_binding
        original,policy=director.queued(runtime,c,p,stage,entry)
        require(kind=='attempt.claimed' and canonical_json(payload)==canonical_json(dict(execution_id=eid,
            lease_seconds=policy['timeout_seconds'],worker_id='provider-executor-v1',
            provider_binding=_grant_binding(original['binding'])))
            and command_id=='provider-dispatch:'+b['attempt_id'],'Exact original director provider claim required')
    elif stage['kind']=='configured_generation':
        original=producer.queued_claim(c,eid)
    elif type(producer) is DeploymentControl:
        control_binding=runtime._meta(c,CONTROL_BINDING+eid)
        control_cap,release=producer._admitted(c,b['release_id'],b['release_sha256'])
        producer._target_free(c,control_binding,eid)
        original=dict(control_binding=control_binding,capability_sha256=digest(control_cap),
                      expires_at=release['declaration']['expires_at'])
    elif stage['kind']=='provider_turn':
        from .provider_execution import EXECUTION_PREFIX, _grant_binding
        binding=runtime._meta(c,EXECUTION_PREFIX+eid)
        require(type(binding) is dict and payload.get('provider_binding')==_grant_binding(binding)
                and payload['worker_id']=='provider-executor-v1','Exact original provider claim required')
        policy,_=producer._graph.provider._bound(c,binding,queued=True)
        require(payload['lease_seconds']==policy['timeout_seconds']
                and command_id=='provider-dispatch:'+binding['attempt_id'],'Exact original provider lease/command')
        from .human_initial_input_v1 import HumanInitialInput,BINDING as INITIAL
        from .human_initial_delivery_v1 import HumanInitialDelivery
        release=producer._conversation._validated(c)
        item=producer._conversation._owner(c,binding['session_id'],release)
        initial=runtime._meta(c,INITIAL+item)
        if binding['request_session_version']==1:
            require(initial==HumanInitialInput(producer._graph.investigators).validate_request(c,item,eid,binding['attempt_id']),
                    'Exact original initial request binding before claim')
        else:
            HumanInitialDelivery(producer._graph.investigators).validate_ack(c,item)
        original=dict(binding=binding,submission_sha256=b['provenance_sha256'],scope=stage['scope'],initial_binding=initial)
    elif stage['kind']=='bootstrap_phase_b':
        from scientific_bootstrap_admin_v1 import DEPLOY
        identifier=b['bootstrap_identifier'];record=producer._record(c,identifier)
        binding,_,_=producer._effects._bound(c,eid,state='queued')
        require(payload.get('deployment_binding')==binding and payload['worker_id']=='modal-deployment-effects-v1'
                and payload['lease_seconds']==360 and command_id=='modal-deploy-claim:'+eid
                and runtime._meta(c,DEPLOY+identifier)==dict(binding=binding,admission_sha256=digest(record)),
                'Exact consumed original bootstrap claim required')
        original=dict(binding=binding,identifier=identifier,record_sha256=digest(record),
                      scientific_execution_id=b['scientific_execution_id'])
    else:
        require('provider_binding' not in payload and 'deployment_binding' not in payload,'Wrong typed claim binding')
        original=producer._bound(c,stage['kind'],origin,eid,command_id)
        require(runtime._meta(c,SCIENCE_CLAIM+eid) is None,'Original science claim already exists')
    previous['claim']=dict(stage=stage,entry=entry,origin=origin,original=original,
        release_sha256=digest(cap),checked_at=time.time())
    previous['claim_meta']=_meta_rows(c)
    return previous


def _current_claim(runtime,c,previous):
    claim=previous['claim'];b=claim['entry']['binding'];eid=b['execution_id']
    p=previous['policy'];stage=claim['stage']
    from . import finite_director_continuation_v1 as director
    producer=director.composition(runtime,stage) if stage['kind']=='director_continuation' else base._release(runtime,c,stage)
    run=runtime._row(c,'executions',eid);a=runtime._row(c,'attempts',b['attempt_id'])
    lease=previous['payload']['lease_seconds'];expiry=a['lease_expires_at'];now=time.time()
    require(type(expiry) in (int,float) and math.isfinite(expiry) and now<expiry<=now+lease,
            'Exact fresh bounded expiry required')
    worker=(WORKER if stage['kind']=='phase_a' else GENERATION_WORKER
            if stage['kind']=='configured_generation' else previous['payload']['worker_id'])
    require(a['worker_id']==worker and run['status']==a['status']=='dispatching'
            and not a['settled'] and not run['needs_reconciliation'] and run['accepted_result_id'] is None
            and run['settled_spend_nano_usd'] is None and run['replication_of'] is None
            and run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']==b['reservation_nano_usd'],
            'Exact current claimed identity/hold required')
    if stage['kind']=='director_continuation':
        director.proofs(runtime,c,p,stage,claim['original'])
    elif stage['kind']=='configured_generation':
        require(canonical_json(producer.claimed(c,eid,fresh=True))==canonical_json(claim['original']),
                'Current configured generation claim identity changed')
    elif type(producer) is DeploymentControl:
        cap,release=producer._admitted(c,b['release_id'],b['release_sha256'])
        require(digest(cap)==claim['original']['capability_sha256'] and expiry<=release['declaration']['expires_at'],
                'Current control cap/expiry changed')
        producer._target_free(c,claim['original']['control_binding'],eid)
    elif stage['kind']=='provider_turn':
        _provider_proofs(producer,c,claim['original'],fresh=True)
    elif stage['kind']=='bootstrap_phase_b':
        record=producer._record(c,claim['original']['identifier'])
        require(digest(record)==claim['original']['record_sha256'],'Bootstrap admission changed')
        producer._science(c,record,fresh=True)
        binding,_,_=producer._effects._bound(c,eid,state='dispatching')
        require(binding==claim['original']['binding'],'Bootstrap deployment changed')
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
            expected=dict(schema='finite-stage-claim-release/4',root_sha256=digest(previous['policy']),
                source_sha256=sources(),command_id=previous['command_id'])
            require(runtime._meta(c,RELEASE)==expected,'Exact claim release required')
            for stage in previous['policy']['root']['stages']:
                if 'group_id' not in stage:base._release(runtime,c,stage)
        return
    require(runtime._meta(c,base.POLICY)==previous['policy'] and runtime._head(c)==previous['head']
            and base._bindings(runtime,c,previous['policy'])==previous['stored'],'Root/publication changed')
    run,a=_current_claim(runtime,c,previous)
    expected=copy.deepcopy(previous['state'])
    expected['executions'][run['id']]['status']='dispatching'
    expected['attempts'][a['id']].update(status='dispatching',worker_id=a['worker_id'],lease_expires_at=a['lease_expires_at'])
    require(contract.before(runtime,c)==expected,'Only exact original claim row delta permitted')
    metadata=dict(previous['claim_meta'])
    if previous['claim']['stage']['kind'] in ('training','evaluation'):
        metadata[SCIENCE_CLAIM+run['id']]=canonical_json(previous['claim']['original']).decode()
    elif previous['claim']['stage']['kind']=='director_continuation':
        from .finite_director_continuation_v1 import proofs as director_proofs
        proofs=director_proofs(runtime,c,previous['policy'],previous['claim']['stage'],previous['claim']['original'])
        metadata.update({key:canonical_json(value).decode() for key,value in proofs.items()})
        previous['claim']['original']['provenance']=proofs
    elif previous['claim']['stage']['kind']=='provider_turn':
        producer=base._release(runtime,c,previous['claim']['stage'])
        proofs=_provider_proofs(producer,c,previous['claim']['original'],fresh=True)
        metadata.update({key:canonical_json(value).decode() for key,value in proofs.items()})
        previous['claim']['original']['provenance']=proofs
    require(_meta_rows(c)==metadata,'Claim cannot change unrelated metadata, authority or capabilities')


def finalize(runtime,c,previous,*,result):
    if previous is None or previous.get('install'):return base.finalize(runtime,c,previous,result=result)
    if 'claim' not in previous:
        base.finalize(runtime,c,previous,result=result)
        if previous.get('claim_install'):_release(runtime,c,previous['policy']);_INSTALLING[runtime]=None
        return
    run,a=_current_claim(runtime,c,previous);claim=previous['claim'];b=claim['entry']['binding']
    body={k:v for k,v in result.items() if k!='head'}
    if claim['stage']['kind']=='configured_generation':
        expected=dict(**claim['original']['binding'],status='dispatching',lease_expires_at=a['lease_expires_at'],
            dispatch_authorized=True,command_replayed=False)
    elif claim['stage']['kind']=='phase_a':
        expected=dict(**claim['original']['control_binding'],status='dispatching',lease_expires_at=a['lease_expires_at'],
            dispatch_authorized=True,command_replayed=False)
    else:
        spec=json.loads(c.execute('SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0])
        expected=dict(execution_id=run['id'],attempt_id=a['id'],spec_id=run['spec_id'],status='dispatching',
            lease_expires_at=a['lease_expires_at'],spec=spec,dispatch_authorized=True,command_replayed=False)
        if claim['stage']['kind'] in ('provider_turn','director_continuation'):
            expected['provider_binding']=previous['payload']['provider_binding']
        elif claim['stage']['kind']=='bootstrap_phase_b':
            expected['deployment_binding']=previous['payload']['deployment_binding']
    require((canonical_json(body)==canonical_json(expected) if claim['stage']['kind']=='configured_generation'
             else body==expected) and result['head']==runtime._head(c),'Exact original claim response required')
    _publication(c,previous['kind'],previous['payload'],previous['command_id'],body)
    event=c.execute('SELECT previous_hash,created_at FROM events WHERE hash=?',(result['head'],)).fetchone()
    require(event[0]==previous['head'] and a['lease_expires_at']<=event[1]+previous['payload']['lease_seconds'],
            'Original claim predecessor/lease publication')
    proof=dict(schema='finite-stage-claim/4',root_sha256=digest(previous['policy']),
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
        and proof['schema']=='finite-stage-claim/4' and proof['root_sha256']==digest(p)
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
    require(run['replication_of'] is None and run['resource']==('deployment_control' if stage['kind'] in ('phase_a','configured_generation')
            else 'investigator' if stage['kind'] in ('provider_turn','director_continuation') else 'cpu'),
            'Historical resource/replication changed')
    if stage['kind']=='configured_generation':
        producer=base._producer(runtime,stage)
        require(proof['kind']==GENERATION_CLAIM and a['worker_id']==GENERATION_WORKER
                and run['investigator_id'] is None
                and canonical_json(producer.claimed(c,execution_id,fresh=False))==canonical_json(proof['original']),
                'Historical configured generation claim differs')
        expected=dict(**proof['original']['binding'],status='dispatching',lease_expires_at=a['lease_expires_at'],
            dispatch_authorized=True,command_replayed=False)
    elif stage['kind']=='phase_a':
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
    elif stage['kind'] in ('provider_turn','director_continuation','bootstrap_phase_b'):
        original=proof['original']
        if stage['kind']=='provider_turn':_historical_provider_proofs(runtime,c,stage,b,original)
        elif stage['kind']=='director_continuation':
            from .finite_director_continuation_v1 import historical
            historical(runtime,c,p,stage,b,original)
        binding=original['binding']
        require(proof['kind']=='attempt.claimed' and a['worker_id']==proof['payload']['worker_id'],
                'Historical typed worker identity')
        if stage['kind'] in ('provider_turn','director_continuation'):
            from .provider_execution import EXECUTION_PREFIX,POLICY_PREFIX,_grant_binding
            if stage['kind']=='provider_turn':
                from .finite_provider_submission_v2 import PREFIX
            else:
                from .finite_director_continuation_v1 import PREFIX
            require(runtime._meta(c,EXECUTION_PREFIX+execution_id)==binding
                    and digest(runtime._meta(c,POLICY_PREFIX+binding['policy_id']))==binding['policy_sha256']==b['release_sha256']
                    and digest(runtime._meta(c,PREFIX+execution_id))==original['submission_sha256'],
                    'Historical provider owner/policy/submission changed')
            extra=dict(provider_binding=_grant_binding(binding))
        else:
            from scientific_bootstrap_admin_v1 import ADMISSION as BA, BINDING as BB, DEPLOY as BD
            from .modal_deployment_effects import BINDING as DB
            require(runtime._meta(c,BB+original['identifier'])==runtime._meta(c,DB+execution_id)==binding
                    and digest(runtime._meta(c,BA+original['identifier']))==original['record_sha256']
                    and runtime._meta(c,BD+original['identifier'])==dict(binding=binding,admission_sha256=original['record_sha256']),
                    'Historical bootstrap provenance changed')
            extra=dict(deployment_binding=binding)
        spec=json.loads(c.execute('SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0])
        require(run['spec_id']=='spec_'+digest(spec),'Historical typed spec changed')
        expected=dict(execution_id=run['id'],attempt_id=a['id'],spec_id=run['spec_id'],status='dispatching',
            lease_expires_at=a['lease_expires_at'],spec=spec,dispatch_authorized=True,command_replayed=False,**extra)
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
    require(canonical_json(proof['result'])==canonical_json(expected) if stage['kind']=='configured_generation'
            else proof['result']==expected,'Historical full original result shape changed')
    return {**proof,'historical_validation_only':True,'dispatch_authorized':False}


def require_fresh(runtime,c,execution_id):
    """Pre-send current gate; caller still needs an explicit one-shot send consumer."""
    proof=require_historical(runtime,c,execution_id);p=base._policy(runtime,c)
    stage,entry=_entry(runtime,c,p,execution_id)
    from . import finite_director_continuation_v1 as director
    producer=director.composition(runtime,stage) if stage['kind']=='director_continuation' else base._release(runtime,c,stage)
    run=runtime._row(c,'executions',execution_id);a=runtime._row(c,'attempts',entry['binding']['attempt_id'])
    require(run['status']==a['status']=='dispatching' and not a['settled'] and not run['needs_reconciliation']
            and run['accepted_result_id'] is None and run['settled_spend_nano_usd'] is None
            and run['reservation_nano_usd']==run['original_reservation_nano_usd']
            and time.time()<a['lease_expires_at']
            and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,
            'Unobserved current leased first claim required')
    if stage['kind']=='director_continuation':
        director.proofs(runtime,c,p,stage,proof['original'])
    elif stage['kind']=='configured_generation':
        require(canonical_json(producer.claimed(c,execution_id,fresh=True))==canonical_json(proof['original']),
                'Current configured generation claim differs')
    elif type(producer) is DeploymentControl:
        cap,release=producer._admitted(c,stage['release_id'],stage['release_sha256'])
        require(digest(cap)==proof['original']['capability_sha256']
                and time.time()<release['declaration']['expires_at'], 'Current control capability/expiry')
        producer._target_free(c,proof['original']['control_binding'],execution_id)
    elif stage['kind']=='provider_turn':
        _provider_proofs(producer,c,proof['original'],fresh=True)
    elif stage['kind']=='bootstrap_phase_b':
        record=producer._record(c,proof['original']['identifier'])
        producer._science(c,record,fresh=True)
    else:
        gate=runtime._meta(c,ADMISSION+execution_id)['gate'];mode=_state(c,gate['branch_id'])
        binding=dict(branch_id=gate['branch_id'],plan_digest=gate['plan_digest'],execution_id=execution_id)
        require(mode['mode']=='Execution' and mode['plan_digest']==gate['plan_digest']
                and _get(c,'binding:'+execution_id)==binding,'Current accepted scientific mode/plan')
        _check_scope(c,run,binding)
    _budget(runtime,c,p);_capacity(c,run['resource'],after=True)
    return {**proof,'fresh_send_checks_passed':True,'dispatch_authorized':False}
