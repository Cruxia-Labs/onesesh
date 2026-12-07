"""Finite original V2 owner conversation alongside, not inside, science stages.

Registration is inert. The installed root authorizes only bounded original
provider reservations. Original owner input, private request, policy and claim
proofs remain necessary; no model call authorizes an experiment or worker START.
This module has no transport, credentials, callbacks, mode change or retries.
"""
import json
import threading
from contextvars import ContextVar
from pathlib import Path
from weakref import WeakKeyDictionary

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .investigators import _identifier
from .onesesh_composition_v2 import OneSeshCompositionV2, DISPATCH
from .source_phase import source_map
from .control_allocation_v3 import _publication

PREFIX='finite.director.submission.v1:'
MAX_BATCHES=16
MAX_TURNS=64
MAX_RECORD=1_048_576
_REGISTRY=WeakKeyDictionary()
_LOCK=threading.RLock()
_CALL=ContextVar('finite_director_submit_v1',default=None)
_WRITER=ContextVar('finite_director_writer_v1',default=None)
_SUBMIT=Runtime.submit


def sources():
    return {**OneSeshCompositionV2.source_fingerprints(), **source_map(Path(__file__).parent,
        ('finite_director_continuation_v1.py','onesesh_assembly_v1.py',
         'onesesh_composition_v3.py','investigation_modes_v1.py'))}


def normalize_batches(values):
    require(type(values) is list and len(values)<=MAX_BATCHES,'Finite director batches required')
    fields={'id','human_session_id','session_id','branch_id','composition_release_id',
        'composition_release_sha256','policy_id','policy_sha256','scope_sha256',
        'max_turns','max_total_reservation_nano_usd'}
    for value in values:
        require(type(value) is dict and set(value)==fields,'Closed director batch required')
        for key in ('id','human_session_id','session_id','branch_id','composition_release_id','policy_id'):
            _identifier(value[key])
        for key in ('composition_release_sha256','policy_sha256','scope_sha256'):require_digest(value[key])
        require(type(value['max_turns']) is int and 1<=value['max_turns']<=MAX_TURNS,'Finite director turns')
        require(type(value['max_total_reservation_nano_usd']) is int
            and 0<value['max_total_reservation_nano_usd']<=9_000_000_000_000_000_000,'Positive director ceiling')
    require(len({v['id'] for v in values})==len(values)
        and len({v['session_id'] for v in values})==len(values)
        and sum(v['max_turns'] for v in values)<=MAX_TURNS,'Distinct bounded director batches')
    return json.loads(canonical_json(values))


def register(runtime, *, compositions):
    require(type(runtime) is Runtime and type(compositions) is tuple
        and 0<len(compositions)<=MAX_BATCHES,'Exact finite director graph tuple required')
    require(all(type(v) is OneSeshCompositionV2 and v._graph.runtime is runtime for v in compositions)
        and len({(v._release_id,v._release_sha256) for v in compositions})==len(compositions),
        'Distinct exact same-runtime original compositions required')
    with _LOCK:
        old=_REGISTRY.get(runtime)
        require(old is None or len(old)==len(compositions) and all(a is b for a,b in zip(old,compositions)),
            'Immutable director graph registration')
        require(old is not None or len(_REGISTRY)<64,'Bounded director registrations')
        _REGISTRY[runtime]=compositions


def composition(runtime,batch):
    with _LOCK:values=_REGISTRY.get(runtime,())
    matches=[v for v in values if v._release_id==batch['composition_release_id']
        and v._release_sha256==batch['composition_release_sha256']]
    require(len(matches)==1 and type(matches[0]) is OneSeshCompositionV2
        and matches[0]._graph.runtime is runtime,'Enrolled exact original director composition required')
    return matches[0]


def _rows(c,prefix,limit=64):
    rows=c.execute('SELECT key,value,length(CAST(value AS BLOB)) AS n FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT ?',
        (len(prefix),prefix,limit+1)).fetchall()
    require(len(rows)<=limit and all(type(r['value']) is str and r['n']<=MAX_RECORD for r in rows),
        'Bounded complete director metadata required')
    require(sum(r['n'] for r in rows)<=4*MAX_RECORD,'Bounded total director metadata')
    return {r['key']:json.loads(r['value']) for r in rows}


def _not_worker(runtime,c,session_id,root,execution_id=None):
    from .onesesh_assembly_v1 import PURPOSE
    from .onesesh_composition_v3 import INTENT,ADMISSION
    from .investigation_modes_v1 import _get
    purpose=runtime._meta(c,PURPOSE+session_id)
    require(purpose is None or purpose.get('purpose')=='discussion','Worker session cannot become director')
    require(not any(s['kind']=='provider_turn' and s['scope']['session_id']==session_id for s in root['stages']),
        'Scientific provider slot cannot become director')
    require(not any(v.get('session_id')==session_id for v in _rows(c,INTENT,128).values()),
        'Original worker intent cannot use director budget')
    if execution_id is not None:
        require(runtime._meta(c,ADMISSION+execution_id) is None and _get(c,'binding:'+execution_id) is None,
            'Plan-bound execution cannot become director')


def validate_batch(runtime,c,root,batch):
    owner=composition(runtime,batch);release=owner._validated(c)
    state,_=owner._graph.investigators._load(c,batch['session_id'])
    from .human_initial_input_v1 import INTENT,HumanInitialInput
    from .human_sessions_v1 import HumanSessionStore
    item=owner._owner(c,batch['session_id'],release);intent=runtime._meta(c,INTENT+item)
    HumanSessionStore(runtime)._load(c,batch['human_session_id'])
    source,_=HumanInitialInput(owner._graph.investigators)._source(c,item)
    require(intent['source']['session_id']==batch['human_session_id']
        and intent['source']['branch_id']==batch['branch_id']==state['branch_id']
        and canonical_json(source['source'])==canonical_json(intent['source']),
        'Exact original human, initial owner and branch required')
    require(digest(owner._graph.investigators._scope(c,state))==batch['scope_sha256'],
        'Original director capability scope changed')
    policy=owner._graph.provider._policy(c,batch['policy_id'],batch['policy_sha256'])
    require(state['conversation']['route_name']==policy['route']['name'], 'Original director route differs')
    require(policy['reservation_nano_usd']<=batch['max_total_reservation_nano_usd'],
        'Director turn exceeds released batch ceiling')
    _not_worker(runtime,c,batch['session_id'],root)
    return owner,state,policy


def validate_enrollment(runtime,c,root):
    normalize_batches(root['director_batches'])
    for batch in root['director_batches']:validate_batch(runtime,c,root,batch)


def selected(runtime,c,root,executor,session_id):
    matches=[v for v in root['director_batches'] if v['session_id']==session_id]
    if not matches:return None
    batch=matches[0];owner,_,_=validate_batch(runtime,c,root,batch)
    require(executor is owner._graph.provider,'Exact enrolled original provider instance required')
    return batch


def call(runtime,kind,payload,command_id):
    value=_CALL.get()
    if value is None:return None
    target=value[0]
    require(type(target) is _Submission and target.executor.runtime is runtime
        and kind=='execution.submitted' and command_id==target.command_id
        and canonical_json(payload)==canonical_json(value[1]),'Fixed director original submit call required')
    return target


def enroll(runtime,c,*,kind,payload,command_id):
    """Fixed preparation.before rendezvous, not a caller-supplied grant."""
    target=call(runtime,kind,payload,command_id)
    require(target is not None and c.in_transaction,'Exact active director writer required')
    require(_WRITER.get() is None,'Director writer already enrolled')
    _WRITER.set((runtime,c,target))


def _enrolled(runtime,c,target):
    value=_WRITER.get()
    require(value is not None and value[0] is runtime and value[1] is c and value[2] is target
        and c.in_transaction,'New director preparation hook must participate in this exact writer')


def _preparation(value,body):
    require(type(value) is dict and set(value)=={'session_id','policy_id','expected_version',
        'max_output_tokens','tools_sha256','system_sha256'},'Closed original provider preparation')
    _identifier(value['session_id']);_identifier(value['policy_id'])
    require(type(value['expected_version']) is int and value['expected_version']>0
        and type(value['max_output_tokens']) is int and 0<value['max_output_tokens']<=65536,
        'Exact original version/output limits')
    for key in ('tools_sha256','system_sha256'):require_digest(value[key])
    # Original typed store permits None (derive scoped tools) or their exact
    # explicit list. The original adapter omits an empty optional system string.
    require(value['tools_sha256'] in (digest(None),digest(body.get('tools',[]))),
        'Declared original tools differ from frozen request')
    system=body.get('system')
    if body.get('messages') and body['messages'][0].get('role')=='system':system=body['messages'][0].get('content')
    require(value['system_sha256'] in ((digest(None),digest('')) if not system else (digest(system),)),
        'Declared original system differs from frozen request')


def freeze(candidate,policy,payload):
    """Snapshot before source/release reads, then use only these private values.

    Immutable request bytes need no mutable-buffer copy. Canonical JSON copying
    allocates before its byte ceiling is checked; this is not hostile allocator
    isolation or a promise of a coherent snapshot during concurrent mutation.
    Actual original request/state validation still runs in the supplied writer.
    """
    from .providers import PreparedRequest,ROUTES
    require(type(candidate) is dict and type(candidate.get('request')) is PreparedRequest,
        'Exact prepared request candidate required')
    request=candidate['request']
    require(type(request.body) is bytes and 0<len(request.body)<=4*MAX_RECORD
        and request.route is ROUTES.get(request.route.name),'Bounded exact original request route/bytes')
    copies=[]
    for value in (candidate['spec'],policy,payload):
        raw=canonical_json(value);require(len(raw)<=MAX_RECORD,'Bounded complete director input')
        copies.append(json.loads(raw))
    return {'request':PreparedRequest(request.route,request.body),'spec':copies[0]},copies[1],copies[2]


def _binding(value):
    return {k:value[k] for k in ('execution_id','attempt_id','spec_id','branch_id',
        'release_id','release_sha256','reservation_nano_usd')} | dict(
        kind='director_continuation',root_sha256=value['root_sha256'],batch_id=value['batch_id'],
        scope=dict(session_id=value['session_id']),provenance_sha256=digest(value))


def bindings(runtime,c,policy,*,pending=None):
    """Complete finite consumed-turn inventory, never a current send grant."""
    root=policy['root'];batches={v['id']:v for v in root['director_batches']}
    result={};records=_rows(c,PREFIX)
    fields={'schema','root_sha256','batch_id','execution_id','attempt_id','spec_id','session_id',
        'branch_id','release_id','release_sha256','reservation_nano_usd','request_sha256',
        'request_session_version','preparation','context_sha256','scope_sha256','command_id','payload','result'}
    for key,v in records.items():
        require(type(v) is dict and set(v)==fields and v['schema']=='finite-director-submission/1'
            and key==PREFIX+v['execution_id'] and v['root_sha256']==digest(root)
            and v['batch_id'] in batches,'Closed consumed director record required')
        batch=batches[v['batch_id']]
        require(all(v[k]==batch[k] for k in ('session_id','branch_id','scope_sha256'))
            and v['release_id']==batch['policy_id'] and v['release_sha256']==batch['policy_sha256'],
            'Director enrollment identity changed')
        run=runtime._row(c,'executions',v['execution_id']);attempt=runtime._row(c,'attempts',v['attempt_id'])
        require(run['spec_id']==v['spec_id'] and run['resource']=='investigator'
            and run['investigator_id']==v['session_id'] and run['replication_of'] is None
            and attempt['execution_id']==run['id'] and attempt['ordinal']==1
            and run['original_reservation_nano_usd']==attempt['reservation_nano_usd']==v['reservation_nano_usd']
            and c.execute('SELECT COUNT(*) FROM attempts WHERE execution_id=?',(run['id'],)).fetchone()[0]==1,
            'Original director rows changed')
        spec=v['payload']['spec']
        require(v['spec_id']=='spec_'+digest(spec) and canonical_json(spec).decode()==c.execute(
            'SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0]
            and spec['session_id']==v['session_id'] and spec['session_version']==v['request_session_version']
            and spec['request_sha256']==v['request_sha256'],'Exact director request specification changed')
        require(canonical_json(v['payload'])==canonical_json(dict(spec=spec,resource='investigator',
            investigator_id=v['session_id'],reservation_nano_usd=v['reservation_nano_usd'],replication=False,tool_call_id=None)),
            'Original director submission shape changed')
        _not_worker(runtime,c,v['session_id'],root,v['execution_id'])
        if pending!=v['execution_id']:
            _publication(c,'execution.submitted',v['payload'],v['command_id'],v['result'])
        require(canonical_json(v['result'])==canonical_json(dict(execution_id=run['id'],attempt_id=attempt['id'],spec_id=run['spec_id'],
            status='queued',deduplicated=False)),'Original director publication result changed')
        result[v['execution_id']]=_binding(v)
    require(len({v['attempt_id'] for v in result.values()})==len(result)
        and len({v['spec_id'] for v in result.values()})==len(result),'Director identity reuse')
    for batch in batches.values():
        turns=[v for v in result.values() if v['batch_id']==batch['id']]
        require(len(turns)<=batch['max_turns'] and sum(v['reservation_nano_usd'] for v in turns)
            <=batch['max_total_reservation_nano_usd'],'Director batch exhausted')
    return result


class _Submission(Runtime):
    def __init__(self,executor,candidate,policy,payload,command_id):
        super().__init__(executor.runtime.root)
        self.executor=executor
        self.candidate,self.policy,self.preparation=freeze(candidate,policy,payload)
        self.command_id=command_id

    def _mutate(self,kind,payload,action,**kwargs):
        from . import finite_stage_preparation_v3 as base
        r=self.executor.runtime
        require(kind=='execution.submitted' and kwargs.get('command_id')==self.command_id,'Original director submit only')
        def guarded(c):
            _enrolled(r,c,self)
            p=base._policy(r,c);require(p is not None,'Installed director root required')
            require(call(r,kind,payload,self.command_id) is self,'Enrolled director submit required')
            batch=selected(r,c,p['root'],self.executor,self.preparation['session_id'])
            require(batch is not None,'Released director batch required')
            owner,state,policy=validate_batch(r,c,p['root'],batch)
            require(canonical_json(policy)==canonical_json(self.policy)
                and state['version']==self.preparation['expected_version'] and state['pending_provider'] is None,
                'Original director policy/unbound session changed')
            self.executor.store._provider_history(c,state)
            request=self.candidate['request'];body=json.loads(request.body)
            _preparation(self.preparation,body)
            require(request.route.name==policy['route']['name'] and len(request.body)<=policy['max_request_bytes']
                and type(body['max_tokens']) is int and body['max_tokens']==self.preparation['max_output_tokens']
                and body['max_tokens']<=policy['max_output_tokens'],'Director original request bounds')
            require(canonical_json(payload)==canonical_json(dict(spec=self.candidate['spec'],resource='investigator',
                investigator_id=state['session_id'],reservation_nano_usd=policy['reservation_nano_usd'],
                replication=False,tool_call_id=None)),'Exact frozen director submission required')
            from .human_initial_delivery_v1 import HumanInitialDelivery
            item=owner._owner(c,state['session_id'],owner._validated(c))
            if state['version']!=1:HumanInitialDelivery(self.executor.store).validate_ack(c,item)
            job=action(c)
            require(job.get('deduplicated') is False and 'attempt_id' in job,'Director cannot adopt prior work')
            _,_,actual=self.executor.store._request_binding(c,state,job['execution_id'],job['attempt_id'],request.sha256,queued=True)
            require(actual.body==request.body,'Actual original request bytes changed')
            value=dict(schema='finite-director-submission/1',root_sha256=digest(p['root']),batch_id=batch['id'],
                execution_id=job['execution_id'],attempt_id=job['attempt_id'],spec_id=job['spec_id'],
                session_id=state['session_id'],branch_id=state['branch_id'],release_id=policy['policy_id'],
                release_sha256=digest(policy),reservation_nano_usd=policy['reservation_nano_usd'],
                request_sha256=request.sha256,request_session_version=state['version'],preparation=self.preparation,
                context_sha256=digest(state),scope_sha256=batch['scope_sha256'],command_id=self.command_id,payload=payload,result=job)
            require(len(canonical_json(value))<=MAX_RECORD,'Bounded director record required')
            c.execute('INSERT INTO meta VALUES(?,?)',(PREFIX+job['execution_id'],canonical_json(value).decode()))
            return job
        token=_CALL.set((self,json.loads(canonical_json(payload))))
        writer_token=_WRITER.set(None)
        try:
            result=r._mutate(kind,payload,guarded,**kwargs)
            # Cached original submit returns also require the real before hook;
            # no action callback is run on that path. Never infer participation
            # from a result dictionary or an installed metadata declaration.
            value=_WRITER.get()
            require(value is not None and value[0] is r and value[2] is self,
                'New director preparation hook required before cached return')
            return result
        finally:
            _WRITER.reset(writer_token)
            _CALL.reset(token)


def submit(executor,candidate,policy,payload,*,command_id):
    require(Runtime.submit is _SUBMIT,'Original submit implementation changed')
    target=_Submission(executor,candidate,policy,payload,command_id)
    return _SUBMIT(target,target.candidate['spec'],resource='investigator',investigator_id=target.preparation['session_id'],
        reservation_nano_usd=target.policy['reservation_nano_usd'],command_id=command_id)


def entry(runtime,c,policy,execution_id):
    values=bindings(runtime,c,policy);require(execution_id in values,'No consumed director turn')
    b=values[execution_id];batch=next(v for v in policy['root']['director_batches'] if v['id']==b['batch_id'])
    value=runtime._meta(c,PREFIX+execution_id)
    return {**batch,'kind':'director_continuation'},dict(binding=b,publication=dict(
        kind='execution.submitted',payload=value['payload'],command_id=value['command_id'],result=value['result']))


def queued(runtime,c,policy,stage,entry):
    from .provider_execution import EXECUTION_PREFIX
    owner,state,current=validate_batch(runtime,c,policy['root'],stage_batch(stage))
    b=entry['binding'];value=runtime._meta(c,PREFIX+b['execution_id'])
    binding=runtime._meta(c,EXECUTION_PREFIX+b['execution_id'])
    require(type(binding) is dict and binding['request_sha256']==value['request_sha256']
        and binding['preparation_payload']==value['preparation']
        and binding['request_session_version']==value['request_session_version']
        and binding['policy_sha256']==value['release_sha256'],'Original director provider binding changed')
    owner._graph.provider._bound(c,binding,queued=True)
    original,_=owner._graph.investigators._proposal_state(c,binding['session_id'],binding['request_session_version'])
    require(digest(original)==value['context_sha256'],'Original director request context changed')
    from .human_initial_input_v1 import HumanInitialInput,BINDING
    from .human_initial_delivery_v1 import HumanInitialDelivery
    item=owner._owner(c,binding['session_id'],owner._validated(c));initial=runtime._meta(c,BINDING+item)
    if binding['request_session_version']==1:
        require(initial==HumanInitialInput(owner._graph.investigators).validate_request(c,item,binding['execution_id'],binding['attempt_id']),
            'Exact director initial request binding required')
    else:HumanInitialDelivery(owner._graph.investigators).validate_ack(c,item)
    return dict(binding=binding,submission_sha256=digest(value),initial_binding=initial),current


def stage_batch(stage):return {k:v for k,v in stage.items() if k!='kind'}


def proofs(runtime,c,policy,stage,original):
    from .onesesh_provider_v1 import OneSeshProvider
    owner,_,_=validate_batch(runtime,c,policy['root'],stage_batch(stage));release=owner._validated(c)
    b=original['binding'];owner._graph.provider._bound(c,b,queued=False)
    OneSeshProvider(owner._graph.provider,release_id=release['provider_release_id'],
        release_sha256=release['provider_release_sha256'])._guard(c,b)
    from .human_initial_input_v1 import BINDING
    from .human_initial_delivery_v1 import HumanInitialDelivery
    item=owner._owner(c,b['session_id'],release);initial=runtime._meta(c,BINDING+item)
    require(canonical_json(initial)==canonical_json(original['initial_binding']),'Director initial binding changed')
    if b['request_session_version']!=1:HumanInitialDelivery(owner._graph.investigators).validate_ack(c,item)
    value=dict(schema_version=2,execution_id=b['execution_id'],attempt_id=b['attempt_id'],request_sha256=b['request_sha256'],
        initial_item_id=item,initial_binding_sha256=digest(initial),composition_release_id=release['release_id'],
        composition_release_sha256=digest(release),graph_binding_sha256=release['graph_binding_sha256'],
        provider_release_id=release['provider_release_id'],provider_release_sha256=release['provider_release_sha256'],
        initial_release_id=release['initial_release_id'],initial_release_sha256=release['initial_release_sha256'])
    require(canonical_json(runtime._meta(c,DISPATCH+b['execution_id']))==canonical_json(value),
        'Genuine original V2 guarded claim sidecar required')
    return {DISPATCH+b['execution_id']:value}


def historical(runtime,c,policy,stage,entry,original):
    """Retained original grant proof only; does not require a still-pending turn."""
    from .provider_execution import EXECUTION_PREFIX,POLICY_PREFIX
    from .human_initial_input_v1 import BINDING,OWNER,INTENT
    b=original['binding'];eid=entry['execution_id'];value=runtime._meta(c,PREFIX+eid)
    require(set(original)=={'binding','submission_sha256','initial_binding','provenance'}
        and digest(value)==original['submission_sha256']==entry['provenance_sha256']
        and canonical_json(runtime._meta(c,EXECUTION_PREFIX+eid))==canonical_json(b)
        and b['execution_id']==eid and b['attempt_id']==entry['attempt_id']
        and b['request_sha256']==value['request_sha256'] and b['preparation_payload']==value['preparation']
        and b['session_id']==stage['session_id'] and b['policy_id']==stage['policy_id']
        and b['policy_sha256']==stage['policy_sha256']==digest(runtime._meta(c,POLICY_PREFIX+b['policy_id'])),
        'Historical director provider/submission identity changed')
    owner=composition(runtime,stage);release=owner._validated(c)
    item=runtime._meta(c,OWNER+b['session_id']);intent=runtime._meta(c,INTENT+item)
    initial=runtime._meta(c,BINDING+item)
    require(intent['source']['session_id']==stage['human_session_id'] and intent['source']['branch_id']==stage['branch_id']
        and initial==original['initial_binding'],'Historical director human binding changed')
    if b['request_session_version']==1:
        require(initial['execution_id']==eid and initial['attempt_id']==b['attempt_id']
            and initial['request_sha256']==b['request_sha256'],'Historical director first request changed')
    expected=dict(schema_version=2,execution_id=eid,attempt_id=b['attempt_id'],request_sha256=b['request_sha256'],
        initial_item_id=item,initial_binding_sha256=digest(initial),composition_release_id=release['release_id'],
        composition_release_sha256=digest(release),graph_binding_sha256=release['graph_binding_sha256'],
        provider_release_id=release['provider_release_id'],provider_release_sha256=release['provider_release_sha256'],
        initial_release_id=release['initial_release_id'],initial_release_sha256=release['initial_release_sha256'])
    require(canonical_json(original['provenance'])==canonical_json({DISPATCH+eid:expected})
        and canonical_json(runtime._meta(c,DISPATCH+eid))==canonical_json(expected),'Historical director guarded claim changed')
