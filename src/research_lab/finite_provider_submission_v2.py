"""Fixed original provider submission adapter; no transport or callbacks.

The exact candidate, owner, policy and session are checked in the original
submission writer. Its typed stage is committed with that original publication.
Later provider retain/bind/finish commits remain separate and may fail; a
consumed slot never disappears or becomes authority to resend.
"""
import json

from .contracts import canonical_json,digest,require
from .runtime import Runtime
from .control_allocation_v3 import _publication

PREFIX='finite.provider.submission.v3:'
_SUBMIT=Runtime.submit


def scope(assembly,c,stage):
    assembly._validated(c)
    expected=stage['scope'];graph=assembly._graph
    require(assembly._configuration_sha256==expected['assembly_sha256']
            and assembly.configuration()['human_session_id']==expected['human_session_id']
            and assembly._purpose(expected['session_id'])==expected['purpose'],'Exact owner assembly scope')
    state,_=graph.investigators._load(c,expected['session_id'])
    require(state['branch_id']==stage['branch_id'],'Exact provider branch scope')
    return graph.provider._policy(c,stage['release_id'],stage['release_sha256'])


class _Submission(Runtime):
    def __init__(self,executor,candidate,policy,payload,command_id):
        super().__init__(executor.runtime.root)
        self.executor,self.candidate,self.policy=executor,candidate,policy
        self.preparation,self.command_id=payload,command_id

    def _mutate(self,kind,payload,action,**kwargs):
        from . import finite_stage_preparation_v3 as base
        r=self.executor.runtime
        require(kind=='execution.submitted' and kwargs.get('command_id')==self.command_id,
                'Fixed original provider submission only')
        def guarded(c):
            p=base._policy(r,c);require(p is not None,'Installed typed root required')
            with base._LOCK:registered=base._REGISTRY.get(r)
            require(registered is not None and registered[2] is not None,'Registered owner assembly required')
            assembly=registered[2]
            require(self.executor is assembly._graph.provider,'Exact original graph provider required')
            assembly._validated(c)
            current=self.executor._policy(c,self.policy['policy_id'],digest(self.policy))
            state,_=self.executor.store._load(c,self.preparation['session_id'])
            require(state['version']==self.preparation['expected_version'] and state['pending_provider'] is None,
                    'Exact unbound provider session version')
            self.executor.store._provider_history(c,state)
            request=self.candidate['request']
            require(request.route.name==current['route']['name'] and len(request.body)<=current['max_request_bytes']
                    and json.loads(request.body)['max_tokens']<=current['max_output_tokens'],'Original request bounds')
            expected=dict(spec=self.candidate['spec'],resource='investigator',investigator_id=state['session_id'],
                reservation_nano_usd=current['reservation_nano_usd'],replication=False,tool_call_id=None)
            require(payload==expected,'Exact original submitted request required')
            job=action(c)
            require(not job.get('deduplicated') and 'attempt_id' in job,'Cannot adopt a prior provider execution')
            self.executor.store._request_binding(c,state,job['execution_id'],job['attempt_id'],request.sha256,queued=True)
            role=assembly._purpose(state['session_id'])
            owner_scope=dict(assembly_sha256=assembly._configuration_sha256,
                human_session_id=assembly.configuration()['human_session_id'],session_id=state['session_id'],purpose=role)
            # Worker preparation must already carry the original accepted-plan
            # intent. Discussion is deliberately not forced into Execution.
            intent=None
            if role=='worker':
                from .onesesh_composition_v3 import INTENT
                from .investigation_modes_v1 import _state, _get, _plan
                from .contracts import specification_id
                rows=c.execute('SELECT value FROM meta WHERE substr(key,1,?)=? LIMIT 129',(len(INTENT),INTENT)).fetchall()
                require(len(rows)<=128,'Bounded worker preparation inventory')
                matches=[json.loads(x[0]) for x in rows if json.loads(x[0]).get('session_id')==state['session_id']
                         and json.loads(x[0]).get('inner_command')+':submit'==self.command_id]
                require(len(matches)==1,'Exact original worker intent before submission')
                intent=matches[0];mode=_state(c,state['branch_id'])
                require(intent['branch_id']==state['branch_id'] and mode['mode']=='Execution'
                        and mode['plan_digest']==intent['plan_digest'] and mode['version']==intent['expected_mode_version']
                        and intent['release_sha256']==assembly._worker._release_sha256
                        and all(intent[key]==self.preparation[key] for key in
                            ('session_id','policy_id','expected_version','max_output_tokens','system_sha256')),
                        'Original worker intent, mode and request required')
                plan=_get(c,'plan:'+intent['plan_digest'])
                require(plan is not None and _plan(plan)[1]==intent['plan_digest']
                        and 'investigator' in plan['resources']
                        and current['reservation_nano_usd']<=plan['max_reservation_nano_usd'],
                        'Accepted worker plan and resource ceiling required')
                if plan.get('schema_version')==2:
                    from . import investigator_plan_admission_v1 as adaptive
                    assembly._worker._validate_adaptive(c,plan,state,self.candidate['spec'],intent)
                    # Original intent identity is the suffix of its immutable
                    # inner command; the retained allocator authenticates it.
                    intent_id=intent['inner_command'].removeprefix('onesesh-v3-prepare:')
                    allocation=adaptive.retained(c,intent_id)
                    require(allocation['spec']==self.candidate['spec'] and allocation['intent']==intent
                            and allocation['plan_digest']==intent['plan_digest'],'Exact original adaptive allocation')
                else:
                    require(specification_id(self.candidate['spec']) in plan['allowed_spec_ids'],
                            'Submitted provider specification outside accepted plan')
            value=dict(schema='finite-provider-submission/3',execution_id=job['execution_id'],
                attempt_id=job['attempt_id'],spec_id=job['spec_id'],kind='provider_turn',branch_id=state['branch_id'],
                release_id=current['policy_id'],release_sha256=digest(current),scope=owner_scope,
                reservation_nano_usd=current['reservation_nano_usd'],request_sha256=request.sha256,
                request_session_version=state['version'],preparation=self.preparation,worker_intent=intent,
                command_id=self.command_id,payload=payload,result=job)
            c.execute('INSERT INTO meta VALUES(?,?)',(PREFIX+job['execution_id'],canonical_json(value).decode()))
            return job
        return r._mutate(kind,payload,guarded,**kwargs)


def submit(executor,candidate,policy,payload,*,command_id):
    require(Runtime.submit is _SUBMIT,'Captured original provider submit changed')
    from . import finite_stage_preparation_v3 as base
    from . import finite_director_continuation_v1 as director
    candidate,policy,payload=director.freeze(candidate,policy,payload)
    with executor.runtime._read() as c:
        root=base._policy(executor.runtime,c)
        active=root is not None
        batch=director.selected(executor.runtime,c,root['root'],executor,payload['session_id']) if active else None
    if batch is not None:return director.submit(executor,candidate,policy,payload,command_id=command_id)
    target=_Submission(executor,candidate,policy,payload,command_id) if active else executor.runtime
    return _SUBMIT(target,candidate['spec'],resource='investigator',investigator_id=payload['session_id'],
        reservation_nano_usd=policy['reservation_nano_usd'],command_id=command_id)


def prepared(assembly,c,execution_id):
    r=assembly._graph.runtime;v=r._meta(c,PREFIX+execution_id)
    require(type(v) is dict and v.get('schema')=='finite-provider-submission/3'
            and v['execution_id']==execution_id,'Original typed provider submission required')
    stage={k:v[k] for k in ('scope','branch_id','release_id','release_sha256')}
    policy=scope(assembly,c,stage)
    run=r._row(c,'executions',execution_id);a=r._row(c,'attempts',v['attempt_id'])
    require(run['status']==a['status']=='queued' and a['ordinal']==1 and not a['settled']
            and run['replication_of'] is None and not run['needs_reconciliation']
            and run['accepted_result_id'] is None and run['settled_spend_nano_usd'] is None
            and run['resource']=='investigator' and run['investigator_id']==v['scope']['session_id']
            and run['spec_id']==v['spec_id'] and a['execution_id']==execution_id
            and run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']
                ==v['reservation_nano_usd']==policy['reservation_nano_usd']
            and c.execute('SELECT COUNT(*) FROM attempts WHERE execution_id=?',(execution_id,)).fetchone()[0]==1
            and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,
            'Untouched original provider attempt and hold')
    require(json.loads(c.execute('SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0])
            ==v['payload']['spec'] and run['spec_id']=='spec_'+digest(v['payload']['spec']),
            'Exact retained provider specification')
    _publication(c,'execution.submitted',v['payload'],v['command_id'],v['result'])
    return {k:v[k] for k in ('execution_id','attempt_id','spec_id','kind','branch_id','release_id','release_sha256',
                            'scope','reservation_nano_usd')} | dict(provenance_sha256=digest(v))
