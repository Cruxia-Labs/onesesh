"""Closed, once-only resolution of an immutable finite blueprint.

No execution, send, credential, settlement, slot creation or source migration.
Current configured-role proofs run on the supplied writer under the common fence.
Historical stage resolution authenticates the retained publication, never fresh
mode/lease/queue state. Registries belong to each genuine Runtime lifetime.
"""
import json
from pathlib import Path
from weakref import WeakKeyDictionary

from .contracts import canonical_json, digest, require, require_digest
from .investigators import _identifier
from .runtime import Runtime, TERMINAL
from .source_phase import source_map
from .control_allocation_v3 import _publication

PREFIX = 'finite.stage.activation.v2:'
KIND = 'finite.stage.group.activated.v2'
ROLES = ('structural_checkpoint', 'development_evaluation')
_COMMITTING = WeakKeyDictionary()


def sources():
    from .onesesh_assembly_v1 import OneSeshAssembly
    from .fixed_role_configured_generation_v1 import sources as generation_sources
    return dict(activation=source_map(Path(__file__).parent, (
        'finite_stage_activation_v2.py', 'coordinator_composition_v1.py',
        'remote_acceptance.py', 'human_sessions_v1.py', 'remote_catalog.py')),
        assembly=OneSeshAssembly.source_fingerprints(), generation=generation_sources())


def graph_blueprint(configuration):
    """Pure omission of exactly the two SDK-returned IDs per declared role."""
    require(type(configuration) is dict and set(configuration)=={
        'schema','coordinator_root','source_release','source_release_sha256','observer_pins','broker'},
        'Closed original graph configuration')
    value=json.loads(canonical_json(configuration))
    require(set(value['observer_pins'])==set(ROLES), 'Two exact original observer roles')
    for pin in value['observer_pins'].values():
        require(type(pin) is dict and set(pin)=={'schema_version','provider','deployment_identity',
            'implementation','method_bytecode_sha256','source_sha256'}, 'Closed original observer blueprint')
        target=pin['deployment_identity']
        require(type(target) is dict and set(target)=={'account_scope_sha256','worker_release_sha256',
            'deployment_id','function_id','image'}, 'Closed original target blueprint')
        target['deployment_id']=target['function_id']=None
    return value


def normalize_groups(values):
    require(type(values) is list and len(values)<=32, 'Bounded immutable activation groups')
    result={}
    for value in values:
        require(type(value) is dict and set(value)=={'id','human_session_id','branch','roles',
            'sessions','graph_blueprint','source_sha256','generation_protocol'}
            and value['generation_protocol']=='fixed-role-configured-generation/1',
            'Closed configured-generation activation group blueprint')
        _identifier(value['id']);_identifier(value['human_session_id'])
        require(value['id'] not in result, 'Unique activation group')
        branch=value['branch']
        require(type(branch) is dict and branch.get('kind') in ('existing','fork'), 'Typed branch slot')
        if branch['kind']=='existing':
            require(set(branch)=={'kind','branch_id'}, 'Closed existing branch slot');_identifier(branch['branch_id'])
        else:
            require(set(branch)=={'kind','parent_branch_id','checkpoint_stage_id'}, 'Closed future fork slot')
            _identifier(branch['parent_branch_id']);_identifier(branch['checkpoint_stage_id'])
        require(type(value['roles']) is dict and set(value['roles'])==set(ROLES)
            and all(type(s) is str for s in value['roles'].values())
            and len(set(value['roles'].values()))==2, 'Distinct predeclared configured roles')
        for sid in value['roles'].values():_identifier(sid)
        slots=value['sessions']
        require(type(slots) is list and 2<=len(slots)<=32, 'Complete finite owner session slots')
        seen=set()
        from .providers import ROUTES
        for slot in slots:
            require(type(slot) is dict and set(slot)=={'id','purpose','route_name'}, 'Closed session slot')
            _identifier(slot['id'])
            require(slot['id'] not in seen and slot['purpose'] in ('discussion','worker')
                and type(slot['route_name']) is str and slot['route_name'] in ROUTES, 'Exact distinct purpose and provider route')
            seen.add(slot['id'])
        require(sum(s['purpose']=='discussion' for s in slots)==1
            and any(s['purpose']=='worker' for s in slots), 'Original assembly purpose inventory')
        require(value['graph_blueprint']==graph_blueprint(value['graph_blueprint']), 'Unknown IDs must be absent before generation')
        require(type(value['source_sha256']) is dict and len(canonical_json(value))<=1024*1024,
            'Bounded explicit source and graph blueprint')
        result[value['id']]=value
    return result


def validate_blueprints(runtime,c,root):
    from .human_sessions_v1 import HumanSessionStore
    from .language_publication_release import verify_release
    for group in root['groups']:
        require(group['source_sha256']==sources(), 'Exact predeclared activation sources')
        HumanSessionStore(runtime)._load(c,group['human_session_id'])
        branch=group['branch'];runtime._row(c,'branches',branch.get('branch_id',branch.get('parent_branch_id')))
        if branch['kind']=='fork':
            prior=next((s for s in root['stages'] if s['id']==branch['checkpoint_stage_id']),None)
            require(prior is not None and prior['kind']=='training'
                and prior['branch_id']==branch['parent_branch_id'] and prior.get('group_id')!=group['id'],
                'Fork checkpoint must come from another predeclared parent training stage')
        config=group['graph_blueprint']
        require(config['coordinator_root']==str(runtime.root.resolve()), 'Exact root graph blueprint')
        verify_release(config['source_release'],config['source_release_sha256'])


def rows(c):
    values=c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT 33',
        (len(PREFIX),PREFIX)).fetchall()
    require(len(values)<=32,'Bounded activation inventory')
    return {r['key']:r['value'] for r in values}


def retained(runtime,c,root,group_id):
    group=normalize_groups(root['groups']).get(group_id)
    require(group is not None, 'Predeclared group required')
    record=runtime._meta(c,PREFIX+group_id)
    require(type(record) is dict and set(record)=={'body','payload','command_id'}, 'Group not activated')
    body=record['body']
    require(type(body) is dict and set(body)=={'schema','root_sha256','group_sha256','source_sha256',
        'generations','graph_binding',
        'assembly_sha256','sessions','branch_id','checkpoint_model_id','resolved_stages','scientific_claim',
        'observed_head','dispatch_authorized','authority_changed'}, 'Closed retained activation')
    require(body['schema']=='finite-stage-activation/2' and body['root_sha256']==digest(root)
        and body['group_sha256']==digest(group) and body['source_sha256']==group['source_sha256']==sources()
        and body['dispatch_authorized'] is False and body['authority_changed'] is False,
        'Immutable activation/root/source join')
    require(type(body['generations']) is dict and set(body['generations'])==set(ROLES),
            'Complete retained configured roles required')
    for role,fact in body['generations'].items():
        _generation_shape(fact,{'structural_checkpoint':'training','development_evaluation':'evaluation'}[role])
    expected=dict(group_id=group_id,sessions=body['sessions'],checkpoint_model_id=body['checkpoint_model_id'])
    require(record['payload']==expected,'Exact activation command arguments')
    _publication(c,KIND,expected,record['command_id'],dict(group_id=group_id,
        activation_sha256=digest(body),dispatch_authorized=False,authority_changed=False))
    command=json.loads(c.execute('SELECT response FROM commands WHERE id=?',(record['command_id'],)).fetchone()[0])
    require(c.execute('SELECT previous_hash FROM events WHERE hash=?',(command['head'],)).fetchone()[0]
        ==body['observed_head'],'Activation original event predecessor')
    members={s['id'] for s in root['stages'] if s.get('group_id')==group_id}
    require(set(body['resolved_stages'])==members,'Complete immutable activated membership')
    return body


def resolve(runtime,c,root,stage):
    if 'group_id' not in stage:return stage,None
    body=retained(runtime,c,root,stage['group_id'])
    value=body['resolved_stages'][stage['id']]
    require(set(value)==set(stage) and all(value[k]==v for k,v in stage.items()
        if k not in ('branch_id','release_sha256','scope')), 'Stage inventory/purpose/ceiling changed')
    require(stage['branch_id'] in (None,value['branch_id']) and stage['release_sha256'] in (None,value['release_sha256'])
        and value['branch_id']==body['branch_id'],'Only enumerated stage identities resolve')
    require_digest(value['release_sha256'])
    if stage['kind']=='provider_turn':
        require(value['scope']==dict(assembly_sha256=body['assembly_sha256'],
            human_session_id=stage['scope']['human_session_id'],session_id=body['sessions'][stage['session_slot']],
            purpose=stage['scope']['purpose']), 'Exact original owner/session activation')
    else:require(value.get('scope')==stage.get('scope'),'Scientific relation unchanged')
    return value,digest(body)


def available(runtime,c,root,stage):
    if 'group_id' not in stage:return True
    if runtime._meta(c,PREFIX+stage['group_id']) is None:return False
    from . import finite_stage_preparation_v3 as base
    with base._LOCK:pair=base._REGISTRY.get(runtime)
    body=retained(runtime,c,root,stage['group_id'])
    return pair is not None and pair[2] is not None and pair[2]._configuration_sha256==body['assembly_sha256']


def _original_event(c,row):
    """Authenticate retained bytes and their immediate original chain links."""
    body=dict(row);body['payload']=json.loads(body['payload']);sha=body.pop('hash')
    require(digest(body)==sha,'Original fork-prefix event hash')
    previous=c.execute('SELECT hash FROM events WHERE seq=?',(row['seq']-1,)).fetchone()
    following=c.execute('SELECT previous_hash FROM events WHERE seq=?',(row['seq']+1,)).fetchone()
    require(row['previous_hash']==(previous[0] if previous else '0'*64)
        and (following is None or following[0]==sha),'Original fork-prefix event chain')
    return body['payload']


def _fork_event(c,parent_id,branch_id):
    events=c.execute("SELECT * FROM events WHERE kind='branch.created' "
        "AND json_extract(payload,'$.result.branch_id')=? LIMIT 2",(branch_id,)).fetchall()
    require(len(events)==1,'Original unique fork publication')
    event=events[0];payload=_original_event(c,event)
    require(payload['parent_branch_id']==parent_id
        and payload['result']['parent_branch_id']==parent_id,'Original fork parent publication')
    arguments={k:v for k,v in payload.items() if k!='result'}
    commands=c.execute('SELECT id,response FROM commands WHERE request_hash=? LIMIT 2',
        (digest(dict(kind='branch.created',payload=arguments)),)).fetchall()
    require(len(commands)==1 and json.loads(commands[0]['response'])['head']==event['hash'],
        'Exact original fork command')
    _publication(c,'branch.created',arguments,commands[0]['id'],payload['result'])
    return event


def _inherited_parent_work(runtime,c,parent,branch_id,graph):
    """Use original publication order, never current conversation or wall time.

    Current checks still detect contradictions/holds on inherited work. Later
    parent runs and session revisions do not become retroactive prerequisites.
    This helper establishes no checkpoint/catalog or child-session authority.
    """
    event=_fork_event(c,parent['id'],branch_id)
    runs=c.execute('SELECT e.*,s.body FROM executions e JOIN specifications s ON s.id=e.spec_id LIMIT 4097').fetchall()
    require(len(runs)<=4096,'Complete parent liability inventory')
    ledger=runtime._ledger(c);parent_runs=[]
    for run in runs:
        spec=json.loads(run['body']);belongs=spec.get('branch_id')==parent['id']
        if run['investigator_id'] is not None:
            state,_=graph.investigators._load(c,run['investigator_id'])
            belongs|=state['branch_id']==parent['id']
        if not belongs:continue
        first=c.execute('SELECT id FROM attempts WHERE execution_id=? AND ordinal=1 LIMIT 2',
            (run['id'],)).fetchall()
        require(len(first)==1,'Original first attempt required for fork inventory')
        origins=c.execute("SELECT * FROM events WHERE kind IN "
            "('execution.submitted','remote.intervention.prepared','remote.evaluation.followup.prepared',"
            "'deployment.control.prepared.v1','modal.deployment.prepared') "
            "AND json_extract(payload,'$.result.execution_id')=? "
            "AND json_extract(payload,'$.result.attempt_id')=? LIMIT 2",
            (run['id'],first[0]['id'])).fetchall()
        require(len(origins)==1,'Unique original execution publication required for fork inventory')
        origin=origins[0];published=_original_event(c,origin)['result']
        fresh=(published.get('deduplicated') is False or (
            origin['kind']=='remote.evaluation.followup.prepared' and 'deduplicated' not in published
            and published.get('execution_queued') is True))
        require(fresh and published.get('status')=='queued',
            'Original fresh execution publication required for fork inventory')
        if origin['seq']>=event['seq']:continue
        require(run['status'] in TERMINAL and not run['needs_reconciliation']
            and run['settled_spend_nano_usd'] is not None and ledger[run['id']]['effective_hold']==0,
            'Fork requires settled inherited scientific and investigator work')
        parent_runs.append(run)
    # Revalidate the complete delivered session prefix at the actual fork,
    # rather than the latest head after unrelated parent investigation resumed.
    revisions=c.execute("SELECT * FROM events WHERE seq<? "
        "AND json_extract(payload,'$.result.branch_id')=? "
        "AND json_type(payload,'$.result.session_id')='text' "
        "AND json_type(payload,'$.result.version')='integer' "
        "AND json_type(payload,'$.result.artifact_sha256')='text' ORDER BY seq LIMIT 4097",
        (event['seq'],parent['id'])).fetchall()
    require(len(revisions)<=4096,'Complete inherited investigator prefix inventory')
    latest={}
    for row in revisions:
        item=_original_event(c,row)['result'];latest[item['session_id']]=(row,item)
    for row,item in latest.values():
        state,original=graph.investigators._proposal_state(c,item['session_id'],item['version'])
        require(original['seq']==row['seq'] and state['branch_id']==parent['id']
            and state['pending_provider'] is None and not state['conversation']['pending'],
            'Original parent delivery must be complete at fork boundary')
        # Catalog history guards do not authenticate ordinary visible artifacts.
        # Revalidate every inherited exposure's registered role and exact bytes.
        graph.investigators._evidence(c,state['conversation']['exposed_evidence'])
        graph.investigators._provider_history(c,state,settled=True)
        graph.investigators._settled_tools(c,state)
    prior=c.execute("SELECT * FROM events WHERE seq<? AND kind IN "
        "('execution.settled','remote.catalog.checkpoint_published') ORDER BY seq LIMIT 4097",
        (event['seq'],)).fetchall()
    require(len(prior)<=4096,'Complete bounded pre-fork provenance')
    material=[(row,_original_event(c,row)) for row in prior]
    settled={payload['execution_id']:payload['actual_cost_nano_usd']
        for row,payload in material if row['kind']=='execution.settled'}
    require(all(settled.get(run['id'])==run['settled_spend_nano_usd'] for run in parent_runs),
        'Original financial settlement must precede branch creation')
    return event,parent_runs,material


def _branch(runtime,c,group,graph,sessions,checkpoint_model_id):
    actual={graph.investigators._load(c,sid)[0]['branch_id'] for sid in sessions.values()}
    require(len(actual)==1,'All group sessions belong to the exact branch slot')
    branch_id=next(iter(actual));branch=runtime._row(c,'branches',branch_id);slot=group['branch']
    if slot['kind']=='existing':
        require(branch_id==slot['branch_id'] and checkpoint_model_id is None,'Exact existing branch')
        return branch_id
    require(branch['parent_branch_id']==slot['parent_branch_id'],'Original child branch relation')
    from . import finite_stage_preparation_v3 as base
    p=base._policy(runtime,c);entry=base._bindings(runtime,c,p).get(slot['checkpoint_stage_id'])
    require(entry is not None,'Fork checkpoint stage not yet consumed')
    model=graph.models.require_model(c,checkpoint_model_id)
    # Exact catalog anchor, never checkpoint bytes or terminal-status-only permission.
    publication_id=runtime._meta(c,'remote.catalog.model.v1:'+checkpoint_model_id)
    publication=graph.models._publication(c,publication_id)
    effect=graph.models.acceptance.require_accepted(c,publication['arguments']['acceptance_id'],use='effect')
    require(effect['intent']['request']['binding']['execution_id']==entry['binding']['execution_id']
        and publication['model_id']==checkpoint_model_id,
        'Fork requires the exact original stage checkpoint catalog anchor')
    parent=runtime._row(c,'branches',slot['parent_branch_id'])
    require(parent['question_id']==branch['question_id'] and model is not None,'Original fork question/checkpoint')
    event,parent_runs,prior=_inherited_parent_work(runtime,c,parent,branch_id,graph)
    require(any(e['kind']=='remote.catalog.checkpoint_published'
        and payload.get('result',{}).get('publication_id')==publication_id
        and payload.get('result',{}).get('model_id')==checkpoint_model_id for e,payload in prior),
        'Original catalog checkpoint publication must precede branch creation')
    return branch_id


def _generation_shape(value,role):
    fields={'schema','operation_id','execution_id','attempt_id','release_id','release_sha256','role',
        'legacy_target_sha256','authenticated_target_sha256','workspace_id','app_name','environment_name',
        'app_id','function_id','definition_id','configured_image_id','base_oci','profile_sha256',
        'configuration_sha256','lifetime_sha256','identity_receipt_sha256','deployment_receipts_sha256',
        'generation_capture_sha256','observer_identity','source_sha256'}
    require(type(value) is dict and set(value)==fields
        and value['schema']=='fixed-role-current-generation/1' and value['role']==role,
        'Closed source-owned current generation fact')
    for key in ('release_sha256','legacy_target_sha256','authenticated_target_sha256','profile_sha256',
                'configuration_sha256','lifetime_sha256','identity_receipt_sha256',
                'deployment_receipts_sha256','generation_capture_sha256'):
        require_digest(value[key])
    for key in ('operation_id','execution_id','attempt_id','release_id','workspace_id','app_name',
                'environment_name','app_id','function_id','definition_id','configured_image_id','base_oci'):
        require(type(value[key]) is str and 0<len(value[key].encode())<=1024
                and all(ch.isprintable() for ch in value[key]),'Bounded current generation identity')
    pin=value['observer_identity']
    require(type(pin) is dict and set(pin)=={'account_scope_sha256','worker_release_sha256',
        'deployment_id','function_id','image'},'Exact original observer identity shape')
    require_digest(pin['account_scope_sha256']);require_digest(pin['worker_release_sha256'])
    require(pin['deployment_id']==value['app_id'] and pin['function_id']==value['function_id']
            and pin['image']==value['base_oci'],'Actual configured observer identity differs')
    require(type(value['source_sha256']) is dict and value['source_sha256']
            and len(canonical_json(value))<=2*1024*1024,'Bounded genuine generation source closure')


def _current_roles(runtime,c,root,group,generation,graph):
    from . import finite_stage_preparation_v3 as base
    from .fixed_role_configured_generation_v1 import FixedRoleConfiguredGeneration
    with base._LOCK:pair=base._REGISTRY.get(runtime)
    require(pair is not None and type(generation) is FixedRoleConfiguredGeneration
            and pair[4] is generation and generation.runtime is runtime,
            'Exact registered source-owned configured generation producer')
    values=base._bindings(runtime,c,base._policy(runtime,c));result={}
    for observer,role in (('structural_checkpoint','training'),('development_evaluation','evaluation')):
        stage=values.get(group['roles'][observer])
        require(stage is not None and stage['binding']['kind']=='configured_generation'
                and stage['binding']['scope']=={'role':role},'Exact predeclared configured role stage')
        bound=stage['binding'];fact=generation.current(c,bound['execution_id'])
        _generation_shape(fact,role)
        require(all(fact[k]==bound[k] for k in ('execution_id','attempt_id','release_id','release_sha256')),
                'Current configured generation differs from genuine consumed stage')
        # The declared legacy account scope remains in the original observer
        # identity. Workspace authentication is a distinct parent-owned fact.
        pin=graph.configuration()['observer_pins'][observer]['deployment_identity']
        require(canonical_json(pin)==canonical_json(fact['observer_identity']),
                'Original observer pin differs from authenticated configured generation')
        result[observer]=json.loads(canonical_json(fact))
    require(len({v['execution_id'] for v in result.values()})==2
            and len({v['authenticated_target_sha256'] for v in result.values()})==2,
            'Two distinct consumed roles and authenticated targets required')
    return result


def _candidate(runtime,c,root,group,generation,sessions,checkpoint_model_id):
    require(not set(sessions.values()) & {b['session_id'] for b in root['director_batches']},
        'Enrolled director cannot be resolved into scientific group')
    from . import finite_stage_preparation_v3 as base
    require(group['source_sha256']==sources(),'Predeclared sources changed')
    with base._LOCK:pair=base._REGISTRY.get(runtime)
    require(pair is not None and pair[1] is not None and pair[2] is not None,
        'Complete original science and owner graph required before activation')
    science,assembly=pair[1:3];graph=assembly._graph
    require(science.admission.director is graph.director and science.admission.followup.models is graph.models,
        'Exact same graph scientific collaborators')
    config=assembly._validated(c);binding=graph.binding()
    require(config['human_session_id']==group['human_session_id']
        and graph_blueprint(graph.configuration())==group['graph_blueprint'], 'Exact predeclared graph and owner blueprint')
    slots={s['id']:s for s in group['sessions']}
    require(type(sessions) is dict and set(sessions)==set(slots)
        and all(type(sid) is str for sid in sessions.values()) and len(set(sessions.values()))==len(sessions)
        and set(sessions.values())=={config['discussion_session_id'],*config['worker_session_ids']},
        'Complete exact original assembly session slots')
    for slot,sid in sessions.items():
        state,_=graph.investigators._load(c,sid)
        require(assembly._purpose(sid)==slots[slot]['purpose'] and state['conversation']['route_name']==slots[slot]['route_name'],
            'Immutable original session purpose/route')
    branch_id=_branch(runtime,c,group,graph,sessions,checkpoint_model_id)
    generations=_current_roles(runtime,c,root,group,generation,graph)
    science_release=science._release(c);resolved={}
    for stage in root['stages']:
        if stage.get('group_id')!=group['id']:continue
        value=json.loads(canonical_json(stage));value['branch_id']=branch_id
        if stage['kind']=='provider_turn':
            value['scope'].update(assembly_sha256=assembly._configuration_sha256,session_id=sessions[stage['session_slot']])
        elif stage['kind'] in ('training','evaluation'):
            require(stage['release_id']==science._release_id and stage['release_sha256'] in (None,digest(science_release)), 'Exact source-only scientific claim')
            value['release_sha256']=digest(science_release)
        else:
            require(pair[3] is not None,'Original bootstrap collaborator not yet available')
            require(stage['release_id']==pair[3]._release_id,'Exact bootstrap release ID')
            require(stage['release_sha256'] in (None,pair[3]._release_sha),
                'Concrete bootstrap release cannot be replaced during activation')
            value['release_sha256']=pair[3]._release_sha
        base._release(runtime,c,value);resolved[stage['id']]=value
    return dict(schema='finite-stage-activation/2',root_sha256=digest(root),group_sha256=digest(group),
        source_sha256=sources(),generations=generations,
        graph_binding=binding,assembly_sha256=assembly._configuration_sha256,sessions=sessions,
        branch_id=branch_id,checkpoint_model_id=checkpoint_model_id,resolved_stages=resolved,
        scientific_claim=dict(release_id=science._release_id,release_sha256=digest(science_release),binding_kind='source_only'),
        observed_head=runtime._head(c),dispatch_authorized=False,authority_changed=False)


def activate(runtime,group_id,*,generation,sessions,checkpoint_model_id=None,expected_head,command_id):
    from . import finite_stage_preparation_v3 as base
    from .fixed_role_configured_generation_v1 import FixedRoleConfiguredGeneration
    require(type(runtime) is Runtime and type(generation) is FixedRoleConfiguredGeneration
            and generation.runtime is runtime,'Exact source-owned generation and Runtime')
    with base._LOCK:pair=base._REGISTRY.get(runtime)
    require(pair is not None and pair[4] is generation,'Registered generation collaborator required')
    generation._closed()
    _identifier(group_id);_identifier(command_id);require_digest(expected_head)
    sessions=json.loads(canonical_json(sessions))
    payload=dict(group_id=group_id,sessions=sessions,checkpoint_model_id=checkpoint_model_id)
    # Cached publication is historical only, never refreshed current evidence.
    with runtime._read() as c:
        p=base._policy(runtime,c);require(p is not None,'Installed immutable blueprint required')
        group=normalize_groups(p['root']['groups']).get(group_id);require(group is not None,'Unknown activation group')
        cached=c.execute('SELECT request_hash FROM commands WHERE id=?',(command_id,)).fetchone()
        if cached is not None:
            require(cached[0]==digest(dict(kind=KIND,payload=payload)),'Activation command ID collision')
            retained(runtime,c,p['root'],group_id)
    def replay_only(c):raise AssertionError('Cached activation cannot execute again')
    if cached is not None:return runtime._mutate(KIND,payload,replay_only,expected_head=expected_head,command_id=command_id)
    def action(c):
        require(base._policy(runtime,c)==p and runtime._meta(c,PREFIX+group_id) is None,
                'Immutable group already activated or root changed')
        require(not runtime._meta(c,'paused'),'Unpaused activation required')
        body=_candidate(runtime,c,p['root'],group,generation,sessions,checkpoint_model_id)
        require(canonical_json(_current_roles(runtime,c,p['root'],group,generation,pair[2]._graph))
                ==canonical_json(body['generations']),'Current generation changed during activation')
        record=dict(body=body,payload=payload,command_id=command_id)
        with base._LOCK:_COMMITTING[runtime]=(c,record)
        c.execute('INSERT INTO meta VALUES(?,?)',(PREFIX+group_id,canonical_json(record).decode()))
        return dict(group_id=group_id,activation_sha256=digest(body),dispatch_authorized=False,authority_changed=False)
    try:return runtime._mutate(KIND,payload,action,expected_head=expected_head,command_id=command_id)
    finally:
        with base._LOCK:_COMMITTING.pop(runtime,None)


def after(runtime,c,previous):
    """Fixed writer hook: arbitrary original actions cannot manufacture activation."""
    prior=previous['activations'];now=rows(c)
    if now==prior:return
    from . import finite_stage_preparation_v3 as base
    with base._LOCK:commit=_COMMITTING.get(runtime)
    require(previous['kind']==KIND and commit is not None and commit[0] is c, 'Only fixed activation action may publish')
    record=commit[1];key=PREFIX+record['payload']['group_id']
    require(key not in prior and now=={**prior,key:canonical_json(record).decode()}
        and record['payload']==previous['payload'] and record['command_id']==previous['command_id'],
        'One exact group publication only')
    require(base.contract.before(runtime,c)==previous['state'], 'Activation cannot change work, holds or budget')
