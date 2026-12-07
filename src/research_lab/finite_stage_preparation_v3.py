"""Fixed same-transaction preparation hooks; Runtime adoption is separate.

Call before before replay, after after action, finalize after actual event and
command publication and before commit. No callbacks, claim or send authority.
"""
import json
import threading
from weakref import WeakKeyDictionary
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime, TERMINAL
from . import finite_stage_allocation_v3 as contract
from .control_allocation_v3 import POLICY as OLD_POLICY, _publication
from .deployment_control_v1 import DeploymentControl
from .scientific_worker_claim_v1 import ScientificWorkerClaim
from .source_phase import source_map

POLICY = 'finite.stage.root.v4'
BINDING = 'finite.stage.binding.v4:'
INVERSE = 'finite.stage.inverse.v4:'
INSTALL = 'finite.stage.root.installed.v4'
PREPARATIONS = {'deployment.control.prepared.v1', 'remote.intervention.prepared',
                'remote.evaluation.followup.prepared','execution.submitted','modal.deployment.prepared',
                'fixed.role.generation.prepared.v1'}
PREDECESSOR_POLICY='finite.stage.root.v1'
PREDECESSOR_V2='finite.stage.root.v2'
PREDECESSOR_V3='finite.stage.root.v3'
_REGISTRY = WeakKeyDictionary()
_INSTALLING = WeakKeyDictionary()
_LOCK = threading.RLock()


def _role(kind):
    return {'deployment.control.prepared.v1':'phase_a','remote.intervention.prepared':'training',
            'remote.evaluation.followup.prepared':'evaluation','execution.submitted':'provider_turn',
            'modal.deployment.prepared':'bootstrap_phase_b',
            'fixed.role.generation.prepared.v1':'configured_generation'}[kind]


def _writer_publication(c,previous,result):
    """Exact Runtime event/receipt join, including nested original result heads.

    The original writer embeds the action result in its event, then replaces
    only the outer response head. No inner head is relabelled as this event.
    Typed new-execution publications are additionally checked by _publication.
    """
    row=c.execute('SELECT * FROM events WHERE hash=?',(result['head'],)).fetchone()
    require(row is not None and row['kind']==previous['kind'] and row['previous_hash']==previous['head'],
            'Exact original event identity')
    payload=json.loads(row['payload'])
    require(type(payload.get('result')) is dict and payload=={**previous['payload'],'result':payload['result']}
            and result=={**payload['result'],'head':row['hash']},'Original action/response result join changed')
    raw=dict(seq=row['seq'],id=row['id'],kind=row['kind'],payload=payload,
             previous_hash=row['previous_hash'],created_at=row['created_at'])
    require(digest(raw)==row['hash'],'Original writer event hash changed')
    if previous['command_id'] is not None:
        command=c.execute('SELECT * FROM commands WHERE id=?',(previous['command_id'],)).fetchone()
        require(command is not None and command['request_hash']==digest(dict(kind=previous['kind'],payload=previous['payload']))
                and json.loads(command['response'])==result,'Original writer command receipt changed')


def sources():
    from .finite_director_continuation_v1 import sources as director_sources
    return {**contract.sources(), **director_sources(), **source_map(Path(__file__).parent,
        ('finite_stage_preparation_v3.py','finite_provider_submission_v2.py'))}


def register(runtime, *, control=None, science=None, assembly=None, bootstrap=None, generation=None):
    """Bind exact in-memory collaborators; this does not install DB authority."""
    require(type(runtime) is Runtime, 'Exact Runtime required')
    require(any(x is not None for x in (control,science,assembly,bootstrap,generation)), 'Genuine producer required')
    require(control is None or type(control) is DeploymentControl and control.runtime is runtime,
            'Exact same-runtime control required')
    require(science is None or type(science) is ScientificWorkerClaim and science.runtime is runtime,
            'Exact same-runtime scientific claim graph required')
    from .onesesh_assembly_v1 import OneSeshAssembly
    require(assembly is None or type(assembly) is OneSeshAssembly and assembly._graph.runtime is runtime,
            'Exact same-runtime owner assembly required')
    if bootstrap is not None:
        from scientific_bootstrap_admin_v1 import BootstrapAdministration
        require(type(bootstrap) is BootstrapAdministration and bootstrap.runtime is runtime,
                'Exact original bootstrap administrator required')
    if generation is not None:
        from .fixed_role_configured_generation_v1 import FixedRoleConfiguredGeneration
        require(type(generation) is FixedRoleConfiguredGeneration and generation.runtime is runtime,
                'Exact same-runtime configured generation producer required')
    value = (control, science, assembly, bootstrap, generation)
    with _LOCK:
        old = _REGISTRY.get(runtime)
        require(old is None or old == value, 'Immutable graph registration')
        require(old is not None or len(_REGISTRY) < 64, 'Registration bound exceeded')
        _REGISTRY[runtime] = value


def _producer(runtime, stage):
    with _LOCK: pair = _REGISTRY.get(runtime)
    require(pair is not None, 'No registered genuine preparation graph')
    producer = pair[{'phase_a':0,'training':1,'evaluation':1,'provider_turn':2,'bootstrap_phase_b':3,
                     'configured_generation':4}[stage['kind']]]
    require(producer is not None, 'Missing exact producer')
    return producer


def _generation_call(runtime,kind,payload,command_id):
    """Fixed source-owned producer rendezvous, before any cached response."""
    from .fixed_role_configured_generation_v1 import FixedRoleConfiguredGeneration, _CALL
    with _LOCK:pair=_REGISTRY.get(runtime)
    value=_CALL.get()
    require(pair is not None and type(pair[4]) is FixedRoleConfiguredGeneration
            and pair[4].runtime is runtime and value is not None and value[0] is pair[4]
            and value[1]==kind and canonical_json(value[2])==canonical_json(payload)
            and value[3]==command_id,'Exact registered configured-generation call required')
    pair[4]._closed()


def _release(runtime, c, stage):
    p = _producer(runtime, stage)
    if stage['kind']=='configured_generation':
        p._release(c,stage['release_id'],stage['release_sha256'])
    elif type(p) is DeploymentControl:
        p._admitted(c, stage['release_id'], stage['release_sha256'])
    elif stage['kind']=='provider_turn':
        from .finite_provider_submission_v2 import scope
        scope(p,c,stage)
    elif stage['kind']=='bootstrap_phase_b':
        require(p._release_id==stage['release_id'] and p._release_sha==stage['release_sha256'],
                'Bootstrap administration release differs')
        p._release(c)
        from .deployment_capacity_v1 import POLICY_KEY
        require(runtime._meta(c,POLICY_KEY) is None,
                'Generic-deployment-denying capacity policy cannot admit bootstrap B')
    else:
        require(p._release_id == stage['release_id'] and p._release_sha256 == stage['release_sha256'],
                'Scientific release differs from stage')
        p._release(c)
    return p


def _bindings(runtime, c, policy):
    rows = c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT 65',
                     (len(BINDING), BINDING)).fetchall()
    require(len(rows) <= 64, 'Binding bound exceeded')
    values = {row['key'][len(BINDING):]: json.loads(row['value']) for row in rows}
    stages = {s['id']:s for s in policy['root']['stages']}
    require(set(values) <= set(stages), 'Unknown persisted stage')
    expected = {}
    for sid, value in values.items():
        require(type(value) is dict and set(value) == {'binding','publication'}, 'Closed binding record')
        b = value['binding']; pub = value['publication']
        require(b['stage_id'] == sid and b['root_sha256'] == digest(policy['root']), 'Bound root changed')
        from .finite_stage_activation_v2 import resolve
        stage,activation_sha=resolve(runtime,c,policy['root'],stages[sid])
        require(all(b[k]==stage[k] for k in ('kind','branch_id','release_id','release_sha256'))
            and b.get('scope')==stage.get('scope') and b.get('activation_sha256')==activation_sha,
            'Exact activated stage membership changed')
        require(type(pub) is dict and set(pub) == {'kind','payload','command_id','result'}, 'Closed publication')
        _publication(c, pub['kind'], pub['payload'], pub['command_id'], pub['result'])
        require(pub['kind'] in PREPARATIONS and pub['result']['execution_id'] == b['execution_id']
                and pub['result']['attempt_id'] == b['attempt_id'], 'Published identity changed')
        for field in ('execution_id','attempt_id','spec_id'):
            key = INVERSE+field+':'+digest(b[field])
            require(key not in expected, 'Inverse collision')
            expected[key] = dict(stage_id=sid, value=b[field], root_sha256=b['root_sha256'])
    actual = c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? LIMIT 193',
                       (len(INVERSE),INVERSE)).fetchall()
    require(len(actual)<=192 and {x['key']:json.loads(x['value']) for x in actual} == expected,
            'Exact inverse indexes required')
    return values


def _policy(runtime,c):
    p=runtime._meta(c,POLICY)
    require(all(runtime._meta(c,k) is None for k in (PREDECESSOR_POLICY,PREDECESSOR_V2,PREDECESSOR_V3)),
            'Predecessor stage root cannot be adopted or reset')
    if p is None:return None
    require(type(p) is dict and set(p)=={'schema','root','baseline','baseline_head',
        'authority','source_sha256','command_id'} and p['schema']=='finite-stage-preparation/4',
        'Closed stage root required')
    contract.normalize(p['root'])
    require(runtime._meta(c,OLD_POLICY) is None, 'Old allocation cannot coexist')
    require(p['source_sha256']==sources() and p['authority']==runtime._meta(c,'authority'),
            'Root sources or original authority changed')
    _publication(c,INSTALL,dict(root=p['root']),p['command_id'],p)
    return p


def _accounting(runtime,c,old,new):
    """No covert lease/worker/settlement changes. Original evidence stays visible.

    This does not replace the original receipt/artifact validators. It constrains
    actual row deltas; kind labels alone never authorize a transition.
    """
    added=[v for k,v in new['outcomes'].items() if k not in old['outcomes']]
    for aid,a in old['attempts'].items():
        now=new['attempts'].get(aid);require(now is not None,'Attempt removed')
        require(now['worker_id']==a['worker_id'] and now['lease_expires_at']==a['lease_expires_at'],
                'No unimplemented claim/lease mutation')
        if now['status']!=a['status']:
            require(any(o['attempt_id']==aid and o['status']==now['status'] and not o['anomaly'] for o in added),
                    'Status changed without outcome evidence')
        if now['settled']!=a['settled']:
            run=new['executions'][a['execution_id']]
            require(a['settled']==0 and now['settled']==1 and run['status'] in TERMINAL
                    and not run['needs_reconciliation'] and run['reservation_nano_usd']==0
                    and type(run['settled_spend_nano_usd']) is int,
                    'Settlement requires original terminal accounting')
    for eid,run in old['executions'].items():
        now=new['executions'].get(eid);require(now is not None,'Execution removed')
        settled=now['settled_spend_nano_usd']!=run['settled_spend_nano_usd'] or (
            now['reservation_nano_usd']==0 and run['reservation_nano_usd']!=0)
        if settled:
            cost=now['settled_spend_nano_usd'];prior=run['settled_spend_nano_usd'] or 0
            require(type(cost) is int and cost>=prior and now['status'] in TERMINAL
                    and not now['needs_reconciliation'] and now['reservation_nano_usd']==0
                    and all(a['settled']==1 and a['status'] in TERMINAL for a in new['attempts'].values() if a['execution_id']==eid)
                    and cost>=runtime._known_costs(c).get(eid,0)
                    and cost-prior<=old['ledger'][eid]['effective_hold'], 'Original settlement bounds required')
        elif now['reservation_nano_usd']!=run['reservation_nano_usd']:
            require(now['reservation_nano_usd']==max(run['reservation_nano_usd'],run['original_reservation_nano_usd'])
                    and now['needs_reconciliation'] and any(o['anomaly'] and new['attempts'][o['attempt_id']]['execution_id']==eid for o in added),
                    'Only evidenced anomaly restores hold')
        if now['status']!=run['status'] or now['accepted_result_id']!=run['accepted_result_id'] or now['needs_reconciliation']!=run['needs_reconciliation']:
            require(any(new['attempts'][o['attempt_id']]['execution_id']==eid for o in added),
                    'Execution outcome change requires new evidence')


def install(runtime, root, *, expected_head, command_id):
    root,_=contract.normalize(root);require_digest(expected_head)
    require(type(command_id) is str and bool(command_id.strip()),'Command required')
    def action(c):
        with _LOCK: require(_INSTALLING.get(runtime) is c, 'Fixed Runtime hooks not participating')
        require(runtime._meta(c,POLICY) is None and runtime._meta(c,OLD_POLICY) is None
                and all(runtime._meta(c,k) is None for k in (PREDECESSOR_POLICY,PREDECESSOR_V2,PREDECESSOR_V3)),
                'No root reset or old-policy adoption')
        require(runtime._meta(c,'authority') is not None and not runtime._meta(c,'paused'),
                'Original authority and unpaused installation required')
        require(root['max_total_reservation_nano_usd'] <= runtime._budget(c)['released_nano_usd'],
                'Root ceiling exceeds original released authority')
        from .finite_stage_activation_v2 import validate_blueprints
        validate_blueprints(runtime,c,root)
        from .finite_director_continuation_v1 import validate_enrollment
        validate_enrollment(runtime,c,root)
        for stage in root['stages']:
            if 'group_id' not in stage:_release(runtime,c,stage)
        p=dict(schema='finite-stage-preparation/4',root=root,baseline=contract.before(runtime,c),
            baseline_head=runtime._head(c),authority=runtime._meta(c,'authority'),
            source_sha256=sources(),command_id=command_id)
        c.execute('INSERT INTO meta VALUES(?,?)',(POLICY,canonical_json(p).decode()))
        return p
    return runtime._mutate(INSTALL,dict(root=root),action,expected_head=expected_head,command_id=command_id)


def before(runtime,c,*,kind,payload,command_id):
    """Required before command replay. Absent policy is inert except install."""
    require(all(runtime._meta(c,k) is None for k in (PREDECESSOR_POLICY,PREDECESSOR_V2,PREDECESSOR_V3)),
            'Predecessor stage root requires its exact historical runtime')
    if kind in ('fixed.role.generation.prepared.v1','fixed.role.generation.claimed.v1'):
        require(runtime._meta(c,POLICY) is not None,'Configured generation requires installed finite root')
        _generation_call(runtime,kind,payload,command_id)
    if runtime._meta(c,POLICY) is None and kind!=INSTALL:
        return None  # Preserve existing private Runtime views when policy absent.
    require(type(runtime) is Runtime,'Exact Runtime required for installed stage policy')
    with _LOCK:_INSTALLING[runtime]=c if kind==INSTALL else None
    p=_policy(runtime,c)
    if p is None:
        if kind!=INSTALL:return None
        require(type(payload) is dict and set(payload)=={'root'},'Closed installation payload')
        root,_=contract.normalize(payload['root'])
        return dict(install=True,state=contract.before(runtime,c),root=root,
            head=runtime._head(c),authority=runtime._meta(c,'authority'),command_id=command_id)
    require(kind!=INSTALL or payload==dict(root=p['root']), 'No replacement root')
    state=contract.before(runtime,c);stored=_bindings(runtime,c,p)
    from . import finite_director_continuation_v1 as director
    director_call=director.call(runtime,kind,payload,command_id)
    if director_call is not None:
        require(director.selected(runtime,c,p['root'],director_call.executor,
            director_call.preparation['session_id']) is not None,'Exact writer-enrolled director required before replay')
        director.enroll(runtime,c,kind=kind,payload=payload,command_id=command_id)
    directors=director.bindings(runtime,c,p)
    director_rows=director._rows(c,director.PREFIX)
    if kind=='execution.submitted' and any(v['command_id']==command_id for v in director_rows.values()):
        require(director_call is not None,'Consumed director submission requires its owner route before replay')
    bindings={k:v['binding'] for k,v in stored.items()}
    contract.after(p['root'],p['baseline'],state,state,bindings,bindings,old_directors=directors,directors=directors)
    from .finite_stage_activation_v2 import rows
    activations=rows(c)
    require(set(activations)<={'finite.stage.activation.v2:'+g['id'] for g in p['root']['groups']}, 'No undeclared activation group')
    return dict(policy=p,state=state,stored=stored,kind=kind,activations=activations,
                directors=directors,director_rows=director_rows,director_call=director_call,
                payload=json.loads(canonical_json(payload)),command_id=command_id,head=runtime._head(c))


def after(runtime,c,previous):
    """Validate prepublication delta. New preparation remains provisional."""
    if previous is None:
        require(all(runtime._meta(c,k) is None for k in (POLICY,PREDECESSOR_POLICY,PREDECESSOR_V2,PREDECESSOR_V3)),
                'Unverified policy appearance')
        return
    if previous.get('install'):
        p=runtime._meta(c,POLICY)
        require(p==dict(schema='finite-stage-preparation/4',root=previous['root'],
            baseline=previous['state'],baseline_head=previous['head'],authority=previous['authority'],
            source_sha256=sources(),command_id=previous['command_id']), 'Exact root installation required')
        require(runtime._meta(c,OLD_POLICY) is None and contract.before(runtime,c)==previous['state']
                and runtime._head(c)==previous['head'] and runtime._meta(c,'authority')==previous['authority'],
                'Installation changed prior state')
        require(previous['authority'] is not None and not runtime._meta(c,'paused'), 'Installation authority/pause')
        require(previous['root']['max_total_reservation_nano_usd']<=runtime._budget(c)['released_nano_usd'],
                'Root ceiling exceeds original authority')
        require(c.execute('SELECT 1 FROM meta WHERE substr(key,1,?)=? OR substr(key,1,?)=? LIMIT 1',
            (len(BINDING),BINDING,len(INVERSE),INVERSE)).fetchone() is None,
            'No preexisting or installation-time binding adoption')
        from .finite_stage_activation_v2 import validate_blueprints,rows
        validate_blueprints(runtime,c,previous['root'])
        from .finite_director_continuation_v1 import validate_enrollment,_rows,PREFIX
        validate_enrollment(runtime,c,previous['root'])
        require(not _rows(c,PREFIX),'Root cannot adopt prior director turns')
        require(not rows(c),'Installation cannot adopt prior activation')
        for stage in previous['root']['stages']:
            if 'group_id' not in stage:_release(runtime,c,stage)
        return
    require(runtime._meta(c,POLICY)==previous['policy'],'Root immutable')
    require(runtime._head(c)==previous['head'] and runtime._meta(c,'authority')==previous['policy']['authority'],
            'Action cannot rewrite publication head or root authority')
    require(_bindings(runtime,c,previous['policy'])==previous['stored'],'Bindings changed before publication')
    from .finite_stage_activation_v2 import after as activation_after, available,resolve
    activation_after(runtime,c,previous)
    state=contract.before(runtime,c)
    _accounting(runtime,c,previous['state'],state)
    new=set(state['executions'])-set(previous['state']['executions'])
    from . import finite_director_continuation_v1 as director
    current_rows=director._rows(c,director.PREFIX)
    for batch in previous['policy']['root']['director_batches']:
        director._not_worker(runtime,c,batch['session_id'],previous['policy']['root'])
    require(all(current_rows.get(k)==v for k,v in previous['director_rows'].items()),'Director records immutable')
    if previous['director_call'] is not None:
        require(len(new)==1 and set(current_rows)-set(previous['director_rows'])=={director.PREFIX+next(iter(new))},
            'Exactly one genuine director preparation required')
        require(not runtime._meta(c,'paused') and runtime._budget(c)['available_nano_usd']>=0,'Director original pause/budget')
        now=director.bindings(runtime,c,previous['policy'],pending=next(iter(new)))
        bindings={k:v['binding'] for k,v in previous['stored'].items()}
        contract.after(previous['policy']['root'],previous['policy']['baseline'],previous['state'],state,bindings,bindings,
            old_directors=previous['directors'],directors=now)
        return
    require(current_rows==previous['director_rows'],'Director record appeared outside exact original submission')
    require(director.bindings(runtime,c,previous['policy'])==previous['directors'],
        'Director preparation/plan custody changed')
    if new:
        require(len(new)==1 and previous['kind'] in PREPARATIONS and previous['command_id'] is not None,
                'Only one genuine preparation may create work')
        require(not runtime._meta(c,'paused') and runtime._budget(c)['available_nano_usd']>=0,
                'Original pause/budget gate')
        # Registration is required before allowing the original event to be built.
        kind=_role(previous['kind'])
        candidates=[resolve(runtime,c,previous['policy']['root'],s)[0] for s in previous['policy']['root']['stages']
            if s['kind']==kind and s['id'] not in previous['stored'] and available(runtime,c,previous['policy']['root'],s)]
        require(candidates,'No remaining stage')
        for stage in candidates:_release(runtime,c,stage)
    else:
        bindings={k:v['binding'] for k,v in previous['stored'].items()}
        contract.after(previous['policy']['root'],previous['policy']['baseline'],previous['state'],state,bindings,bindings,
            old_directors=previous['directors'],directors=previous['directors'])


def finalize(runtime,c,previous,*,result):
    """After actual event+command insert, before sources.finish and commit."""
    if previous is None:return
    if previous.get('install'):
        _policy(runtime,c)
        with _LOCK:_INSTALLING[runtime]=None
        return
    p=previous['policy'];require(runtime._meta(c,POLICY)==p,'Root changed during publication')
    require(type(result) is dict and result.get('head')==runtime._head(c), 'Actual writer result head required')
    event=c.execute('SELECT previous_hash FROM events WHERE hash=?',(result['head'],)).fetchone()
    require(event is not None and event[0]==previous['head'], 'Exact original publication predecessor')
    _writer_publication(c,previous,result)
    state=contract.before(runtime,c);old={k:v['binding'] for k,v in previous['stored'].items()}
    new=set(state['executions'])-set(previous['state']['executions'])
    from . import finite_director_continuation_v1 as director
    directors=director.bindings(runtime,c,p)
    if previous['director_call'] is not None:
        require(len(new)==1 and result.get('execution_id')==next(iter(new)),'Actual director publication required')
        contract.after(p['root'],p['baseline'],previous['state'],state,old,old,
            old_directors=previous['directors'],directors=directors)
        return
    if not new:
        contract.after(p['root'],p['baseline'],previous['state'],state,old,old,
            old_directors=previous['directors'],directors=directors)
        from .finite_stage_activation_v2 import KIND,retained
        if previous['kind']==KIND:retained(runtime,c,p['root'],previous['payload']['group_id'])
        return
    eid=next(iter(new))
    require(result.get('execution_id')==eid and result.get('head')==runtime._head(c),
            'Actual newly published result required')
    kind=previous['kind'];payload=previous['payload'];command=previous['command_id']
    body={k:v for k,v in result.items() if k!='head'}
    _publication(c,kind,payload,command,body)
    role=_role(kind)
    origin=result['compilation_id' if role=='training' else 'followup_id'] if role in ('training','evaluation') else None
    # Deterministic first eligible stage; no caller stage selector or callback.
    matches=[]
    from .finite_stage_activation_v2 import available,resolve
    for stage in p['root']['stages']:
        if stage['kind']!=role or stage['id'] in old:continue
        if not available(runtime,c,p['root'],stage):continue
        stage,_=resolve(runtime,c,p['root'],stage)
        producer=_release(runtime,c,stage)
        value=contract.prepared(producer,c,execution_id=eid,origin_id=origin)
        if all(value[k]==stage[k] for k in ('kind','branch_id','release_id','release_sha256')) and value.get('scope')==stage.get('scope'):
            matches.append((stage,producer))
    require(matches,'No stage matches actual original preparation')
    stage,producer=matches[0]
    updated=contract.bind_candidate(p['root'],old,stage['id'],producer,c,execution_id=eid,origin_id=origin)
    contract.after(p['root'],p['baseline'],previous['state'],state,old,updated,
        old_directors=previous['directors'],directors=directors)
    binding=updated[stage['id']]
    record=dict(binding=binding,publication=dict(kind=kind,payload=payload,command_id=command,result=body))
    c.execute('INSERT INTO meta VALUES(?,?)',(BINDING+stage['id'],canonical_json(record).decode()))
    for field in ('execution_id','attempt_id','spec_id'):
        c.execute('INSERT INTO meta VALUES(?,?)',(INVERSE+field+':'+digest(binding[field]),canonical_json(
            dict(stage_id=stage['id'],value=binding[field],root_sha256=binding['root_sha256'])).decode()))
    _bindings(runtime,c,p)
