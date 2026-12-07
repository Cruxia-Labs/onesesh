"""Prospective finite-stage contracts. No installation, writer hook or send grant.

Binding values are candidates until an integrating producer persists them in its
original writer. This module never installs a policy or mutates a connection.
Dependency edges impose ordering only: original scientific validators still own
the accepted-parent, compilation, evaluation-policy and mode/plan proofs.
"""
import json
from pathlib import Path

from .contracts import canonical_json, digest, require
from .investigators import _identifier
from .runtime import Runtime
from .deployment_control_v1 import DeploymentControl, BINDING, deployment_identity
from .scientific_worker_claim_v1 import ScientificWorkerClaim
from .control_allocation_v3 import _publication
from .source_phase import source_map

BOUND = 4096
MONEY = 9_000_000_000_000_000_000
KINDS = {'phase_a', 'training', 'evaluation', 'provider_turn', 'bootstrap_phase_b', 'configured_generation'}


def sources():
    # Direct contract pins only, not an installable full producer closure.
    # Genuine producers independently authenticate their complete releases.
    return source_map(Path(__file__).parent, (
        'finite_stage_allocation_v3.py', 'control_allocation_v3.py',
        'deployment_control_v1.py', 'scientific_worker_claim_v1.py',
        'scientific_execution_admission_v1.py', 'contracts.py',
        'investigators.py', 'runtime.py', 'source_phase.py', 'finite_stage_activation_v2.py',
        'fixed_role_configured_generation_v1.py'))


def _money(value):
    require(type(value) is int and 0 < value <= MONEY, 'Positive bounded money required')


def normalize(value):
    """Closed root graph, without a renameable policy namespace or future IDs."""
    require(type(value) is dict and set(value) == {
        'schema', 'stages', 'groups', 'director_batches', 'max_total_reservation_nano_usd'}, 'Closed root required')
    require(value['schema'] == 'finite-stage-allocation/4', 'Unknown root schema')
    _money(value['max_total_reservation_nano_usd'])
    rows = value['stages']
    require(type(rows) is list and 0 < len(rows) <= 64, 'Finite stages required')
    from .finite_stage_activation_v2 import normalize_groups
    groups = normalize_groups(value['groups'])
    from .finite_director_continuation_v1 import normalize_batches
    batches=normalize_batches(value['director_batches'])
    seen = set()
    for row in rows:
        require(type(row) is dict and set(row) == {'id', 'kind', 'depends_on',
            'branch_id', 'release_id', 'release_sha256', 'max_reservation_nano_usd'} |
            ({'scope'} if row.get('kind') in ('provider_turn','bootstrap_phase_b','configured_generation') else set()) |
            ({'group_id'} if 'group_id' in row else set()) |
            ({'session_slot'} if 'group_id' in row and row.get('kind') == 'provider_turn' else set()),
            'Closed stage required')
        _identifier(row['id']); _identifier(row['release_id'])
        require(type(row['kind']) is str and row['kind'] in KINDS, 'Unsupported typed producer')
        from .contracts import require_digest
        if 'group_id' in row:_identifier(row['group_id'])
        group = groups.get(row.get('group_id'))
        require('group_id' not in row or group is not None and row['kind'] not in ('phase_a','configured_generation'), 'Exact deferred group required')
        if row['release_sha256'] is not None: require_digest(row['release_sha256'])
        else: require(group is not None and row['kind'] in ('training','evaluation','bootstrap_phase_b'), 'Only deferred original release identity')
        _money(row['max_reservation_nano_usd'])
        require(row['id'] not in seen, 'Stage reused')
        deps = row['depends_on']
        require(type(deps) is list and all(type(x) is str for x in deps)
                and len(deps) == len(set(deps)) and set(deps) <= seen,
                'Dependencies must be distinct earlier stages')
        if row['kind'] in ('phase_a','configured_generation'):
            require(row['branch_id'] is None, 'Deployment is not a scientific branch')
        elif row['branch_id'] is not None:
            _identifier(row['branch_id'])
        else:
            require(group is not None and group['branch']['kind'] == 'fork', 'Only declared fork branch can be unresolved')
        if group is not None:
            require(row['branch_id'] == group['branch'].get('branch_id'), 'Stage/group branch blueprint differs')
        if row['kind']=='configured_generation':
            require(type(row['scope']) is dict and set(row['scope'])=={'role'}
                    and row['scope']['role'] in ('training','evaluation'), 'Exact configured role scope')
        elif row['kind']=='provider_turn':
            scope=row['scope']
            require(type(scope) is dict and set(scope)=={'assembly_sha256','human_session_id','session_id','purpose'},
                    'Closed provider owner scope')
            if group is None:
                require_digest(scope['assembly_sha256']);_identifier(scope['session_id'])
            else:
                require(scope['assembly_sha256'] is None and scope['session_id'] is None
                    and scope['human_session_id'] == group['human_session_id'], 'Only declared owner/session fields unresolved')
                slots={s['id']:s for s in group['sessions']}
                _identifier(row['session_slot'])
                require(row['session_slot'] in slots and slots[row['session_slot']]['purpose']==scope['purpose'], 'Exact session slot purpose')
            _identifier(scope['human_session_id'])
            require(scope['purpose'] in ('discussion','worker'),'Exact provider purpose')
        elif row['kind']=='bootstrap_phase_b':
            scope=row['scope']
            require(type(scope) is dict and set(scope)=={'scientific_stage_id'}
                    and scope['scientific_stage_id'] in seen, 'Earlier scientific stage relation required')
            science=next(s for s in rows if s['id']==scope['scientific_stage_id'])
            require(science['kind'] in ('training','evaluation') and science['branch_id']==row['branch_id']
                    and science['id'] not in deps, 'B relates to claimed science, not completion dependency')
        seen.add(row['id'])
    for group in groups.values():
        require(all(sid in seen and next(s for s in rows if s['id']==sid)['kind']=='configured_generation'
                    and next(s for s in rows if s['id']==sid)['scope']=={'role':role}
                    for observer,role in (('structural_checkpoint','training'),('development_evaluation','evaluation'))
                    for sid in (group['roles'][observer],)), 'Group roles require exact configured generation slots')
        members=[s for s in rows if s.get('group_id')==group['id']]
        require(members and all(set(group['roles'].values()) <= set(s['depends_on']) for s in members),
                'Every group stage depends on both predeclared configured roles')
        if group['branch']['kind']=='fork':
            require(all(group['branch']['checkpoint_stage_id'] in s['depends_on'] for s in members),
                    'Fork group depends on its original parent checkpoint stage')
    # These are finite ceilings, not a reservation or authority release.
    require(sum(x['max_reservation_nano_usd'] for x in rows)
            +sum(x['max_total_reservation_nano_usd'] for x in batches)
            <= value['max_total_reservation_nano_usd'], 'Stage ceilings exceed root')
    require(not {s['scope']['session_id'] for s in rows if s['kind']=='provider_turn'}
            & {b['session_id'] for b in batches},'Director sessions cannot consume scientific provider slots')
    body = json.loads(canonical_json(value))
    return body, digest(body)


def before(runtime, c):
    """Bounded read snapshot on caller's connection; no nested read or mutation."""
    require(type(runtime) is Runtime, 'Exact runtime required')
    result = {}
    for table in ('executions', 'attempts', 'specifications', 'outcomes'):
        rows = c.execute('SELECT * FROM '+table+' ORDER BY id LIMIT 4097').fetchall()
        require(len(rows) <= BOUND, 'Refuse partial history')
        result[table] = {r['id']: dict(r) for r in rows}
    result['ledger'] = runtime._ledger(c)
    return result


def _original_prepared(producer, c, *, execution_id, origin_id=None):
    """Authenticate genuine queued preparation, not merely an admission sidecar.

    ScientificWorkerClaim._bound checks original compilation/followup publication,
    accepted plan, source releases, exact pointer/spec, branch and first attempt.
    It is intentionally not a historical validator and refuses mode exit.
    """
    require(type(producer) in (DeploymentControl, ScientificWorkerClaim),
            'Exact original producer required')
    r = producer.runtime
    run = r._row(c, 'executions', execution_id)
    attempts = c.execute('SELECT * FROM attempts WHERE execution_id=?', (execution_id,)).fetchall()
    require(len(attempts) == 1, 'No recovery attempt adoption')
    a = attempts[0]
    require(run['status'] == a['status'] == 'queued' and a['ordinal'] == 1
            and not a['settled'] and not run['needs_reconciliation']
            and run['replication_of'] is None and run['accepted_result_id'] is None
            and run['settled_spend_nano_usd'] is None
            and run['original_reservation_nano_usd'] == run['reservation_nano_usd']
            == a['reservation_nano_usd'], 'Untouched first preparation required')
    _money(run['reservation_nano_usd'])
    require(c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?', (a['id'],)).fetchone() is None,
            'Observed work cannot acquire a stage')
    if type(producer) is DeploymentControl:
        require(origin_id is None, 'No caller deployment origin override')
        b = r._meta(c, BINDING+execution_id)
        require(type(b) is dict, 'Original binding required')
        cap, release = producer._admitted(c, b['release_id'], b['release_sha256'])
        spec = producer.effects._spec(release['declaration'])
        require(spec['phase'] == 'A', 'Phase B unsupported')
        require(b == dict(execution_id=execution_id, attempt_id=a['id'],
            spec_id='spec_'+digest(spec), release_id=b['release_id'],
            release_sha256=b['release_sha256'], capability_sha256=digest(cap),
            **deployment_identity(spec)), 'Original binding differs')
        require(run['spec_id'] == b['spec_id'] and run['resource'] == 'deployment_control'
                and run['investigator_id'] is None
                and release['declaration']['reservation_nano_usd'] == run['reservation_nano_usd'],
                'Original deployment identity differs')
        # Locate the actual closed original preparation publication, not a caller ID.
        payload = dict(release_id=b['release_id'], release_sha256=b['release_sha256'])
        commands = c.execute('SELECT id FROM commands WHERE request_hash=? LIMIT 2',
            (digest(dict(kind='deployment.control.prepared.v1', payload=payload)),)).fetchall()
        require(len(commands) == 1, 'Unique original preparation command required')
        _publication(c, 'deployment.control.prepared.v1', payload, commands[0]['id'],
            dict(**b, status='queued', deduplicated=False, dispatch_authorized=False))
        producer._target_free(c, deployment_identity(spec), execution_id)
        kind, branch, rid, sha = 'phase_a', None, b['release_id'], b['release_sha256']
        provenance = b
    else:
        _identifier(origin_id)
        admitted = r._meta(c, 'scientific.execution.admission.v1:'+execution_id)
        require(type(admitted) is dict and admitted['role'] in ('training', 'evaluation'),
                'Scientific role required')
        kind = admitted['role']
        provenance = producer._bound(c, kind, origin_id, execution_id, 'finite-stage-validation')
        spec = json.loads(c.execute('SELECT body FROM specifications WHERE id=?', (run['spec_id'],)).fetchone()[0])
        branch = admitted['gate']['branch_id']
        rid, sha = producer._release_id, producer._release_sha256
    require(c.execute('SELECT body FROM specifications WHERE id=?', (run['spec_id'],)).fetchone()[0]
            == canonical_json(spec).decode(), 'Specification bytes changed')
    return dict(execution_id=execution_id, attempt_id=a['id'], spec_id=run['spec_id'],
        kind=kind, branch_id=branch, release_id=rid, release_sha256=sha,
        reservation_nano_usd=run['original_reservation_nano_usd'],
        provenance_sha256=digest(provenance))


def prepared(producer, c, *, execution_id, origin_id=None):
    from .fixed_role_configured_generation_v1 import FixedRoleConfiguredGeneration
    if type(producer) is FixedRoleConfiguredGeneration:
        require(origin_id is None,'Configured generation has no scientific origin selector')
        return producer.prepared(c,execution_id)
    if type(producer) in (DeploymentControl, ScientificWorkerClaim):
        return _original_prepared(producer,c,execution_id=execution_id,origin_id=origin_id)
    from .onesesh_assembly_v1 import OneSeshAssembly
    from .finite_provider_submission_v2 import prepared as provider_prepared
    if type(producer) is OneSeshAssembly:
        return provider_prepared(producer,c,execution_id)
    from scientific_bootstrap_admin_v1 import BootstrapAdministration, BINDING as ADMIN_BINDING
    require(type(producer) is BootstrapAdministration,'Exact registered typed producer required')
    r=producer.runtime
    rows=c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? LIMIT 65',
        (len(ADMIN_BINDING),ADMIN_BINDING)).fetchall()
    require(len(rows)<=64,'Bounded bootstrap associations')
    matches=[(x['key'][len(ADMIN_BINDING):],json.loads(x['value'])) for x in rows
        if json.loads(x['value']).get('execution_id')==execution_id]
    require(len(matches)==1,'Unique original bootstrap association')
    identifier,binding=matches[0];record=producer._record(c,identifier)
    value=producer._science(c,record,fresh=True)
    # Original prepare already authenticated the manifest and ownership in this
    # same writer. Recheck its retained identity without a second effect.
    producer._manifest(c,record,allow_binding=binding)
    exact,release,_=producer._effects._bound(c,execution_id,state='queued')
    require(exact==binding and release['declaration']==record['declaration']
            and record['declaration']['phase']=='B','Exact original B binding required')
    run=r._row(c,'executions',execution_id);a=r._row(c,'attempts',binding['attempt_id'])
    require(a['ordinal']==1 and run['replication_of'] is None and run['accepted_result_id'] is None
            and c.execute('SELECT COUNT(*) FROM attempts WHERE execution_id=?',(execution_id,)).fetchone()[0]==1,
            'Untouched first B attempt only')
    science_id=value['result']['execution_id']
    from .finite_stage_preparation_v3 import _policy, _bindings
    science=[(sid,v) for sid,v in _bindings(r,c,_policy(r,c)).items()
             if v['binding']['execution_id']==science_id]
    require(len(science)==1 and science[0][1]['binding']['kind'] in ('training','evaluation'),
            'Bootstrap requires existing exact scientific stage')
    sid,science_entry=science[0]
    return dict(execution_id=execution_id,attempt_id=a['id'],spec_id=run['spec_id'],
        kind='bootstrap_phase_b',branch_id=science_entry['binding']['branch_id'],
        release_id=producer._release_id,release_sha256=producer._release_sha,
        reservation_nano_usd=run['original_reservation_nano_usd'],
        provenance_sha256=digest(dict(identifier=identifier,binding=binding,record=record)),
        scope=dict(scientific_stage_id=sid),scientific_execution_id=science_id,bootstrap_identifier=identifier)


def bind_candidate(root, bindings, stage_id, producer, c, *, execution_id, origin_id=None):
    """Return a new immutable candidate map; does NOT persist or grant anything."""
    root, sha = normalize(root)
    require(type(bindings) is dict, 'Binding map required')
    stages = {x['id']: x for x in root['stages']}
    require(set(bindings) <= set(stages) and stage_id in stages, 'Unknown stage')
    value = dict(root_sha256=sha, stage_id=stage_id,
                 **prepared(producer, c, execution_id=execution_id, origin_id=origin_id))
    stage = stages[stage_id]
    if 'group_id' in stage:
        from .finite_stage_activation_v2 import resolve
        runtime=getattr(producer,'runtime',None) or producer._graph.runtime
        stage, activation_sha = resolve(runtime,c,root,stage)
        value['activation_sha256']=activation_sha
    require(value.get('scope')==stage.get('scope'),'Exact typed producer scope required')
    require(all(value[k] == stage[k] for k in ('kind', 'branch_id', 'release_id', 'release_sha256'))
            and value['reservation_nano_usd'] <= stage['max_reservation_nano_usd'],
            'Preparation outside stage')
    if stage_id in bindings:
        require(bindings[stage_id] == value, 'Immutable stage cannot be rebound')
        return json.loads(canonical_json(bindings))
    for other in bindings.values():
        require(other['root_sha256'] == sha and all(other[k] != value[k]
            for k in ('execution_id', 'attempt_id', 'spec_id')), 'Inverse identity already bound')
    for dep in stage['depends_on']:
        require(dep in bindings, 'Dependency not bound')
        runtime=getattr(producer,'runtime',None) or producer._graph.runtime
        run = runtime._row(c, 'executions', bindings[dep]['execution_id'])
        require(run['status'] == 'completed' and not run['needs_reconciliation']
                and run['accepted_result_id'] is not None, 'Dependency not operationally complete')
    if stage['kind']=='bootstrap_phase_b':
        linked=stage['scope']['scientific_stage_id']
        require(linked in bindings and value['scientific_execution_id']==bindings[linked]['execution_id'],
                'B must bind the exact consumed scientific stage')
        from .finite_stage_claim_v3 import require_fresh
        require_fresh(producer.runtime,c,bindings[linked]['execution_id'])
    return {**json.loads(canonical_json(bindings)), stage_id: value}


def after(root, baseline, previous, current, old_bindings, bindings, *, old_directors=None, directors=None):
    """Pure transition check. Requires an integrating writer to authenticate bindings.

    No caller predicate, policy installation, active-stage claim producer or SDK
    gate is provided. Claims are deliberately refused in this first primitive.
    Accounting evidence may increase exposure beyond caps; only new admission is
    capped. All consumed slots survive failures, settlement and unknown outcomes.
    """
    root, sha = normalize(root)
    old_directors={} if old_directors is None else old_directors
    directors={} if directors is None else directors
    require(set(old_directors)<=set(directors) and all(directors[k]==v for k,v in old_directors.items()),
        'Consumed director turns cannot change or reset')
    batches={v['id']:v for v in root['director_batches']}
    for eid,b in directors.items():
        require(b['execution_id']==eid and b['root_sha256']==sha and b['batch_id'] in batches,
            'Director root/batch changed')
        batch=batches[b['batch_id']];run=current['executions'][eid];a=current['attempts'][b['attempt_id']]
        require(b['kind']=='director_continuation' and b['branch_id']==batch['branch_id']
            and b['scope']==dict(session_id=batch['session_id']) and b['release_id']==batch['policy_id']
            and b['release_sha256']==batch['policy_sha256'] and run['resource']=='investigator'
            and run['investigator_id']==batch['session_id'] and run['spec_id']==b['spec_id']
            and a['execution_id']==eid and a['ordinal']==1
            and run['original_reservation_nano_usd']==a['reservation_nano_usd']==b['reservation_nano_usd'],
            'Director original identity changed')
        _money(b['reservation_nano_usd'])
        if eid not in old_directors:
            require(run['status']==a['status']=='queued' and not a['settled'] and not run['needs_reconciliation']
                and run['accepted_result_id'] is None and run['settled_spend_nano_usd'] is None
                and run['replication_of'] is None and run['reservation_nano_usd']==b['reservation_nano_usd']
                and not any(o['attempt_id']==a['id'] for o in current['outcomes'].values()),
                'Only untouched new director reservation may consume a turn')
    for batch in batches.values():
        turns=[v for v in directors.values() if v['batch_id']==batch['id']]
        require(len(turns)<=batch['max_turns'] and sum(v['reservation_nano_usd'] for v in turns)
                <=batch['max_total_reservation_nano_usd'],'Director batch ceiling exceeded')
    stages = {x['id']: x for x in root['stages']}
    require(set(old_bindings) <= set(bindings) <= set(stages), 'No removal/reset of slots')
    require(all(bindings[k] == v for k,v in old_bindings.items()), 'Binding changed')
    for key in ('execution_id', 'attempt_id', 'spec_id'):
        require(len({b[key] for b in bindings.values()}) == len(bindings), 'Inverse collision')
    for sid,b in bindings.items():
        require(b['root_sha256'] == sha and b['stage_id'] == sid, 'Root identity changed')
        stage = stages[sid]
        require(all(stage[k] is None or b[k] == stage[k] for k in ('kind', 'branch_id', 'release_id', 'release_sha256')),
                'Stage producer changed')
        if 'group_id' not in stage:
            require(b.get('scope')==stage.get('scope') and 'activation_sha256' not in b,'Typed stage scope changed')
        else:
            from .contracts import require_digest
            require_digest(b.get('activation_sha256'))
            if stage['kind']=='provider_turn':
                require(all(b['scope'][key]==stage['scope'][key] for key in ('human_session_id','purpose')), 'Owner/purpose cannot change')
        _money(b['reservation_nano_usd'])
        require(b['reservation_nano_usd'] <= stage['max_reservation_nano_usd'], 'Stage ceiling exceeded')
        run = current['executions'][b['execution_id']]
        a = current['attempts'][b['attempt_id']]
        require(run['spec_id'] == b['spec_id'] and a['execution_id'] == run['id']
                and a['ordinal'] == 1 and run['original_reservation_nano_usd'] == b['reservation_nano_usd'],
                'Bound identity changed')
        if sid not in old_bindings:
            require(run['status'] == a['status'] == 'queued' and not a['settled']
                    and not run['needs_reconciliation'] and run['accepted_result_id'] is None
                    and run['settled_spend_nano_usd'] is None and run['replication_of'] is None
                    and run['reservation_nano_usd'] == a['reservation_nano_usd'] == b['reservation_nano_usd']
                    and not any(o['attempt_id'] == a['id'] for o in current['outcomes'].values()),
                    'Cannot bind observed/claimed or changed-reservation work')
    all_bindings=[*bindings.values(),*directors.values()]
    for key in ('execution_id','attempt_id','spec_id'):
        require(len({b[key] for b in all_bindings})==len(all_bindings),'Science/director identity collision')
    require(set(current['executions']) == set(baseline['executions']) | {b['execution_id'] for b in all_bindings}
            and set(current['attempts']) == set(baseline['attempts']) | {b['attempt_id'] for b in all_bindings},
            'Unallocated execution or attempt')
    for table in ('specifications', 'outcomes'):
        require(all(current[table].get(k) == v for k,v in previous[table].items()), 'Retained evidence changed')
    for eid,run in previous['executions'].items():
        now = current['executions'][eid]
        require(all(now[k] == run[k] for k in ('id', 'spec_id', 'resource',
            'original_reservation_nano_usd', 'investigator_id', 'replication_of', 'created_at')),
            'Existing execution identity changed')
    for aid,a in previous['attempts'].items():
        now = current['attempts'][aid]
        require(all(now[k] == a[k] for k in ('id','execution_id','ordinal','created_at','reservation_nano_usd')),
                'Attempt identity changed')
        require(not(a['status'] == 'queued' and now['status'] in ('dispatching','running')),
                'Stage claim producer not implemented')
    added = set(bindings)-set(old_bindings)
    if added or set(directors)-set(old_directors):
        require(sum(b['reservation_nano_usd'] for b in all_bindings) <= root['max_total_reservation_nano_usd'],
                'Cumulative consumed reservation cap')
        require(sum(current['ledger'][b['execution_id']]['effective_hold'] for b in all_bindings)
                <= root['max_total_reservation_nano_usd'], 'Current aggregate exposure cap')
    return dict(bound_stages=len(bindings), dispatch_authorized=False, writer_adoption_implemented=False)


def initial_contract(root, baseline):
    """Create inert contract data, not a runtime installation or reservation."""
    body, sha = normalize(root)
    return dict(schema='finite-stage-contract/1', root=body, root_sha256=sha,
        baseline=json.loads(canonical_json(baseline)),
        state=json.loads(canonical_json(baseline)), bindings={})


def advance_contract(contract, current, bindings):
    """Pure successor value. Root/baseline cannot be replaced via this API.

    The future writer must authenticate/persist the first contract and each
    candidate. Caller-owned dictionaries alone are explicitly not authority.
    """
    require(type(contract) is dict and set(contract)=={'schema','root','root_sha256',
        'baseline','state','bindings'} and contract['schema']=='finite-stage-contract/1',
        'Closed contract value required')
    root, sha=normalize(contract['root'])
    require(sha==contract['root_sha256'], 'Immutable root digest changed')
    after(root,contract['baseline'],contract['state'],current,contract['bindings'],bindings)
    return {**json.loads(canonical_json(contract)),
        'state':json.loads(canonical_json(current)), 'bindings':json.loads(canonical_json(bindings))}
