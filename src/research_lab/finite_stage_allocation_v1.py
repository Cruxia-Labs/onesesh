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
KINDS = {'phase_a', 'training', 'evaluation'}


def sources():
    # Direct contract pins only, not an installable full producer closure.
    # Genuine producers independently authenticate their complete releases.
    return source_map(Path(__file__).parent, (
        'finite_stage_allocation_v1.py', 'control_allocation_v3.py',
        'deployment_control_v1.py', 'scientific_worker_claim_v1.py',
        'scientific_execution_admission_v1.py', 'contracts.py',
        'investigators.py', 'runtime.py', 'source_phase.py'))


def _money(value):
    require(type(value) is int and 0 < value <= MONEY, 'Positive bounded money required')


def normalize(value):
    """Closed root graph, without a renameable policy namespace or future IDs."""
    require(type(value) is dict and set(value) == {
        'schema', 'stages', 'max_total_reservation_nano_usd'}, 'Closed root required')
    require(value['schema'] == 'finite-stage-allocation/1', 'Unknown root schema')
    _money(value['max_total_reservation_nano_usd'])
    rows = value['stages']
    require(type(rows) is list and 0 < len(rows) <= 64, 'Finite stages required')
    seen = set()
    for row in rows:
        require(type(row) is dict and set(row) == {'id', 'kind', 'depends_on',
            'branch_id', 'release_id', 'release_sha256', 'max_reservation_nano_usd'},
            'Closed stage required')
        _identifier(row['id']); _identifier(row['release_id'])
        require(row['kind'] in KINDS, 'Unsupported producer (including phase B)')
        from .contracts import require_digest
        require_digest(row['release_sha256'])
        _money(row['max_reservation_nano_usd'])
        require(row['id'] not in seen, 'Stage reused')
        deps = row['depends_on']
        require(type(deps) is list and all(type(x) is str for x in deps)
                and len(deps) == len(set(deps)) and set(deps) <= seen,
                'Dependencies must be distinct earlier stages')
        if row['kind'] == 'phase_a':
            require(row['branch_id'] is None, 'Deployment is not a scientific branch')
        else:
            _identifier(row['branch_id'])
        seen.add(row['id'])
    # These are finite ceilings, not a reservation or authority release.
    require(sum(x['max_reservation_nano_usd'] for x in rows)
            <= value['max_total_reservation_nano_usd'], 'Stage ceilings exceed root')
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


def prepared(producer, c, *, execution_id, origin_id=None):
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


def bind_candidate(root, bindings, stage_id, producer, c, *, execution_id, origin_id=None):
    """Return a new immutable candidate map; does NOT persist or grant anything."""
    root, sha = normalize(root)
    require(type(bindings) is dict, 'Binding map required')
    stages = {x['id']: x for x in root['stages']}
    require(set(bindings) <= set(stages) and stage_id in stages, 'Unknown stage')
    value = dict(root_sha256=sha, stage_id=stage_id,
                 **prepared(producer, c, execution_id=execution_id, origin_id=origin_id))
    stage = stages[stage_id]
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
        run = producer.runtime._row(c, 'executions', bindings[dep]['execution_id'])
        require(run['status'] == 'completed' and not run['needs_reconciliation']
                and run['accepted_result_id'] is not None, 'Dependency not operationally complete')
    return {**json.loads(canonical_json(bindings)), stage_id: value}


def after(root, baseline, previous, current, old_bindings, bindings):
    """Pure transition check. Requires an integrating writer to authenticate bindings.

    No caller predicate, policy installation, active-stage claim producer or SDK
    gate is provided. Claims are deliberately refused in this first primitive.
    Accounting evidence may increase exposure beyond caps; only new admission is
    capped. All consumed slots survive failures, settlement and unknown outcomes.
    """
    root, sha = normalize(root)
    stages = {x['id']: x for x in root['stages']}
    require(set(old_bindings) <= set(bindings) <= set(stages), 'No removal/reset of slots')
    require(all(bindings[k] == v for k,v in old_bindings.items()), 'Binding changed')
    for key in ('execution_id', 'attempt_id', 'spec_id'):
        require(len({b[key] for b in bindings.values()}) == len(bindings), 'Inverse collision')
    for sid,b in bindings.items():
        require(b['root_sha256'] == sha and b['stage_id'] == sid, 'Root identity changed')
        stage = stages[sid]
        require(all(b[k] == stage[k] for k in ('kind', 'branch_id', 'release_id', 'release_sha256')),
                'Stage producer changed')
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
    require(set(current['executions']) == set(baseline['executions']) | {b['execution_id'] for b in bindings.values()}
            and set(current['attempts']) == set(baseline['attempts']) | {b['attempt_id'] for b in bindings.values()},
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
    if added:
        require(sum(b['reservation_nano_usd'] for b in bindings.values()) <= root['max_total_reservation_nano_usd'],
                'Cumulative consumed reservation cap')
        require(sum(current['ledger'][b['execution_id']]['effective_hold'] for b in bindings.values())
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
