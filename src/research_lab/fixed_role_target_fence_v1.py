"""Prospective durable exclusion hooks, NOT a generation, lease or send grant.

Mount before before command replay, after after the other guards, and finalize
last after real event/command publication, before SourcePhase.finish/commit.
The checked-in Runtime does not mount this component. Constructors/readers do
not install, adopt, release, resume or invoke anything. An opaque receipt is
custody only: neither its content nor caller assertions release a lifetime.

The future genuine owner must separately authenticate client/lease/journal and
the entire configured-deployment contract. These hooks cannot stop an SDK call
already in flight, a direct transport caller, or a namespace writer outside the
installed Runtime. Declared workspace aliases are NOT observed authentication.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map
from .remote_worker_io import _put_bytes, _read_bytes
from .finite_stage_preparation_v2 import _writer_publication
from .modal_deployment_effects import ModalDeploymentEffects
from .deployment_control_v1 import deployment_identity

PREFIX = 'fixed.role.target.fence.v1:'
POLICY, HOLD, OP, RECEIPT = (PREFIX + x for x in ('policy', 'hold:', 'operation:', 'receipt:'))
INSTALL, CONSUME, RETAIN = ('fixed.role.target.fence.' + x + '.v1' for x in ('installed', 'consumed', 'retained'))
LIMIT, ROW_LIMIT, MAX_PRIVATE, MAX_METADATA = 64, 4096, 2 * 1024**2, 16 * 1024**2
FALSE = dict(dispatch_authorized=False, start_authorized=False,
             configured_generation_authenticated=False, workspace_authenticated=False,
             lifetime_exclusive=False, reservation_released=False)
DEPLOY = ('deployment.control.execution.v1:', 'modal.deployment.execution.v1:',
          'modal.image.import.v1:', 'modal.image.recovery.v1:',
          'modal.runtime.witness.v1:', 'modal.runtime.witness.v2:',
          'modal.witness.recovery.v1:', 'language.deployment.job.v1:')
# Complete consumption scans are deliberately global. Scientific identities do
# not carry app/environment names; a declared alias cannot fill that proof gap.
CONSUMPTION = ('modal.send.commit.v1:', 'scientific.operating.send.consumed.v1:',
               'language.modal.send.v1:', 'fixed.role.effect.ownership.v1:wire:',
               'modal.control.dispatch.intent.v1:', 'modal.phase_a.owner.consumed.v1:',
               'modal.control.owner.consumed.v1:', 'modal.renewal.intent.v1:',
               'modal.renewal.consumed.v1:', 'language.deployment.consumed.v1:',
               'modal.runtime.witness.claim.v1:', 'modal.runtime.witness.claim.v2:',
               'modal.witness.recovery.claim.v1:')
WRITERS = ('deployment_control_v1.py', 'modal_deployment_effects.py',
    'modal_installed_deployment_effects_v1.py', 'modal_control_deployment_effects_v1.py',
    'modal_control_deployment_effects_v2.py', 'modal_control_deployment_effects_v3.py',
    'modal_control_deployment_effects_v4.py', 'modal_stage_deployment_effects_v1.py',
    'modal_stage_deployment_effects_v2.py', 'modal_phase_a_owner_v1.py',
    'modal_control_owner_v1.py', 'modal_control_owner_v2.py', 'modal_control_owner_v3.py',
    'modal_control_owner_v4.py', 'modal_stage_owner_v1.py', 'modal_stage_owner_v2.py',
    'modal_serial_renewal_v1.py', 'modal_send_journal.py', 'scientific_operating_worker_v1.py',
    'scientific_operating_worker_v2.py', 'scientific_operating_worker_v3.py',
    'language_send_journal.py', 'language_modal_deployment_effects_v1.py',
    'modal_image_effects.py', 'modal_image_recovery_effects_v1.py',
    'modal_runtime_witness_effects_v1.py', 'modal_runtime_witness_effects_v2.py',
    'modal_runtime_witness_recovery.py', 'control_allocation_v1.py',
    'control_allocation_v2.py', 'control_allocation_v3.py')
_CALL = ContextVar('fixed_role_target_fence_call', default=None)
_WRITER = ContextVar('fixed_role_target_fence_writer', default=None)
_RAW = ContextVar('fixed_role_target_fence_bytes', default=None)


def sources():
    return source_map(Path(__file__).parent, WRITERS + (
        'fixed_role_target_fence_v1.py', 'runtime.py', 'contracts.py', 'source_phase.py',
        'remote_worker_io.py', 'finite_stage_preparation_v2.py',
        'fixed_role_effect_ownership_v1.py', 'remote_acceptance.py',
        'remote_admission.py', 'language_admission.py', 'language_reader_admission.py',
        'scientific_worker_claim_v1.py'))


def _id(value):
    require(type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value),
            'Bounded private fence identity required')
    return value


def _copy(value):
    return json.loads(canonical_json(value))


def _rows(c, prefix, limit=ROW_LIMIT):
    bounds = c.execute('SELECT count(*),coalesce(sum(length(CAST(value AS BLOB))),0),'
                       'coalesce(max(length(CAST(value AS BLOB))),0) FROM meta WHERE substr(key,1,?)=?',
                       (len(prefix), prefix)).fetchone()
    require(bounds[0] <= limit and bounds[1] <= MAX_METADATA and bounds[2] <= MAX_PRIVATE,
            'Complete bounded fence inventory required')
    rows = c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT ?',
                     (len(prefix), prefix, limit + 1)).fetchall()
    require(len(rows) <= limit and sum(len(r['value'].encode()) for r in rows) <= MAX_METADATA
            and all(len(r['value'].encode()) <= MAX_PRIVATE for r in rows),
            'Complete bounded fence inventory required')
    return {r['key']: json.loads(r['value']) for r in rows}


def _insert(c, key, value):
    require(c.execute('SELECT 1 FROM meta WHERE key=?', (key,)).fetchone() is None,
            'Fence identity already consumed; no replay or adoption')
    c.execute('INSERT INTO meta VALUES(?,?)', (key, canonical_json(value).decode()))


def _private(runtime, c, ref):
    require(type(ref) is dict and set(ref) == {'sha256', 'size_bytes'}, 'Exact private reference required')
    require_digest(ref['sha256'])
    require(type(ref['size_bytes']) is int and 0 < ref['size_bytes'] <= MAX_PRIVATE,
            'Bounded private reference required')
    row = c.execute('SELECT * FROM artifacts WHERE sha256=?', (ref['sha256'],)).fetchone()
    require(row is not None and tuple(row) == (ref['sha256'], ref['size_bytes'],
            'application/octet-stream', 'private_continuation', 'private_continuation'),
            'Original private byte registration required')
    return _read_bytes(runtime.artifacts, ref['sha256'], ref['size_bytes'])


def _put(runtime, c, raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_PRIVATE, 'Bounded immutable private bytes required')
    ref = dict(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw))
    row = c.execute('SELECT * FROM artifacts WHERE sha256=?', (ref['sha256'],)).fetchone()
    expected = (ref['sha256'], len(raw), 'application/octet-stream', 'private_continuation', 'private_continuation')
    require(row is None or tuple(row) == expected, 'Private custody conflicts with existing visibility')
    _put_bytes(runtime.artifacts, ref['sha256'], raw)
    c.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)', expected)
    return ref


def _target(value):
    require(type(value) is dict and set(value) == {'account_scope_sha256', 'app_name', 'environment_name'},
            'Exact legacy target declaration required')
    require_digest(value['account_scope_sha256'])
    _id(value['app_name']); _id(value['environment_name'])
    return digest(value)


def alias(legacy, *, expected_workspace_id):
    """Pure DECLARATION. Even exact same strings are not an observed identity."""
    legacy = _copy(legacy); old = _target(legacy); _id(expected_workspace_id)
    scope = dict(schema='modal-observed-workspace-scope/1', endpoint='https://api.modal.com',
                 workspace_id=expected_workspace_id)
    return dict(schema='fixed-role-target-alias/1', legacy=legacy, legacy_target_sha256=old,
                expected_scope=scope, expected_scope_sha256=digest(scope),
                expected_target_sha256=digest(dict(schema='modal-workspace-target/1',
                    scope_sha256=digest(scope), app_name=legacy['app_name'], environment_name=legacy['environment_name'])),
                workspace_authenticated=False)


def _aliases(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_PRIVATE, 'Finite private aliases required')
    values = json.loads(raw)
    require(type(values) is list and 0 < len(values) <= LIMIT and canonical_json(values) == raw,
            'Canonical finite aliases required')
    seen = set(); targets = set()
    for value in values:
        require(type(value) is dict and type(value.get('expected_scope')) is dict,
                'Exact declared alias required')
        require(value == alias(value.get('legacy'), expected_workspace_id=value['expected_scope'].get('workspace_id')),
                'Declared alias changed; no observations may be asserted')
        require(value['legacy_target_sha256'] not in seen and value['expected_target_sha256'] not in targets,
                'Unique legacy and workspace target aliases required')
        seen.add(value['legacy_target_sha256']); targets.add(value['expected_target_sha256'])
    return values


def _pub(c, value):
    require(type(value) is dict and set(value) == {'kind', 'payload', 'command_id', 'head', 'result'},
            'Closed original writer publication required')
    _writer_publication(c, value, value['result'])


def _published(c, kind, field, value):
    rows = c.execute('SELECT * FROM events WHERE kind=? AND json_extract(payload,?)=? LIMIT 2',
                     (kind, '$.result.' + field, value)).fetchall()
    require(len(rows) == 1, 'One original deployment publication required')
    row = rows[0]; payload = json.loads(row['payload']); result = {**payload.pop('result'), 'head': row['hash']}
    commands = c.execute('SELECT id,response FROM commands WHERE request_hash=? LIMIT 2',
                         (digest(dict(kind=kind, payload=payload)),)).fetchall()
    require(len(commands) == 1 and json.loads(commands[0]['response']) == result,
            'Original deployment command receipt required')
    pub = dict(kind=kind, payload=payload, command_id=commands[0]['id'], head=row['previous_hash'], result=result)
    _pub(c, pub)
    return pub


def _policy(runtime, c):
    p = runtime._meta(c, POLICY)
    if p is None:
        require(not _rows(c, PREFIX, 1), 'Orphan fence cannot be adopted')
        return None
    require(type(p) is dict and set(p) == {'body', 'publication'}, 'Exact installed fence policy required')
    b = p['body']
    require(type(b) is dict and set(b) == {'schema', 'aliases', 'source_sha256'}
            and b['schema'] == 'fixed-role-target-fence/1' and b['source_sha256'] == sources(),
            'Installed fence source policy changed')
    _aliases(_private(runtime, c, b['aliases'])); _pub(c, p['publication'])
    require(p['publication']['kind'] == INSTALL and p['publication']['payload'] == b
            and p['publication']['result'] == dict(policy_sha256=digest(b), **FALSE, head=p['publication']['result']['head']),
            'Installed policy publication changed')
    return p


def _records(runtime, c, p):
    rows = _rows(c, PREFIX, 1 + 3 * LIMIT)
    holds, ops, receipts = (_rows(c, x, LIMIT) for x in (HOLD, OP, RECEIPT))
    require(set(rows) == {POLICY} | set(holds) | set(ops) | set(receipts), 'Unknown fence record refused')
    aliases = {x['legacy_target_sha256']: x for x in _aliases(_private(runtime, c, p['body']['aliases']))}
    referenced = set()
    for key, op in ops.items():
        require(type(op) is dict and set(op) == {'body', 'publication'}, 'Closed operation record required')
        b = op['body']; require(type(b) is dict and set(b) == {'operation_id', 'lifetime', 'input', 'policy_sha256'},
                               'Closed consumption body required')
        _id(b['operation_id']); require(key == OP + b['operation_id'], 'Operation identity changed')
        life = b['lifetime']; _lifetime(life)
        target = life['legacy_target_sha256']; require(target in aliases, 'Unknown installed target')
        require(life['expected_target_sha256'] == aliases[target]['expected_target_sha256']
                and b['policy_sha256'] == digest(p['body']), 'Installed alias or policy changed')
        hold = holds.get(HOLD + target)
        require(type(hold) is dict and set(hold) == {'lifetime', 'first_operation_id'}
                and hold['lifetime'] == life and OP + hold['first_operation_id'] in ops,
                'Original immutable lifetime required')
        first = ops[OP + hold['first_operation_id']]
        require(first['body']['lifetime'] == life, 'Lifetime origin changed')
        referenced.add(HOLD + target); _private(runtime, c, b['input']); _pub(c, op['publication'])
        require(op['publication']['kind'] == CONSUME and op['publication']['payload'] == b
                and op['publication']['result'] == dict(operation_sha256=digest(b), **FALSE, head=op['publication']['result']['head']),
                'Original consumption publication changed')
    require(set(holds) == referenced, 'Orphan lifetime refused')
    for hold in holds.values():
        matching = [op for op in ops.values() if op['body']['lifetime'] == hold['lifetime']]
        first = min(matching, key=lambda op: c.execute('SELECT seq FROM events WHERE hash=?',
                    (op['publication']['result']['head'],)).fetchone()[0])
        require(first['body']['operation_id'] == hold['first_operation_id'], 'Original lifetime origin changed')
        _original(runtime, c, hold['lifetime'], initial=False)
    for key, r in receipts.items():
        require(type(r) is dict and set(r) == {'body', 'publication'}, 'Closed receipt record required')
        b = r['body']; require(type(b) is dict and set(b) == {'operation_id', 'operation_sha256', 'receipt'},
                               'Closed receipt body required')
        op = ops.get(OP + b['operation_id'])
        require(key == RECEIPT + b['operation_id'] and op is not None
                and b['operation_sha256'] == digest(op['body']), 'Receipt operation identity changed')
        _private(runtime, c, b['receipt']); _pub(c, r['publication'])
        require(r['publication']['kind'] == RETAIN and r['publication']['payload'] == b
                and r['publication']['result'] == dict(receipt_sha256=b['receipt']['sha256'], **FALSE, head=r['publication']['result']['head']),
                'Opaque receipt publication changed')
    return holds, ops, receipts


def _lifetime(value):
    require(type(value) is dict and set(value) == {'epoch', 'owner_session_id', 'legacy_target_sha256',
            'expected_target_sha256', 'execution_id', 'attempt_id', 'release_id', 'release_sha256',
            'binding_sha256', 'preparation_head', 'release_head'}, 'Closed lifetime identity required')
    for k, v in value.items():
        (require_digest if k.endswith('sha256') or k.endswith('_head') else _id)(v)


def _original(runtime, c, life, *, initial):
    """Authenticate original local provenance only, not declared cloud truth."""
    _lifetime(life)
    found = [(p, runtime._meta(c, p + life['execution_id'])) for p in DEPLOY[:2]]
    found = [(p, b) for p, b in found if b is not None]
    require(len(found) == 1, 'One original deployment binding required')
    prefix, b = found[0]
    require(type(b) is dict and digest(b) == life['binding_sha256']
            and all(b[k] == life[k] for k in ('execution_id', 'attempt_id', 'release_id', 'release_sha256'))
            and b['target_sha256'] == life['legacy_target_sha256'], 'Original deployment binding changed')
    release = runtime._meta(c, 'modal.deployment.release.v1:' + life['release_id'])
    require(type(release) is dict and digest(release) == life['release_sha256'], 'Original release changed')
    spec = ModalDeploymentEffects._spec(release['declaration'])
    require(deployment_identity(spec)['target_sha256'] == life['legacy_target_sha256'], 'Original target changed')
    row = c.execute('SELECT * FROM executions WHERE id=?', (life['execution_id'],)).fetchone()
    body = c.execute('SELECT body FROM specifications WHERE id=?', (b['spec_id'],)).fetchone()
    attempts = c.execute('SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 3',
                          (life['execution_id'],)).fetchall()
    require(row is not None and row['spec_id'] == b['spec_id'] == 'spec_' + digest(spec)
            and row['resource'] == ('deployment_control' if prefix == DEPLOY[0] else 'cpu')
            and row['original_reservation_nano_usd'] == release['declaration']['reservation_nano_usd']
            and body is not None and body[0] == canonical_json(spec).decode()
            and len(attempts) == 1 and attempts[0]['id'] == life['attempt_id']
            and attempts[0]['ordinal'] == 1 and row['replication_of'] is None,
            'Original execution/specification/attempt join required')
    kind = 'deployment.control.prepared.v1' if prefix == DEPLOY[0] else 'modal.deployment.prepared'
    prep = _published(c, kind, 'execution_id', life['execution_id'])
    installed = _published(c, 'modal.deployment.release_installed', 'release_id', life['release_id'])
    require(prep['result']['head'] == life['preparation_head'] and installed['result']['head'] == life['release_head']
            and prep['result']['attempt_id'] == life['attempt_id'] and prep['result']['spec_id'] == b['spec_id']
            and prep['payload'] == dict(release_id=life['release_id'], release_sha256=life['release_sha256'])
            and installed['result']['release_sha256'] == life['release_sha256'], 'Original publication lineage changed')
    if prefix == DEPLOY[0]:
        expected = {k: v for k, v in prep['result'].items()
                    if k not in ('status', 'deduplicated', 'dispatch_authorized', 'head')}
        require(b == expected and set(b) == {'execution_id', 'attempt_id', 'spec_id', 'release_id', 'release_sha256',
                'capability_sha256', 'semantic_sha256', 'target_sha256'}
                and b['semantic_sha256'] == deployment_identity(spec)['semantic_sha256'],
                'Exact original control binding publication required')
        cap = runtime._meta(c, 'deployment.control.capability.v1:' + life['release_id'])
        require(type(cap) is dict and digest(cap) == b['capability_sha256'], 'Original control capability changed')
        cap_pub = _published(c, 'deployment.control.capability_installed.v1', 'capability_sha256', b['capability_sha256'])
        require(cap_pub['payload'] == dict(release_id=life['release_id'], release_sha256=life['release_sha256']),
                'Original capability publication changed')
    else:
        require(b == dict(schema_version=1, execution_id=life['execution_id'], attempt_id=life['attempt_id'],
                spec_id='spec_' + digest(spec), release_id=life['release_id'], release_sha256=life['release_sha256'],
                target_sha256=life['legacy_target_sha256']), 'Exact original Modal binding required')
    if initial:
        a = attempts[0]
        require(runtime._meta(c, 'paused') is False and row['status'] == a['status'] == 'queued'
                and a['worker_id'] is None and a['lease_expires_at'] is None and not a['settled']
                and row['reservation_nano_usd'] == row['original_reservation_nano_usd'] == a['reservation_nano_usd']
                    == release['declaration']['reservation_nano_usd'] > 0
                and row['investigator_id'] is None and row['settled_spend_nano_usd'] is None
                and row['accepted_result_id'] is None and not row['needs_reconciliation']
                and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?', (a['id'],)).fetchone() is None,
                'Unclaimed original queued lifetime required; no adoption of uncertain effects')


def _inventory(c, targets):
    if not targets:
        return {}
    result = {}; ids = set(); specs = {}
    bounds = c.execute('SELECT count(*),coalesce(sum(length(CAST(s.body AS BLOB))),0),'
        'coalesce(max(length(CAST(s.body AS BLOB))),0) FROM executions e JOIN specifications s ON s.id=e.spec_id').fetchone()
    require(bounds[0] <= ROW_LIMIT and bounds[1] <= MAX_METADATA and bounds[2] <= MAX_PRIVATE,
            'Complete bounded execution inventory required')
    rows = c.execute('SELECT e.id,e.spec_id,s.body FROM executions e JOIN specifications s ON s.id=e.spec_id ORDER BY e.id LIMIT ?',
                     (ROW_LIMIT + 1,)).fetchall()
    require(len(rows) <= ROW_LIMIT and sum(len(r['body'].encode()) for r in rows) <= MAX_METADATA,
            'Complete bounded execution inventory required')
    for row in rows:
        require(len(row['body'].encode()) <= MAX_PRIVATE, 'Bounded original specification required')
        spec = json.loads(row['body']); specs[row['id']] = (row, spec)
        # Select by structural target fields, never caller-controlled kind.
        if type(spec) is dict and 'account_scope_sha256' in spec and type(spec.get('config')) is dict:
            cfg = spec['config']
            if 'app_name' in cfg and 'environment_name' in cfg:
                target = _target(dict(account_scope_sha256=spec['account_scope_sha256'],
                                      app_name=cfg['app_name'], environment_name=cfg['environment_name']))
                if target in targets:
                    ids.add(row['id'])
    for prefix in DEPLOY:
        for key, b in _rows(c, prefix).items():
            require(type(b) is dict and type(b.get('execution_id')) is str and key == prefix + b['execution_id']
                    and b['execution_id'] in specs, 'Unjoinable deployment binding refused')
            row, spec = specs[b['execution_id']]
            if prefix == DEPLOY[-1]:
                authority = _rows(c, 'language.deployment.authority.v1:').get('language.deployment.authority.v1:' + b['authority_id'])
                require(type(authority) is dict and digest(authority) == b['authority_sha256'], 'Original language authority required')
                cfg = authority['config']
                target = _target({k: cfg[k] for k in ('account_scope_sha256', 'app_name', 'environment_name')})
                require(b['target_sha256'] == digest(dict(account=cfg['account_scope_sha256'],
                        environment=cfg['environment_name'], app=cfg['app_name'])), 'Language target alias changed')
            else:
                require(type(spec) is dict and type(spec.get('config')) is dict, 'Original target specification required')
                target = _target(dict(account_scope_sha256=spec['account_scope_sha256'],
                    app_name=spec['config']['app_name'], environment_name=spec['config']['environment_name']))
                require(b['target_sha256'] == target, 'Deployment target substitution refused')
            if target in targets:
                ids.add(b['execution_id']); result[key] = b
                if prefix in DEPLOY[:2]:
                    release_key = 'modal.deployment.release.v1:' + b['release_id']
                    release_row = c.execute('SELECT value FROM meta WHERE key=?', (release_key,)).fetchone()
                    require(release_row is not None and digest(json.loads(release_row[0])) == b['release_sha256'],
                            'Original target release required')
                    result[release_key] = release_row[0]
                    if prefix == DEPLOY[0]:
                        cap_key = 'deployment.control.capability.v1:' + b['release_id']
                        cap_row = c.execute('SELECT value FROM meta WHERE key=?', (cap_key,)).fetchone()
                        require(cap_row is not None and digest(json.loads(cap_row[0])) == b['capability_sha256'],
                                'Original target capability required')
                        result[cap_key] = cap_row[0]
                if prefix == DEPLOY[-1]:
                    result['language.authority:' + b['authority_id']] = authority
                    result['language.target:' + b['target_sha256']] = c.execute('SELECT value FROM meta WHERE key=?',
                        ('language.deployment.target.v1:' + b['target_sha256'],)).fetchone()[0]
                    result['language.phases:' + b['execution_id']] = _rows(c, 'language.deployment.phase.v1:' + b['execution_id'] + ':')
    for eid in sorted(ids):
        row, _ = specs[eid]; result['spec:' + eid] = dict(row)
        run = c.execute('SELECT * FROM executions WHERE id=?', (eid,)).fetchone()
        result['execution:' + eid] = {k: run[k] for k in ('id','spec_id','resource','replication_of','investigator_id','created_at')}
        attempts = c.execute('SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT ?',
                             (eid, LIMIT + 1)).fetchall()
        require(len(attempts) <= LIMIT, 'Complete bounded attempt inventory required')
        result['attempts:' + eid] = [{k: a[k] for k in ('id','execution_id','ordinal','worker_id','lease_expires_at','created_at')}
                                    for a in attempts]
    for prefix in CONSUMPTION:
        result[prefix] = _rows(c, prefix)
    require(len(canonical_json(result)) <= MAX_METADATA, 'Aggregate target inventory bound exceeded')
    return result


def _active(runtime, kind, payload, command_id):
    value = _CALL.get()
    require(value is not None and value[0].runtime is runtime and value[1:] == (kind, payload, command_id),
            'Exact owned fence call required')
    value[0]._closed()
    return value[0]


def before(runtime, c, *, kind, payload, command_id):
    p = _policy(runtime, c)
    if p is None and kind != INSTALL:
        return None
    require(type(runtime) is Runtime and c.in_transaction, 'Original supplied writer required')
    state = dict(kind=kind, payload=_copy(payload), command_id=command_id, head=runtime._head(c),
                 policy=p, own=_rows(c, PREFIX, 1 + 3 * LIMIT))
    targets = set()
    if p is not None:
        holds, ops, receipts = _records(runtime, c, p)
        targets = {h['lifetime']['legacy_target_sha256'] for h in holds.values()}
    if kind in (INSTALL, CONSUME, RETAIN):
        state['owner'] = _active(runtime, kind, payload, command_id)
        if kind == INSTALL:
            require(p is None and not state['own'], 'No fence replacement or adoption')
        else:
            require(p is not None, 'Installed source-pinned fence required')
            opid = payload['operation_id']; _id(opid)
            if kind == CONSUME:
                require(OP + opid not in ops and len(ops) < LIMIT, 'Operation consumed; no replay grant')
                life = payload['lifetime']; _original(runtime, c, life, initial=HOLD + life['legacy_target_sha256'] not in holds)
                hold = holds.get(HOLD + life['legacy_target_sha256'])
                require(hold is None or hold['lifetime'] == life, 'Target held by immutable original lifetime')
                targets.add(life['legacy_target_sha256'])
            else:
                require(OP + opid in ops and RECEIPT + opid not in receipts
                        and payload['operation_sha256'] == digest(ops[OP + opid]['body']),
                        'Receipt already consumed or operation differs')
    state['targets'] = targets; state['inventory'] = _inventory(c, targets)
    if kind == CONSUME and HOLD + payload['lifetime']['legacy_target_sha256'] not in holds:
        # Without an authenticated app/function bridge, existing global send
        # commitments cannot truthfully be declared unrelated or complete.
        require(all(not state['inventory'][prefix] for prefix in CONSUMPTION),
                'Existing effect custody cannot be adopted into a new lifetime')
        for key, attempts in state['inventory'].items():
            if key.startswith('attempts:'):
                require(all(a['worker_id'] is None and a['lease_expires_at'] is None for a in attempts),
                        'Existing target claimant cannot be adopted into a new lifetime')
    _WRITER.set((runtime, c, state))
    return state


def after(runtime, c, previous):
    if previous is None:
        require(not _rows(c, PREFIX, 1), 'Unverified fence appeared')
        return
    require(_rows(c, PREFIX, 1 + 3 * LIMIT) == previous['own'], 'Fence records require fixed finalizer')
    require(_inventory(c, previous['targets']) == previous['inventory'], 'Held target ownership or send transition refused')
    if previous['kind'] in (INSTALL, CONSUME, RETAIN):
        owner = _active(runtime, previous['kind'], previous['payload'], previous['command_id'])
        ref = previous['payload']['aliases' if previous['kind'] == INSTALL else 'input' if previous['kind'] == CONSUME else 'receipt']
        require(_private(runtime, c, ref) == _RAW.get(), 'Exact private input custody changed')


def finalize(runtime, c, previous, *, result):
    if previous is None:
        return
    # Recheck after all preceding finalizers, so a custom publication path cannot
    # smuggle a protected delta between after() and the commit.
    after(runtime, c, previous)
    _writer_publication(c, previous, result)
    kind = previous['kind']; b = previous['payload']
    pub = {k: previous[k] for k in ('kind', 'payload', 'command_id', 'head')} | {'result': result}
    if kind == INSTALL:
        require(result == dict(policy_sha256=digest(b), **FALSE, head=result['head']), 'Exact non-granting install result')
        _insert(c, POLICY, dict(body=b, publication=pub))
    elif kind == CONSUME:
        require(result == dict(operation_sha256=digest(b), **FALSE, head=result['head']), 'Exact non-granting consumption result')
        key = HOLD + b['lifetime']['legacy_target_sha256']
        if runtime._meta(c, key) is None:
            _insert(c, key, dict(lifetime=b['lifetime'], first_operation_id=b['operation_id']))
        _insert(c, OP + b['operation_id'], dict(body=b, publication=pub))
    elif kind == RETAIN:
        require(result == dict(receipt_sha256=b['receipt']['sha256'], **FALSE, head=result['head']), 'Exact non-granting receipt result')
        _insert(c, RECEIPT + b['operation_id'], dict(body=b, publication=pub))
    p = _policy(runtime, c); _records(runtime, c, p)
    _WRITER.set(None)


def writer_finished(runtime, c):
    """Reset only matching local denial context; no SQL, lease or hold release.

    The future Runtime mount calls this in its finally path, including replay
    and failures. Identity checks work after connection.close(); this function
    never reads the connection and never reconstructs any previous authority.
    """
    value = _WRITER.get()
    if value is not None and value[0] is runtime and value[1] is c:
        _WRITER.set(None)


@dataclass(frozen=True, repr=False)
class HeldTicket:
    """Private reference, not a capability or authentication assertion."""
    operation_id: str
    operation_sha256: str
    publication_head: str

    def __repr__(self):
        return '<HeldTicket private non-granting custody reference>'

    @property
    def authority(self):
        return dict(FALSE)


def require_held(runtime, c, ticket, *, expected_lifetime, expected_input, expected_policy_sha256):
    """Finite internal seam on the SAME active writer, never an RPC grant."""
    require(type(ticket) is HeldTicket and _WRITER.get() is not None
            and _WRITER.get()[:2] == (runtime, c) and c.in_transaction, 'Exact active writer and held ticket required')
    p = _policy(runtime, c); require(p is not None, 'Installed fence required')
    _, ops, _ = _records(runtime, c, p); op = ops.get(OP + _id(ticket.operation_id))
    require(op is not None and digest(op['body']) == ticket.operation_sha256
            and op['publication']['result']['head'] == ticket.publication_head, 'Exact original held operation required')
    require(op['body']['lifetime'] == expected_lifetime and op['body']['input'] == expected_input
            and op['body']['policy_sha256'] == expected_policy_sha256,
            'Held operation differs from exact expected lifetime, whole input or policy')
    _original(runtime, c, op['body']['lifetime'], initial=False)
    return dict(operation_sha256=ticket.operation_sha256, input=_copy(op['body']['input']),
                lifetime=_copy(op['body']['lifetime']), policy_sha256=op['body']['policy_sha256'], **FALSE)


class FixedRoleTargetFence:
    __slots__ = ('runtime', '_pins', '_mutate')

    def __init_subclass__(cls, **kwargs):
        raise TypeError('Closed fence component')

    def __setattr__(self, name, value):
        raise AttributeError('Immutable fence component')

    def __init__(self, runtime, *, expected_sources):
        require(type(runtime) is Runtime and type(self) is FixedRoleTargetFence, 'Exact original Runtime required')
        require(expected_sources == sources(), 'Exact finite fence source policy required')
        for k, v in (('runtime', runtime), ('_pins', canonical_json(expected_sources)), ('_mutate', Runtime._mutate)):
            object.__setattr__(self, k, v)

    def __repr__(self):
        return '<FixedRoleTargetFence non-granting, no transport>'

    def _closed(self):
        require(canonical_json(sources()) == self._pins and Runtime._mutate is self._mutate,
                'Fence source or writer route changed')

    @contextmanager
    def _call(self, kind, body, command_id, raw):
        require(_CALL.get() is None, 'No nested fence operation')
        token = _CALL.set((self, kind, body, command_id))
        # Private immutable bytes exist only over this synchronous local phase.
        raw_token = _RAW.set(raw)
        try:
            yield
        finally:
            _RAW.reset(raw_token)
            _CALL.reset(token); _WRITER.set(None)

    def _write(self, kind, body, raw, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _id(command_id)
        def action(c):
            require(_WRITER.get() is not None and _WRITER.get()[:2] == (self.runtime, c),
                    'Fence hooks must be mounted on the actual supplied writer')
            ref = _put(self.runtime, c, raw)
            field = 'aliases' if kind == INSTALL else 'input' if kind == CONSUME else 'receipt'
            require(ref == body[field], 'Exact opaque byte digest required')
            if kind == INSTALL:
                _aliases(raw); return dict(policy_sha256=digest(body), **FALSE)
            if kind == CONSUME:
                p = _policy(self.runtime, c)
                aliases = _aliases(_private(self.runtime, c, p['body']['aliases']))
                require(body['policy_sha256'] == digest(p['body']) and any(
                    x['legacy_target_sha256'] == body['lifetime']['legacy_target_sha256']
                    and x['expected_target_sha256'] == body['lifetime']['expected_target_sha256'] for x in aliases),
                    'Exact installed declared target required')
                return dict(operation_sha256=digest(body), **FALSE)
            return dict(receipt_sha256=ref['sha256'], **FALSE)
        with self._call(kind, body, command_id, raw):
            return self.runtime._mutate(kind, body, action, expected_head=expected_head, command_id=command_id)

    def install(self, aliases, *, expected_head, command_id):
        raw = canonical_json(aliases); _aliases(raw)
        body = dict(schema='fixed-role-target-fence/1', aliases=dict(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw)),
                    source_sha256=sources())
        return self._write(INSTALL, body, raw, expected_head=expected_head, command_id=command_id)

    def consume(self, operation_id, *, lifetime, input_bytes, input_sha256, policy_sha256, expected_head, command_id):
        """Consume exact opaque whole evidence once; returning is NEVER permission to call a provider."""
        _id(operation_id); lifetime = _copy(lifetime); _lifetime(lifetime); require_digest(policy_sha256)
        require(type(input_bytes) is bytes and 0 < len(input_bytes) <= MAX_PRIVATE
                and hashlib.sha256(input_bytes).hexdigest() == input_sha256, 'Exact whole immutable private input required')
        body = dict(operation_id=operation_id, lifetime=lifetime,
                    input=dict(sha256=input_sha256, size_bytes=len(input_bytes)), policy_sha256=policy_sha256)
        result = self._write(CONSUME, body, input_bytes, expected_head=expected_head, command_id=command_id)
        return HeldTicket(operation_id, result['operation_sha256'], result['head'])

    def retain_receipt(self, ticket, *, receipt_bytes, receipt_sha256, expected_head, command_id):
        require(type(ticket) is HeldTicket, 'Original private ticket required')
        require(type(receipt_bytes) is bytes and 0 < len(receipt_bytes) <= MAX_PRIVATE
                and hashlib.sha256(receipt_bytes).hexdigest() == receipt_sha256, 'Exact whole immutable receipt required')
        # The publication head is checked too; a digest-only reconstruction is
        # not a separate successful return and never resumes an external phase.
        with self.runtime._read() as c:
            p = _policy(self.runtime, c); require(p is not None, 'Installed fence required')
            _, ops, _ = _records(self.runtime, c, p); op = ops.get(OP + ticket.operation_id)
            require(op is not None and digest(op['body']) == ticket.operation_sha256
                    and op['publication']['result']['head'] == ticket.publication_head, 'Exact held receipt reference required')
        body = dict(operation_id=ticket.operation_id, operation_sha256=ticket.operation_sha256,
                    receipt=dict(sha256=receipt_sha256, size_bytes=len(receipt_bytes)))
        return self._write(RETAIN, body, receipt_bytes, expected_head=expected_head, command_id=command_id)

    def inspect(self):
        """Authenticated, read-only custody summary; not a resume or release path."""
        self._closed()
        with self.runtime._read() as c:
            p = _policy(self.runtime, c)
            if p is None:
                return dict(installed=False, held_targets=0, consumed_operations=0, retained_receipts=0, **FALSE)
            holds, ops, receipts = _records(self.runtime, c, p)
            return dict(installed=True, held_targets=len(holds), consumed_operations=len(ops),
                        retained_receipts=len(receipts), **FALSE)
