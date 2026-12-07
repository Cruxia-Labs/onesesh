"""Prospective shared-writer ownership, not an installed sender or generation.

Mount before() before replay, after() AFTER the existing stage after(), and
finalize() AFTER the existing stage finalizer, before SourcePhase.finish/commit.
The checked-in Runtime does not mount this module. No hook holds a writer over
an external operation. Claimed/unknown custody has no reset, retry or release.

The finite target selector is DENY-ONLY: it is not evidence of a deployment.
The configured-generation bridge is absent; commit_send_once always refuses.
Wire custody is a candidate, never a send commit or permission to start.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
from pathlib import Path
import secrets
import time
from weakref import WeakKeyDictionary

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from . import finite_stage_claim_v2 as stage
from . import finite_stage_start_v3 as start
from . import remote_admission as remote
from .remote_acceptance import RemoteAcceptance, OWNER, SUBMISSION, HISTORY
from .scientific_worker_claim_v1 import ScientificWorkerClaim, CLAIM as SCIENCE_CLAIM
from .remote_worker_io import _put_bytes, _read_bytes
from .source_phase import source_map
from .investigators import _identifier

PREFIX = 'fixed.role.effect.ownership.v1:'
POLICY = PREFIX + 'policy'
RESERVED = PREFIX + 'reserved:'
CLAIMED = PREFIX + 'claimed:'
BOUND = PREFIX + 'bound:'
PUBLISHED = PREFIX + 'published:'
WIRE = PREFIX + 'wire:'
INSTALL = 'fixed.role.effect.ownership.installed.v1'
RESERVE = 'fixed.role.effect.producer.reserved.v1'
RETAIN = 'fixed.role.effect.wire.retained.v1'
LEGACY_SEND = ('modal.send.commit.v1:', 'scientific.operating.send.consumed.v1:')
DEPLOY_BINDINGS = ('deployment.control.execution.v1:', 'modal.deployment.execution.v1:')
LIMIT = 64
MAX_WIRE = 1024 * 1024
FALSE = dict(dispatch_authorized=False, start_authorized=False,
             configured_generation_authenticated=False, reservation_released=False)
_CALL = ContextVar('fixed_role_effect_ownership_call', default=None)
_WRITER = ContextVar('fixed_role_effect_ownership_writer', default=None)
_REGISTRY = WeakKeyDictionary()
_METHODS = (ScientificWorkerClaim.claim, ScientificWorkerClaim._bound,
            remote.RemoteAdmission.bind_claim, remote.RemoteAdmission._current,
            RemoteAcceptance.prepare_submission, RemoteAcceptance._intent)


def sources():
    # Genuine collaborators validate their own full releases independently.
    return source_map(Path(__file__).parent, (
        'fixed_role_effect_ownership_v1.py', 'runtime.py', 'contracts.py',
        'finite_stage_preparation_v2.py', 'finite_stage_claim_v2.py',
        'finite_stage_start_v3.py', 'scientific_worker_claim_v1.py',
        'remote_admission.py', 'remote_acceptance.py', 'remote_worker_io.py',
        'modal_rpc.py', 'deployment_control_v1.py', 'source_phase.py'))


def _copy(value):
    return json.loads(canonical_json(value))


def _insert(c, key, value):
    require(c.execute('SELECT 1 FROM meta WHERE key=?', (key,)).fetchone() is None,
            'Ownership already consumed; inspect without retry')
    c.execute('INSERT INTO meta VALUES(?,?)', (key, canonical_json(value).decode()))


def _rows(c, prefix, limit=LIMIT):
    rows = c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT ?',
                     (len(prefix), prefix, limit + 1)).fetchall()
    require(len(rows) <= limit, 'Complete bounded ownership inventory required')
    require(all(len(row['value'].encode()) <= 2 * MAX_WIRE for row in rows)
            and sum(len(row['value'].encode()) for row in rows) <= 16 * MAX_WIRE,
            'Complete metadata byte bound exceeded')
    return {row['key']: json.loads(row['value']) for row in rows}


def _publication(c, value):
    require(type(value) is dict and set(value) == {'kind','payload','command_id','head','result'},
            'Closed ownership publication required')
    stage.base._writer_publication(c, value, value['result'])


def _seal(previous, result):
    return {k: previous[k] for k in ('kind','payload','command_id','head')} | {'result': result}


def _policy(runtime, c):
    p = runtime._meta(c, POLICY)
    if p is None:
        require(not _rows(c, PREFIX, 1), 'Orphan ownership state cannot be adopted')
        return None
    require(type(p) is dict and set(p) == {'schema','entries','root_sha256','source_sha256','command_id'}
            and p['schema'] == 'fixed-role-effect-ownership/1' and p['source_sha256'] == sources(),
            'Exact immutable ownership policy required')
    root = stage.base._policy(runtime, c)
    require(root is not None and digest(root) == p['root_sha256'], 'Original stage root changed')
    _entries(root, p['entries'])
    stage._publication(c, INSTALL, dict(entries=p['entries']), p['command_id'], p)
    return p


def _entries(root, entries):
    require(type(entries) is list and 0 < len(entries) <= LIMIT, 'Finite ownership entries required')
    declared = {s['id']: s for s in root['root']['stages']}
    seen = set()
    for e in entries:
        require(type(e) is dict and set(e) == {'stage_id','producer_id','worker_id','lease_seconds',
                'binding_lifetime_seconds','deny_target_sha256'}, 'Closed producer entry required')
        for k in ('stage_id','producer_id','worker_id'):
            _identifier(e[k])
        require(e['stage_id'] not in seen and e['stage_id'] in declared
                and declared[e['stage_id']]['kind'] in ('training','evaluation'), 'One declared scientific stage')
        for k in ('lease_seconds','binding_lifetime_seconds'):
            require(type(e[k]) is int and 1 <= e[k] <= 3600, 'Bounded original lease configuration')
        require(e['binding_lifetime_seconds'] <= e['lease_seconds'], 'Binding exceeds claim configuration')
        require_digest(e['deny_target_sha256'])
        seen.add(e['stage_id'])


def _private(runtime, c, sha, limit):
    require_digest(sha)
    row = c.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
    require(row is not None and row['purpose'] == row['visibility'] == 'private_continuation'
            and row['media_type'] == 'application/octet-stream'
            and type(row['size_bytes']) is int and 0 < row['size_bytes'] <= limit,
            'Exact private registered byte custody required')
    return _read_bytes(runtime.artifacts, sha, row['size_bytes'])


def _put_private(runtime, c, blob):
    require(type(blob) is bytes and 0 < len(blob) <= 2 * MAX_WIRE, 'Bounded private bytes required')
    sha = hashlib.sha256(blob).hexdigest()
    row = c.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
    expected = (sha, len(blob), 'application/octet-stream', 'private_continuation', 'private_continuation')
    require(row is None or tuple(row) == expected, 'Private byte registration conflict')
    _put_bytes(runtime.artifacts, sha, blob)
    c.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)', expected)
    return sha


def _records(runtime, c):
    rows = _rows(c, PREFIX, 1 + 5 * LIMIT)
    reserves = _rows(c, RESERVED)
    expected = {POLICY} | set(reserves)
    for key, r in reserves.items():
        aid = key[len(RESERVED):]
        require(type(r) is dict and set(r) == {'body','publication'}, 'Closed reservation record')
        b = r['body']; require(b['attempt_id'] == aid, 'Reservation attempt changed')
        _publication(c, r['publication'])
        require(r['publication']['kind'] == RESERVE
                and r['publication']['result'] == {**b, **FALSE, 'head': r['publication']['result']['head']},
                'Original reservation result changed')
        last = r; missing = False
        for prefix, kind in ((CLAIMED,'attempt.claimed'), (BOUND,'remote.admission.bound'),
                             (PUBLISHED,'remote.acceptance.submission_prepared'), (WIRE,RETAIN)):
            value = runtime._meta(c, prefix + aid)
            if value is None:
                missing = True
                continue
            require(not missing and type(value) is dict and set(value) == {'previous_sha256','publication'}
                    and value['previous_sha256'] == digest(last), 'Contiguous original ownership history required')
            _publication(c, value['publication'])
            require(value['publication']['kind'] == kind, 'Ownership publication kind changed')
            if prefix != WIRE:
                require(value['publication']['command_id'] == b['commands'][prefix], 'Original command changed')
            expected.add(prefix + aid); last = value
    require(set(rows) == expected, 'Unknown or orphan ownership record')
    return reserves


def _protected(runtime, c, r):
    b = r['body']; aid, eid = b['attempt_id'], b['execution_id']
    keys = [OWNER + aid, remote.ATTEMPT + aid, remote.TOKEN + b['token_sha256'], SCIENCE_CLAIM + eid]
    bid = runtime._meta(c, remote.ATTEMPT + aid)
    sid = runtime._meta(c, OWNER + aid)
    if bid is not None:
        require(type(bid) is str, 'Original remote binding identity required'); keys.append(remote.BINDING + bid)
    if sid is not None:
        require(type(sid) is str, 'Original owner identity required')
        keys += [SUBMISSION + sid, HISTORY + sid] + [p + sid for p in LEGACY_SEND]
    return {key: runtime._meta(c, key) for key in keys}


def _targets(c, targets):
    result = {}
    ids = set()
    for prefix in DEPLOY_BINDINGS:
        for key, value in _rows(c, prefix, 4096).items():
            require(type(value) is dict and type(value.get('target_sha256')) is str,
                    'Exact deployment target inventory required')
            if value['target_sha256'] in targets:
                result[key] = value; ids.add(value['execution_id'])
    for eid in ids:
        # Do not freeze financial/outcome truth. New target ownership changes
        # bindings, attempt membership, worker/lease or the control send intent;
        # original outcome/settlement accounting may still progress unchanged.
        row=c.execute('SELECT * FROM executions WHERE id=?', (eid,)).fetchone()
        require(row is not None,'Original deployment execution required')
        result['execution:' + eid] = {k:row[k] for k in
            ('id','spec_id','resource','replication_of','investigator_id','created_at')}
        result['attempts:' + eid] = [{k:x[k] for k in
            ('id','execution_id','ordinal','worker_id','lease_expires_at','created_at')}
            for x in c.execute('SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal', (eid,))]
        for prefix in ('modal.control.dispatch.intent.v1:',):
            row = c.execute('SELECT value FROM meta WHERE key=?', (prefix + eid,)).fetchone()
            result[prefix + eid] = json.loads(row[0]) if row is not None else None
    return result


def require_target_change_allowed(runtime, c, target_sha256):
    """Deny-only seam for a future same-writer generation owner; never a grant.

    Callers still need a common lifetime fence for already-running operations
    and external phase-file changes. No reservation here is ever released.
    """
    require_digest(target_sha256)
    if _policy(runtime, c) is None:
        return
    require(all(r['body']['entry']['deny_target_sha256'] != target_sha256
                for r in _records(runtime, c).values()), 'Target held by unresolved fixed-role custody')


def _active(runtime, kind, payload, command_id):
    value = _CALL.get()
    require(value is not None and value[0].runtime is runtime
            and value[1:] == (kind, payload, command_id), 'Exact owned producer call required')
    value[0]._closed()
    return value[0]


def before(runtime, c, *, kind, payload, command_id):
    """Read-only; execute on the original writer connection before replay."""
    p = _policy(runtime, c)
    if p is None and kind != INSTALL:
        return None
    require(type(runtime) is Runtime and c.in_transaction, 'Original active writer required')
    state = dict(kind=kind, payload=_copy(payload), command_id=command_id, head=runtime._head(c),
                 policy=p, own=_rows(c, PREFIX, 1 + 5 * LIMIT), protected={})
    if kind == INSTALL:
        owner = _active(runtime, kind, payload, command_id)
        require(p is None and not state['own'], 'No ownership adoption or replacement')
        root = stage.base._policy(runtime, c); require(root is not None, 'Original finite root required')
        _entries(root, payload['entries']); state['root'] = root
    else:
        reserves = _records(runtime, c)
        state['targets'] = _targets(c, {r['body']['entry']['deny_target_sha256'] for r in reserves.values()})
        for aidkey, r in reserves.items():
            aid = aidkey[len(RESERVED):]
            state['protected'][aid] = _protected(runtime, c, r)
            b = r['body']; bid = runtime._meta(c, remote.ATTEMPT + aid)
            matches = ((kind == 'attempt.claimed' and payload.get('execution_id') == b['execution_id'])
                or (kind == 'remote.admission.bound' and payload.get('request', {}).get('binding', {}).get('attempt_id') == aid)
                or (kind == 'remote.acceptance.submission_prepared' and payload.get('binding_id') == bid and bid is not None))
            if matches:
                owner = _active(runtime, kind, payload, command_id)
                state['transition'] = (aid, r)
                owner._transition(c, kind, payload, command_id, r)
            if kind == start.START and payload.get('binding_id') == bid and bid is not None:
                require(False, 'Configured-generation send/start bridge is unavailable')
        if kind in (RESERVE, RETAIN):
            owner = _active(runtime, kind, payload, command_id)
            state['owner'] = owner
    if kind in (INSTALL, RESERVE, RETAIN):
        _WRITER.set((runtime, c, kind, payload, command_id))
    return state


def after(runtime, c, previous):
    """Read-only validation after the existing stage after() has succeeded."""
    if previous is None:
        require(runtime._meta(c, POLICY) is None and not _rows(c, PREFIX, 1), 'Unverified ownership appeared')
        return
    kind = previous['kind']; own = _rows(c, PREFIX, 1 + 5 * LIMIT)
    expected = dict(previous['own'])
    if kind == INSTALL:
        p = dict(schema='fixed-role-effect-ownership/1', entries=previous['payload']['entries'],
                 root_sha256=digest(previous['root']), source_sha256=sources(), command_id=previous['command_id'])
        expected[POLICY] = p
    elif kind == RESERVE:
        body = previous['owner']._reservation(c, previous['payload'])
        # Reservation publication is written only in finalize().
        previous['reservation'] = body
    require(own == expected, 'Ownership records may change only in the fixed finalizer')
    if previous['policy'] is not None:
        require(runtime._meta(c, POLICY) == previous['policy'], 'Ownership policy immutable')
        targets = {r['body']['entry']['deny_target_sha256'] for r in _rows(c, RESERVED).values()}
        require(_targets(c, targets) == previous['targets'], 'Held target deployment transition refused')
        for aid, old in previous['protected'].items():
            r = runtime._meta(c, RESERVED + aid)
            now = _protected(runtime, c, r)
            if previous.get('transition', (None,))[0] == aid:
                owner = _active(runtime, kind, previous['payload'], previous['command_id'])
                owner._transition_after(c, kind, previous['payload'], r, old, now)
            else:
                require(now == old, 'Competing owner, binding, start or legacy send refused')


def finalize(runtime, c, previous, *, result):
    """After existing stage proof publication; never manufacture old records."""
    if previous is None:
        return
    stage.base._writer_publication(c, previous, result)
    kind = previous['kind']; publication = _seal(previous, result)
    if kind == INSTALL:
        _policy(runtime, c)
    elif kind == RESERVE:
        body = previous['reservation']
        require(result == {**body, **FALSE, 'head': result['head']}, 'Exact reservation result required')
        _insert(c, RESERVED + body['attempt_id'], dict(body=body, publication=publication))
    elif 'transition' in previous:
        aid, r = previous['transition']
        owner = _active(runtime, kind, previous['payload'], previous['command_id'])
        prefix, prior = {'attempt.claimed': (CLAIMED, r),
            'remote.admission.bound': (BOUND, runtime._meta(c, CLAIMED + aid)),
            'remote.acceptance.submission_prepared': (PUBLISHED, runtime._meta(c, BOUND + aid))}[kind]
        if prefix == CLAIMED:
            proof = stage.require_historical(runtime, c, r['body']['execution_id'])
            require(proof['original'] == r['body']['claim_proof']
                    and result['dispatch_authorized'] is True and result['command_replayed'] is False,
                    'Genuine original claim and stage finalizer required')
        if prefix == PUBLISHED:
            intent, _ = owner._acceptance(r)._intent(c, result['submission_id'])
            require(result['intent_sha256'] == digest(intent), 'Original acceptance result required')
        _insert(c, prefix + aid, dict(previous_sha256=digest(prior), publication=publication))
    elif kind == RETAIN:
        aid = previous['payload']['attempt_id']
        _insert(c, WIRE + aid, dict(previous_sha256=digest(runtime._meta(c, PUBLISHED + aid)), publication=publication))
    _records(runtime, c)
    _WRITER.set(None)


class FixedRoleEffectOwnership:
    """Closed prospective producer/custody component; no SDK or send method."""
    __slots__ = ('runtime','science','admission','_acceptances')
    def __setattr__(self, name, value):
        raise AttributeError('Immutable ownership collaborators')
    def __init_subclass__(cls, **kw):
        raise TypeError('Closed ownership component')

    def __init__(self, runtime, *, science, admission, acceptances):
        require(type(runtime) is Runtime and type(science) is ScientificWorkerClaim and science.runtime is runtime
                and type(admission) is remote.RemoteAdmission and admission.runtime is runtime
                and type(acceptances) is dict and set(acceptances) <= {'training','evaluation'} and acceptances
                and all(type(x) is RemoteAcceptance and x.runtime is runtime for x in acceptances.values()),
                'Exact same-runtime original collaborators required')
        require(runtime not in _REGISTRY, 'Immutable ownership registration')
        require(len(_REGISTRY) < LIMIT, 'Ownership registration bound')
        for k,v in dict(runtime=runtime, science=science, admission=admission,
                        _acceptances=tuple(sorted(acceptances.items()))).items():
            object.__setattr__(self,k,v)
        _REGISTRY[runtime] = self
        self._closed()

    def _closed(self):
        require(_METHODS == (ScientificWorkerClaim.claim, ScientificWorkerClaim._bound,
                remote.RemoteAdmission.bind_claim, remote.RemoteAdmission._current,
                RemoteAcceptance.prepare_submission, RemoteAcceptance._intent)
                and not ({'bind_claim','_current'} & vars(self.admission).keys()), 'Original methods changed')

    @contextmanager
    def _call(self, kind, payload, command_id):
        self._closed(); require(_CALL.get() is None, 'No nested ownership operation')
        token = _CALL.set((self, kind, payload, command_id))
        try:
            yield
        finally:
            _CALL.reset(token); _WRITER.set(None)

    def _writer(self, c, kind, payload, command):
        require(_WRITER.get() == (self.runtime, c, kind, payload, command), 'Ownership hooks are not mounted')

    def install(self, entries, *, expected_head, command_id):
        require_digest(expected_head); _identifier(command_id); entries = _copy(entries)
        payload = dict(entries=entries)
        def action(c):
            self._writer(c, INSTALL, payload, command_id)
            root = stage.base._policy(self.runtime,c); _entries(root,entries)
            self.science._release(c)
            for _, a in self._acceptances: a._release(c)
            p = dict(schema='fixed-role-effect-ownership/1', entries=entries, root_sha256=digest(root),
                     source_sha256=sources(), command_id=command_id)
            _insert(c,POLICY,p); return p
        with self._call(INSTALL,payload,command_id):
            return self.runtime._mutate(INSTALL,payload,action,expected_head=expected_head,command_id=command_id)

    def _prepared(self,c,stage_id):
        p = _policy(self.runtime,c); require(p is not None,'Installed ownership policy required')
        matches = [e for e in p['entries'] if e['stage_id'] == stage_id]
        require(len(matches)==1,'Declared fixed producer required'); entry = matches[0]
        root=stage.base._policy(self.runtime,c); values=stage.base._bindings(self.runtime,c,root)
        require(stage_id in values,'Genuine published stage preparation required')
        value=values[stage_id]; b=value['binding']; resolved,_=stage._entry(self.runtime,c,root,b['execution_id'])
        require(stage.base._producer(self.runtime,resolved) is self.science,'Registered original scientific graph required')
        original=value['publication']['result']; origin=original['compilation_id' if b['kind']=='training' else 'followup_id']
        if b['kind']=='training':
            from . import remote_intervention_records as records
            retained=records.require_compilation(self.runtime,c,origin)
            compiled=retained['envelope']['compiled']
        else:
            _,compiled,_=self.science.admission.followup._retained(c,origin)
        return p,entry,value,origin,compiled

    def _reservation(self,c,payload):
        require(set(payload)=={'stage_id','producer_command_id','token_sha256'},'Closed reservation payload')
        p,entry,value,origin,compiled=self._prepared(c,payload['stage_id']); b=value['binding']
        aid,eid=b['attempt_id'],b['execution_id']; token=_private(self.runtime,c,payload['token_sha256'],64)
        require(len(token)==64 and all(x in b'0123456789abcdef' for x in token),'Original private token required')
        require(self.runtime._meta(c,RESERVED+aid) is None and self.runtime._meta(c,OWNER+aid) is None
                and self.runtime._meta(c,remote.ATTEMPT+aid) is None
                and self.runtime._meta(c,remote.TOKEN+payload['token_sha256']) is None
                and self.runtime._meta(c,SCIENCE_CLAIM+eid) is None,'Fresh first producer only; no adoption')
        # Scan actual legacy sends too, including malformed ownerless records.
        for prefix in LEGACY_SEND:
            for key,item in _rows(c,prefix,4096).items():
                require(item.get('attempt_id') != aid,'Legacy send already owns attempt')
                sid=key[len(prefix):]; intent=self.runtime._meta(c,SUBMISSION+sid)
                require(intent is None or intent['request']['binding']['attempt_id'] != aid,'Legacy send owns original intent')
        commands={prefix:'fixed-role-'+name+'-'+digest(payload['producer_command_id'])
                  for prefix,name in ((CLAIMED,'claim'),(BOUND,'bind'),(PUBLISHED,'publish'))}
        require(all(c.execute('SELECT 1 FROM commands WHERE id=?',(x,)).fetchone() is None
                    for x in commands.values()),'Original command identity already consumed')
        proof=self.science._bound(c,b['kind'],origin,eid,commands[CLAIMED])
        stage._budget(self.runtime,c,stage.base._policy(self.runtime,c));stage._capacity(c,'cpu',after=False)
        return dict(schema='fixed-role-producer-reservation/1',entry=entry,policy_sha256=digest(p),
            stage_binding_sha256=digest(value),execution_id=eid,attempt_id=aid,role=b['kind'],origin_id=origin,
            commands=commands,claim_proof=proof,compiled=compiled,token_sha256=payload['token_sha256'])

    def _acceptance(self,r):
        a=dict(self._acceptances).get(r['body']['role']);require(a is not None,'Exact role acceptance required');return a

    def _transition(self,c,kind,payload,command,r):
        b=r['body'];aid=b['attempt_id']
        token=_private(self.runtime,c,b['token_sha256'],64)
        require(len(token)==64 and all(x in b'0123456789abcdef' for x in token),'Retained original token custody required')
        prefix={'attempt.claimed':CLAIMED,'remote.admission.bound':BOUND,
                'remote.acceptance.submission_prepared':PUBLISHED}[kind]
        require(command==b['commands'][prefix] and self.runtime._meta(c,prefix+aid) is None,
                'Exact fresh original command required')
        if kind=='attempt.claimed':
            require(payload==dict(execution_id=b['execution_id'],worker_id=b['entry']['worker_id'],
                    lease_seconds=b['entry']['lease_seconds'])
                and self.science._bound(c,b['role'],b['origin_id'],b['execution_id'],command)==b['claim_proof'],
                'Exact reserved original claim required')
        else:
            claim=self.runtime._meta(c,CLAIMED+aid);require(claim is not None,'Claim publication not retained')
            stage.require_fresh(self.runtime,c,b['execution_id'])
            result=claim['publication']['result'];compiled=b['compiled']
            request=dict(schema_version=1,kind='remote_worker_request',binding=dict(execution_id=b['execution_id'],
                attempt_id=aid,spec_id=result['spec_id'],claim_id=b['commands'][CLAIMED],claim_head=result['head']),
                spec=compiled['worker_spec'],worker_spec_sha256=digest(compiled['worker_spec']))
            request['request_sha256']=digest(request)
            if kind=='remote.admission.bound':
                require(payload['request']==request and payload['token_sha256']==b['token_sha256']
                        and payload['grant'] is None and payload['expires_at']<=result['lease_expires_at']
                        and payload['expires_at']<=time.time()+b['entry']['binding_lifetime_seconds'],
                        'Exact owned claim/request/token/expiry required')
            else:
                bound=self.runtime._meta(c,BOUND+aid);require(bound is not None,'Binding publication not retained')
                require(payload==dict(binding_id=bound['publication']['result']['binding_id'],
                    scientific_context=compiled['scientific_context']),'Exact owned original acceptance context required')
                start._binding(self.runtime,c,payload['binding_id'])

    def _transition_after(self,c,kind,payload,r,old,now):
        b=r['body'];aid=b['attempt_id'];expected=dict(old)
        if kind=='attempt.claimed':
            expected[SCIENCE_CLAIM+b['execution_id']]=b['claim_proof']
        elif kind=='remote.admission.bound':
            bid=payload['binding_id'];expected.update({remote.ATTEMPT+aid:bid,
                remote.TOKEN+b['token_sha256']:bid,remote.BINDING+bid:payload})
        else:
            sid=self.runtime._meta(c,OWNER+aid);require(type(sid) is str,'Original acceptance owner required')
            intent,binding=self._acceptance(r)._intent(c,sid)
            require(intent['preparation_command_id']==b['commands'][PUBLISHED]
                and binding['grant'] is None and intent['scientific_context']==b['compiled']['scientific_context'],
                'Genuine original acceptance publication required')
            expected.update({OWNER+aid:sid,SUBMISSION+sid:intent,HISTORY+sid:[]})
            expected.update({prefix+sid:None for prefix in LEGACY_SEND})
        require(now==expected,'Original action changed competing ownership or custody')

    def prepare(self, stage_id, *, expected_head, command_id):
        """Fresh-only sequence. Any lost return leaves custody held; never resume."""
        require_digest(expected_head);_identifier(command_id);_identifier(stage_id)
        token=secrets.token_hex(32).encode('ascii');token_sha=hashlib.sha256(token).hexdigest()
        payload=dict(stage_id=stage_id,producer_command_id=command_id,token_sha256=token_sha)
        reserve_command='fixed-role-reserve:'+digest(command_id)
        def reserve(c):
            self._writer(c,RESERVE,payload,reserve_command)
            _put_private(self.runtime,c,token)
            return {**self._reservation(c,payload),**FALSE}
        with self._call(RESERVE,payload,reserve_command):
            reserved=self.runtime._mutate(RESERVE,payload,reserve,expected_head=expected_head,command_id=reserve_command)
        aid=reserved['attempt_id'];b=reserved;entry=b['entry']
        claim_payload=dict(execution_id=b['execution_id'],worker_id=entry['worker_id'],lease_seconds=entry['lease_seconds'])
        # Each known local return may be followed by independent conversation.
        # Refresh CAS once, not the original claim identity or domain proof:
        # the next supplied writer revalidates ownership, stage and current gates.
        # A race after this read still refuses; no CAS retry or unknown recovery.
        with self._call('attempt.claimed',claim_payload,b['commands'][CLAIMED]):
            grant=self.science.claim(b['role'],b['origin_id'],b['execution_id'],entry['worker_id'],
                lease_seconds=entry['lease_seconds'],expected_head=self.runtime.snapshot()['head'],command_id=b['commands'][CLAIMED])
        require(grant['dispatch_authorized'] is True and grant['command_replayed'] is False,'Fresh original claim return required')
        request=dict(schema_version=1,kind='remote_worker_request',binding=dict(execution_id=b['execution_id'],
            attempt_id=aid,spec_id=grant['spec_id'],claim_id=b['commands'][CLAIMED],claim_head=grant['head']),
            spec=b['compiled']['worker_spec'],worker_spec_sha256=digest(b['compiled']['worker_spec']))
        request['request_sha256']=digest(request)
        with self.runtime._read() as c:
            a=self._acceptance(dict(body=b));deployment=a.observer.pins()['deployment_identity']
            values=_rows(c,remote.RELEASE,4096)
            matches=[v['release'] for v in values.values() if digest(v['release'])==request['spec']['release_sha256']]
            require(len(matches)==1,'Installed exact compiled worker release required');release=matches[0]
            require(deployment['worker_release_sha256']==digest(release),'Original observer release differs')
        expiry=min(int(grant['lease_expires_at']),int(time.time())+entry['binding_lifetime_seconds'],
                   int(time.time())+release['caps']['timeout_seconds'])
        bind_payload=dict(schema_version=1,binding_id='radm_'+request['request_sha256'],request=request,
            release_id=release['release_id'],release_sha256=digest(release),token_sha256=token_sha,expires_at=expiry,grant=None)
        with self._call('remote.admission.bound',bind_payload,b['commands'][BOUND]):
            bound=self.admission.bind_claim(request,release_id=release['release_id'],release_sha256=digest(release),
                token_sha256=token_sha,expires_at=expiry,expected_head=self.runtime.snapshot()['head'],command_id=b['commands'][BOUND])
        pub_payload=dict(binding_id=bound['binding_id'],scientific_context=b['compiled']['scientific_context'])
        with self._call('remote.acceptance.submission_prepared',pub_payload,b['commands'][PUBLISHED]):
            result=a.prepare_submission(bound['binding_id'],scientific_context=b['compiled']['scientific_context'],
                expected_head=self.runtime.snapshot()['head'],command_id=b['commands'][PUBLISHED])
        return dict(submission_id=result['submission_id'],attempt_id=aid,binding_id=bound['binding_id'],
                    original_intent_sha256=result['intent_sha256'],head=result['head'],**FALSE)

    def retain_wire(self, submission_id, *, envelope, prepared_request, expected_head):
        """One-use private candidate custody; no profile/generation qualification."""
        require_digest(expected_head)
        require(type(envelope) is bytes and 0<len(envelope)<=MAX_WIRE
            and type(prepared_request) is bytes and 0<len(prepared_request)<=2*MAX_WIRE,'Bounded immutable candidate bytes')
        with self.runtime._read() as c:
            matches=[r for r in _records(self.runtime,c).values() if self.runtime._meta(c,OWNER+r['body']['attempt_id'])==submission_id]
            require(len(matches)==1,'Only new owned original submission qualifies');r=matches[0]
        aid=r['body']['attempt_id'];payload=dict(attempt_id=aid,submission_id=submission_id,
            envelope_sha256=hashlib.sha256(envelope).hexdigest(),protobuf_sha256=hashlib.sha256(prepared_request).hexdigest())
        def action(c):
            self._writer(c,RETAIN,payload,None)
            require(self.runtime._meta(c,WIRE+aid) is None and self.runtime._meta(c,PUBLISHED+aid) is not None,'Candidate already consumed or not published')
            intent,binding=self._acceptance(r)._intent(c,submission_id)
            require(binding['grant'] is None,'Start already consumed')
            stage.require_fresh(self.runtime,c,r['body']['execution_id'])
            value=json.loads(envelope)
            require(type(value) is dict and set(value)=={'schema','profile_sha256','submission_id','deployment_identity_sha256','token','request','release'}
                and canonical_json(value)==envelope and value['schema']=='private-role-invocation/1'
                and value['submission_id']==submission_id and value['request']==intent['request'] and value['release']==intent['release']
                and value['token'].encode('ascii')==_private(self.runtime,c,r['body']['token_sha256'],64),
                'Candidate must retain exact original intent and private token')
            require_digest(value['profile_sha256']);require_digest(value['deployment_identity_sha256'])
            from .modal_rpc import prepare_send
            require(prepare_send(intent['observer_pins']['deployment_identity']['function_id'],envelope)==prepared_request,
                    'Exact original fixed unary protobuf projection required')
            return dict(schema='fixed-role-wire-custody/1',attempt_id=aid,submission_id=submission_id,
                producer_id=r['body']['entry']['producer_id'],original_intent_sha256=digest(intent),
                original_dispatch_request_sha256=intent['dispatch_request_sha256'],
                envelope_sha256=_put_private(self.runtime,c,envelope),protobuf_sha256=_put_private(self.runtime,c,prepared_request),
                deny_target_sha256=r['body']['entry']['deny_target_sha256'],nonce=secrets.token_hex(16),
                send_committed=False,**FALSE)
        with self._call(RETAIN,payload,None):
            return self.runtime._mutate(RETAIN,payload,action,expected_head=expected_head)

    def commit_send_once(self, *args, **kwargs):
        require(False,'Configured-generation/common-lifetime-fence bridge unavailable; no send grant')

    def inspect(self, attempt_id):
        """Inert custody inspection after loss/restart; never resumes a phase."""
        _identifier(attempt_id);self._closed()
        with self.runtime._read() as c:
            require(_policy(self.runtime,c) is not None,'Installed ownership policy required')
            records=_records(self.runtime,c);r=records.get(RESERVED+attempt_id)
            require(r is not None,'Original owned reservation required')
            _private(self.runtime,c,r['body']['token_sha256'],64)
            present=[p for p in (CLAIMED,BOUND,PUBLISHED,WIRE) if self.runtime._meta(c,p+attempt_id) is not None]
            if CLAIMED in present:
                stage.require_historical(self.runtime,c,r['body']['execution_id'])
            sid=None
            if BOUND in present:
                bid=self.runtime._meta(c,BOUND+attempt_id)['publication']['result']['binding_id']
                start._binding(self.runtime,c,bid)
            if PUBLISHED in present:
                sid=self.runtime._meta(c,PUBLISHED+attempt_id)['publication']['result']['submission_id']
                self._acceptance(r)._intent(c,sid)
            if WIRE in present:
                value=self.runtime._meta(c,WIRE+attempt_id)['publication']['result']
                _private(self.runtime,c,value['envelope_sha256'],MAX_WIRE)
                _private(self.runtime,c,value['protobuf_sha256'],2*MAX_WIRE)
            return dict(attempt_id=attempt_id,submission_id=sid,
                phase=('wire_held' if WIRE in present else 'published' if PUBLISHED in present else
                       'bound' if BOUND in present else 'claimed' if CLAIMED in present else 'reserved'),
                send_committed=False,resumable=False,**FALSE)
