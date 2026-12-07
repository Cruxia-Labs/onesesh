"""694 closed original-operation producer; usable only in the reviewed mount.

Mount before() before replay, after() AFTER the existing stage after(), and
finalize() AFTER the existing stage finalizer, before SourcePhase.finish/commit.
The checked-in Runtime does not mount this module. No hook holds a writer over
an external operation. Claimed/unknown custody has no reset, retry or release.

Frozen V1 is not adopted. New source policy, common lifetime, current generation,
genuine claim/binding, one-use send and original START are separate predicates.
No constructor, restored permit or receipt string creates execution authority.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import base64
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import threading
import time
from weakref import WeakKeyDictionary

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from . import finite_stage_claim_v3 as stage
from . import finite_stage_start_v4 as start
from . import remote_admission as remote
from .remote_acceptance import RemoteAcceptance, OWNER, SUBMISSION, HISTORY
from .scientific_worker_claim_v1 import ScientificWorkerClaim, CLAIM as SCIENCE_CLAIM
from .remote_worker_io import _put_bytes, _read_bytes
from .source_phase import source_map
from .investigators import _identifier

PREFIX = 'fixed.role.effect.ownership.v2:'
POLICY = PREFIX + 'policy'
RESERVED = PREFIX + 'reserved:'
CLAIMED = PREFIX + 'claimed:'
BOUND = PREFIX + 'bound:'
PUBLISHED = PREFIX + 'published:'
WIRE = PREFIX + 'wire:'
SEND = PREFIX + 'send:'
ACK = PREFIX + 'ack:'
STARTED = PREFIX + 'start:'
READ = PREFIX + 'read:'
OUTPUT = PREFIX + 'output:'
COMMIT = 'fixed.role.effect.send.committed.v2'
RECEIPT = 'fixed.role.effect.send.receipt.v2'
READ_BEGIN = 'fixed.role.effect.read.consumed.v2'
READ_RETAIN = 'fixed.role.effect.read.retained.v2'
OBSERVED = 'remote.acceptance.observed'
INSTALL = 'fixed.role.effect.ownership.installed.v2'
RESERVE = 'fixed.role.effect.producer.reserved.v2'
RETAIN = 'fixed.role.effect.wire.retained.v2'
OWN_KINDS = (INSTALL, RESERVE, RETAIN, COMMIT, RECEIPT, READ_BEGIN, READ_RETAIN)
LEGACY_SEND = ('modal.send.commit.v1:', 'scientific.operating.send.consumed.v1:')
DEPLOY_BINDINGS = ('deployment.control.execution.v1:', 'modal.deployment.execution.v1:')
LIMIT = 64
MAX_WIRE = 1024 * 1024
FALSE = dict(dispatch_authorized=False, start_authorized=False,
             configured_generation_authenticated=False, reservation_released=False)
_CALL = ContextVar('fixed_role_effect_ownership_call', default=None)
_WRITER = ContextVar('fixed_role_effect_ownership_writer', default=None)
_REGISTRY = WeakKeyDictionary()
_OBSERVE = ContextVar('fixed_role_effect_observation_v2', default=None)
_OBSERVATION_WRITER = ContextVar('fixed_role_effect_observation_writer_v2', default=None)
_METHODS = (ScientificWorkerClaim.claim, ScientificWorkerClaim._bound,
            remote.RemoteAdmission.bind_claim, remote.RemoteAdmission._current,
            RemoteAcceptance.prepare_submission, RemoteAcceptance._intent,
            RemoteAcceptance.observe, RemoteAcceptance._history, RemoteAcceptance._conflict)


def sources():
    # Genuine collaborators validate their own full releases independently.
    names = (
        'fixed_role_effect_ownership_v2.py', 'runtime.py', 'contracts.py',
        'finite_stage_preparation_v3.py', 'finite_stage_claim_v3.py',
        'finite_stage_start_v4.py', 'scientific_worker_claim_v1.py',
        'remote_admission.py', 'remote_acceptance.py', 'remote_worker_io.py',
        'modal_rpc.py', 'modal_wire.py', 'deployment_control_v1.py', 'source_phase.py',
        'fixed_role_target_fence_v2.py', 'fixed_role_execution_owner_v1.py',
        'fixed_role_stage_service_v1.py', 'remote_completion_v2.py',
        'remote_worker_http.py', 'remote_completion_http_v2.py', 'remote_completion_http.py',
        'remote_admission_http.py', 'remote_worker_contracts.py', 'modal_observer.py')
    return {'src/research_lab/'+k:v for k,v in source_map(Path(__file__).parent,names).items()}


@dataclass(frozen=True, slots=True, repr=False)
class SendPermit:
    submission_id: str
    nonce: str
    prepared_request: bytes
    function_id: str
    generation_sha256: str
    publication_head: str


@dataclass(frozen=True, slots=True, repr=False)
class ReadPermit:
    submission_id: str
    intent_bytes: bytes
    send_receipt: object
    call_id: str
    input_id: str
    generation_sha256: str
    read_id: str


def _copy(value):
    return json.loads(canonical_json(value))


def _insert(c, key, value):
    require(c.execute('SELECT 1 FROM meta WHERE key=?', (key,)).fetchone() is None,
            'Ownership already consumed; inspect without retry')
    c.execute('INSERT INTO meta VALUES(?,?)', (key, canonical_json(value).decode()))


def _rows(c, prefix, limit=LIMIT):
    rows = c.execute('SELECT key,value FROM meta WHERE key>=? AND key<? ORDER BY key LIMIT ?',
                     (prefix, prefix+'\uffff', limit + 1)).fetchall()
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
            and p['schema'] == 'fixed-role-effect-ownership/2' and p['source_sha256'] == sources(),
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


def _qualified_output(receipt,timeout):
    """Recheck finite original transport semantics without another RPC."""
    from .modal_rpc import _sdk,_id,_timeout
    from .modal_wire import decode_return_bytes
    api=_sdk();timeout=_timeout(timeout)
    request=api.FunctionGetOutputsRequest(function_call_id=receipt.call_id,max_values=2,
        timeout=min(25.0,timeout/2),last_entry_id='0-0',clear_on_success=False,start_idx=0,end_idx=0)
    require(receipt.request_sha256==hashlib.sha256(request.SerializeToString(deterministic=True)).hexdigest(),
            'Exact consumed original read request required')
    if receipt.state=='unknown':return
    raw=receipt.raw_response
    require(type(raw) is bytes,'Known output needs actual complete protobuf')
    response=api.FunctionGetOutputsResponse.FromString(raw)
    require(response.SerializeToString()==raw and response.num_unfinished_inputs>=0
            and list(response.idxs) in ([],[0]) and receipt.num_unfinished_inputs==response.num_unfinished_inputs,
            'Original output serialization/index changed')
    if receipt.state=='pending':
        require(not response.outputs and receipt.reason=='no_terminal_output' and receipt.payload is None,
                'Pending is only a no-terminal observation');return
    require(len(response.outputs)==1,'Exactly one original terminal output required')
    item=response.outputs[0];result=item.result
    require(item.input_id==receipt.input_id and item.idx==0 and item.HasField('result')
        and item.retry_count==0 and receipt.task_id==_id(item.task_id,'ta') and response.num_unfinished_inputs==0
        and receipt.provider_status==result.status and receipt.data_format==item.data_format,
        'Original terminal identifiers/retry policy changed')
    if receipt.state=='failed':
        require(result.status in (2,3,4,5,6,7) and receipt.reason=='opaque_provider_failure'
                and receipt.payload is None,'Bound opaque failure only');return
    require(receipt.state=='completed' and receipt.reason=='bound_cbor_bytes'
        and result.status==api.GenericResult.GENERIC_STATUS_SUCCESS and item.data_format==api.DATA_FORMAT_CBOR
        and result.WhichOneof('data_oneof')=='data'
        and not (result.exception or result.traceback or result.serialized_tb or result.tb_line_cache
                 or result.propagation_reason or result.exitcode)
        and receipt.payload==decode_return_bytes(result.data),'Original complete bounded CBOR result required')


def _records(runtime, c):
    rows = _rows(c, PREFIX, 1 + 72 * LIMIT)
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
        sid = runtime._meta(c, OWNER+aid)
        if sid is None:
            continue
        chain = last
        for prefix,kind in ((SEND,COMMIT),(ACK,RECEIPT),(STARTED,start.START)):
            value=runtime._meta(c,prefix+sid)
            if value is None:
                continue
            predecessor=WIRE+aid if prefix==SEND else SEND+sid if prefix==ACK else ACK+sid
            require(runtime._meta(c,predecessor) is not None,'Missing owned effect predecessor')
            require(type(value) is dict and set(value)=={'body','previous_sha256','publication'}
                    and value['previous_sha256']==digest(chain),'Exact original effect chain required')
            _publication(c,value['publication'])
            require(value['publication']['kind']==kind and value['body']['submission_id']==sid,
                    'Effect publication subject changed')
            if prefix!=STARTED:
                require(value['publication']['result']=={**value['body'],'head':value['publication']['result']['head']},
                        'Effect result changed')
            expected.add(prefix+sid);chain=value
        reads=_rows(c,READ+sid+':',32)
        require(not reads or runtime._meta(c,ACK+sid) is not None,'Reads require original accepted ACK')
        for key,value in reads.items():
            require(type(value) is dict and set(value)=={'body','previous_sha256','publication'}
                    and value['previous_sha256']==digest(runtime._meta(c,ACK+sid)), 'Read consumption ACK changed')
            _publication(c,value['publication'])
            body=value['body'];rid=key[len(READ):]
            require(body['read_id']==rid and body['submission_id']==sid and value['publication']['kind']==READ_BEGIN
                    and value['publication']['result']=={**body,'head':value['publication']['result']['head']},
                    'Exact read consumption publication required')
            expected.add(key)
            output=runtime._meta(c,OUTPUT+rid)
            if output is not None:
                require(type(output) is dict and set(output)=={'body','previous_sha256','publication'}
                        and output['previous_sha256']==digest(value),'Retained output consumption changed')
                _publication(c,output['publication'])
                require(output['body']['read_id']==rid and output['publication']['kind']==READ_RETAIN
                        and output['publication']['result']=={**output['body'],'head':output['publication']['result']['head']},
                        'Exact whole output publication required')
                expected.add(OUTPUT+rid)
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


def _observation_context(runtime, c, kind, payload, command_id):
    value = _OBSERVATION_WRITER.get()
    require(value is not None and value['runtime'] is runtime and value['connection'] is c
            and c.in_transaction and kind == OBSERVED and value['kind'] == kind
            and canonical_json(value['payload']) == canonical_json(payload)
            and value['command_id'] == command_id
            and _OBSERVE.get() == (value['owner'], payload['submission_id'])
            and _REGISTRY.get(runtime) is value['owner'],
            'Exact enrolled original observation writer required')
    value['owner']._closed()
    return value


def _observation_publication(c, value):
    """Authenticate original fact ingress on its actual supplied connection."""
    from .remote_acceptance import OBSERVATION, READBACK_COMMAND, NO_AUTHORITY
    runtime=value['runtime'];owner=value['owner'];r=value['reservation'];payload=value['payload']
    sid=payload['submission_id'];acceptance=owner._acceptance(r)
    _,intent,_=owner._owned(c,sid)
    require(canonical_json(intent)==canonical_json(value['intent']), 'Observation intent changed')
    now=_protected(runtime,c,r)
    observed=owner._observe_after(c,r,payload,value['protected'],now)
    identifiers,records=acceptance._history(c,intent)
    old_ids=value['identifiers'];old_records=value['records']
    expected_ids=list(old_ids)
    expected_records=list(old_records)
    if payload['observation_id'] not in old_ids:
        expected_ids.append(payload['observation_id']);expected_records.append(observed)
    require(canonical_json(identifiers)==canonical_json(expected_ids)
            and canonical_json(records)==canonical_json(expected_records)
            and runtime._meta(c,OBSERVATION+payload['observation_id'])==observed,
            'Only the exact original whole observation may append')
    command_key=READBACK_COMMAND+digest(payload['readback_command_id'])
    expected_command=value['readback_command']
    if expected_command is None:
        expected_command=dict(submission_id=sid,physical_command_id=value['command_id'],payload=payload)
    require(canonical_json(runtime._meta(c,command_key))==canonical_json(expected_command),
            'Original logical readback custody changed')
    return dict(submission_id=sid,observation_id=payload['observation_id'],
        terminal_state=observed['facts']['terminal_state'],
        unresolved_conflict=acceptance._conflict(records),**NO_AUTHORITY)


def require_observation_delta(runtime,c,*,kind,payload,command_id,previous,current):
    """One original non-authorizing fact may restore only its original hold.

    This is a source-owned bridge for the stage accounting hook, not a kind or
    caller flag. The original observation before-hook must have enrolled this
    exact Runtime/connection before action; all original rows and facts remain
    checked again, and the event/command result is joined in finalize().
    """
    value=_observation_context(runtime,c,kind,payload,command_id)
    require(canonical_json(previous)==canonical_json(value['state'])
            and canonical_json(current)==canonical_json(stage.base.contract.before(runtime,c)),
            'Exact original observation row snapshots required')
    result=_observation_publication(c,value)
    require(result['unresolved_conflict'] is True, 'Only genuine contradictory facts restore a hold')
    eid=value['reservation']['body']['execution_id']
    require(set(previous)==set(current)=={'specifications','executions','attempts','outcomes','ledger'}
            and all(canonical_json(current[k])==canonical_json(previous[k])
                    for k in ('specifications','attempts','outcomes')),
            'Observation cannot add an outcome, attempt or specification')
    expected_executions=_copy(previous['executions'])
    run=expected_executions[eid]
    run['reservation_nano_usd']=max(run['reservation_nano_usd'],run['original_reservation_nano_usd'])
    run['needs_reconciliation']=1
    require(canonical_json(current['executions'])==canonical_json(expected_executions),
            'Observation may change only its two original hold fields')
    expected_ledger=_copy(previous['ledger']);total=expected_ledger[eid]
    total['effective_hold']=max(run['reservation_nano_usd'],total['unsettled']+
        max(0,total['settled_known']-(run['settled_spend_nano_usd'] or 0)))
    require(canonical_json(current['ledger'])==canonical_json(expected_ledger),
            'Original observation hold arithmetic changed')
    value['accounting_result']=result
    return frozenset((eid,))


def before(runtime, c, *, kind, payload, command_id):
    """Read-only; execute on the original writer connection before replay."""
    p = _policy(runtime, c)
    if p is None and kind != INSTALL:
        return None
    require(type(runtime) is Runtime and c.in_transaction, 'Original active writer required')
    state = dict(kind=kind, payload=_copy(payload), command_id=command_id, head=runtime._head(c),
                 policy=p, own=_rows(c, PREFIX, 1 + 72 * LIMIT), protected={})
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
                owner=_active(runtime,kind,payload,command_id)
                owner._start_guard(c,r,payload)
                state['starting']=(aid,r)
            if kind==OBSERVED and payload.get('submission_id')==runtime._meta(c,OWNER+aid):
                observed=_OBSERVE.get()
                require(observed is not None and observed[0].runtime is runtime
                        and observed[1]==payload['submission_id']
                        and _REGISTRY.get(runtime) is observed[0], 'Owned original observation required')
                owner=observed[0];owner._closed()
                from .remote_acceptance import READBACK_COMMAND
                require(_OBSERVATION_WRITER.get() is None and type(payload) is dict
                        and set(payload)=={'submission_id','observation_id','intent_sha256',
                                          'observed_from_head','readback_command_id'}
                        and command_id=='remote-acceptance-observe:'+digest(payload),
                        'Exact original physical observation command required')
                _,intent,_=owner._owned(c,payload['submission_id'])
                require(payload['intent_sha256']==digest(intent), 'Original observed intent differs')
                identifiers,records=owner._acceptance(r)._history(c,intent)
                _OBSERVATION_WRITER.set(dict(runtime=runtime,connection=c,owner=owner,kind=kind,
                    payload=_copy(payload),command_id=command_id,reservation=r,intent=intent,
                    protected=state['protected'][aid],identifiers=identifiers,records=records,
                    readback_command=runtime._meta(c,READBACK_COMMAND+digest(payload['readback_command_id'])),
                    state=stage.base.contract.before(runtime,c)))
                state['observing']=(aid,r,observed[0])
        if kind in OWN_KINDS:
            owner = _active(runtime, kind, payload, command_id)
            state['owner'] = owner
    if kind in OWN_KINDS:
        _WRITER.set((runtime, c, kind, payload, command_id))
    return state


def after(runtime, c, previous):
    """Read-only validation after the existing stage after() has succeeded."""
    if previous is None:
        require(runtime._meta(c, POLICY) is None and not _rows(c, PREFIX, 1), 'Unverified ownership appeared')
        return
    kind = previous['kind']; own = _rows(c, PREFIX, 1 + 72 * LIMIT)
    expected = dict(previous['own'])
    if kind == INSTALL:
        p = dict(schema='fixed-role-effect-ownership/2', entries=previous['payload']['entries'],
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
            elif previous.get('starting',(None,))[0]==aid:
                owner=_active(runtime,kind,previous['payload'],previous['command_id'])
                owner._start_after(c,r,previous['payload'],old,now)
            elif previous.get('observing',(None,))[0]==aid:
                context=_observation_context(runtime,c,kind,previous['payload'],previous['command_id'])
                context['expected_result']=_observation_publication(c,context)
                if 'accounting_result' in context:
                    require(context['accounting_result']==context['expected_result'],
                            'Contradictory observation changed after accounting')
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
    elif kind in (COMMIT,RECEIPT,READ_BEGIN,READ_RETAIN):
        owner=_active(runtime,kind,previous['payload'],previous['command_id'])
        owner._effect_finalize(c,kind,result,publication)
    elif 'starting' in previous:
        aid,r=previous['starting'];sid=runtime._meta(c,OWNER+aid)
        require(result['start_authorized'] is True and runtime._meta(c,STARTED+sid) is None,
                'Original one-use START grant required')
        start.require_historical(runtime,c,previous['payload']['binding_id'])
        _insert(c,STARTED+sid,dict(body=dict(submission_id=sid,binding_id=previous['payload']['binding_id']),
            previous_sha256=digest(runtime._meta(c,ACK+sid)),publication=publication))
    elif 'observing' in previous:
        context=_observation_context(runtime,c,kind,previous['payload'],previous['command_id'])
        expected=_observation_publication(c,context)
        require(context.get('expected_result')==expected and result=={**expected,'head':result['head']},
                'Original non-authorizing observation result changed')
    _records(runtime, c)
    _WRITER.set(None)


class FixedRoleEffectOwnershipV2:
    """Closed prospective producer/custody component; no SDK or send method."""
    __slots__ = ('runtime','science','admission','_acceptances','_owner','_issued','_lock')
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
                        _acceptances=tuple(sorted(acceptances.items())),_owner=None,
                        _issued={},_lock=threading.RLock()).items():
            object.__setattr__(self,k,v)
        _REGISTRY[runtime] = self
        self._closed()

    def _closed(self):
        require(_METHODS == (ScientificWorkerClaim.claim, ScientificWorkerClaim._bound,
                remote.RemoteAdmission.bind_claim, remote.RemoteAdmission._current,
                RemoteAcceptance.prepare_submission, RemoteAcceptance._intent,
                RemoteAcceptance.observe, RemoteAcceptance._history, RemoteAcceptance._conflict)
                and not ({'bind_claim','_current'} & vars(self.admission).keys()), 'Original methods changed')

    def bind_owner_once(self,owner):
        from .fixed_role_execution_owner_v1 import FixedRoleExecutionOwner
        require(type(owner) is FixedRoleExecutionOwner and owner.runtime is self.runtime
                and self._owner is None,'One exact same-runtime execution owner required')
        object.__setattr__(self,'_owner',owner)

    def _client(self,route,*,fresh=False):
        self._closed();require(self._owner is not None,'Same genuine owned client required')
        self._owner._assert_active(route)
        if fresh:require(not self._owner.stop_requested(),'New owned operation stopped')

    def _owned(self,c,submission_id):
        require(type(submission_id) is str,'Original submission identity required')
        matches=[r for r in _records(self.runtime,c).values()
                 if self.runtime._meta(c,OWNER+r['body']['attempt_id'])==submission_id]
        require(len(matches)==1,'One new original owned submission required')
        r=matches[0];intent,binding=self._acceptance(r)._intent(c,submission_id)
        return r,intent,binding

    def _generation(self,c,r,intent,*,fresh):
        from .fixed_role_target_fence_v2 import require_generation
        generation=require_generation(self.runtime,c,role=r['body']['role'],
            target_sha256=r['body']['entry']['deny_target_sha256'],fresh=fresh)
        require(digest(generation)==r['body']['generation_sha256']
                and generation['observer_identity']==intent['observer_pins']['deployment_identity']
                and intent['observer_pins']['provider']=='modal','Intent belongs to exact owned generation')
        return generation

    def _write_effect(self,kind,payload,action,*,expected_head=None,command_id=None):
        def guarded(c):
            self._writer(c,kind,payload,command_id)
            return action(c)
        with self._call(kind,payload,command_id):
            return self.runtime._mutate(kind,payload,guarded,expected_head=expected_head,command_id=command_id)

    def _effect_finalize(self,c,kind,result,publication):
        body={k:v for k,v in result.items() if k!='head'};sid=body['submission_id']
        r,_,_=self._owned(c,sid);aid=r['body']['attempt_id']
        if kind==COMMIT:key,prior=SEND+sid,self.runtime._meta(c,WIRE+aid)
        elif kind==RECEIPT:key,prior=ACK+sid,self.runtime._meta(c,SEND+sid)
        elif kind==READ_BEGIN:key,prior=READ+body['read_id'],self.runtime._meta(c,ACK+sid)
        else:key,prior=OUTPUT+body['read_id'],self.runtime._meta(c,READ+body['read_id'])
        require(prior is not None,'Original phase predecessor required')
        _insert(c,key,dict(body=body,previous_sha256=digest(prior),publication=publication))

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
            p = dict(schema='fixed-role-effect-ownership/2', entries=entries, root_sha256=digest(root),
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
        from .fixed_role_target_fence_v2 import require_generation
        generation=require_generation(self.runtime,c,role=b['kind'],
            target_sha256=entry['deny_target_sha256'],fresh=True)
        require(generation['observer_identity']['worker_release_sha256']==compiled['worker_spec']['release_sha256'],
                'Fresh scientific producer must bind the exact configured worker release')
        return dict(schema='fixed-role-producer-reservation/2',entry=entry,policy_sha256=digest(p),
            stage_binding_sha256=digest(value),execution_id=eid,attempt_id=aid,role=b['kind'],origin_id=origin,
            commands=commands,claim_proof=proof,compiled=compiled,token_sha256=payload['token_sha256'],
            generation_sha256=digest(generation))

    def _acceptance(self,r):
        a=dict(self._acceptances).get(r['body']['role']);require(a is not None,'Exact role acceptance required');return a

    def _transition(self,c,kind,payload,command,r):
        b=r['body'];aid=b['attempt_id']
        from .fixed_role_target_fence_v2 import require_generation
        generation=require_generation(self.runtime,c,role=b['role'],
            target_sha256=b['entry']['deny_target_sha256'],fresh=True)
        require(digest(generation)==b['generation_sha256'],
                'Configured lifetime changed during original producer publication')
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
        """One-use exact private wire, joined to the current owned generation."""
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
            generation=self._generation(c,r,intent,fresh=True)
            require(value['profile_sha256']==generation['profile_sha256']
                    and value['deployment_identity_sha256']==generation['configuration_sha256'],
                    'Actual configured generation projection required')
            from .modal_rpc import prepare_send
            require(prepare_send(intent['observer_pins']['deployment_identity']['function_id'],envelope)==prepared_request,
                    'Exact original fixed unary protobuf projection required')
            return dict(schema='fixed-role-wire-custody/2',attempt_id=aid,submission_id=submission_id,
                producer_id=r['body']['entry']['producer_id'],original_intent_sha256=digest(intent),
                original_dispatch_request_sha256=intent['dispatch_request_sha256'],
                envelope_sha256=_put_private(self.runtime,c,envelope),protobuf_sha256=_put_private(self.runtime,c,prepared_request),
                deny_target_sha256=r['body']['entry']['deny_target_sha256'],nonce=secrets.token_hex(16),
                generation_sha256=digest(generation),
                send_committed=False,**FALSE)
        with self._call(RETAIN,payload,None):
            return self.runtime._mutate(RETAIN,payload,action,expected_head=expected_head)

    def prepare_wire(self,submission_id,*,expected_head):
        """Build the fixed seven-field request from original private custody."""
        from .modal_rpc import prepare_send
        with self.runtime._read() as c:
            r,intent,_=self._owned(c,submission_id)
            generation=self._generation(c,r,intent,fresh=True)
            token=_private(self.runtime,c,r['body']['token_sha256'],64).decode('ascii')
            envelope=canonical_json(dict(schema='private-role-invocation/1',
                profile_sha256=generation['profile_sha256'],submission_id=submission_id,
                deployment_identity_sha256=generation['configuration_sha256'],token=token,
                request=intent['request'],release=intent['release']))
            protobuf=prepare_send(intent['observer_pins']['deployment_identity']['function_id'],envelope)
        return self.retain_wire(submission_id,envelope=envelope,prepared_request=protobuf,expected_head=expected_head)

    def commit_send_once(self,submission_id,*,expected_head,command_id):
        """Return a live permit only following a known, first committed writer.

        A cached command cannot enter this action or issue another permit. A
        lost return leaves the durable SEND and no recoverable send capability.
        """
        require_digest(expected_head);_identifier(command_id);self._client('send',fresh=True)
        payload=dict(submission_id=submission_id)
        executed=[]
        def action(c):
            self._client('send',fresh=True)
            r,intent,binding=self._owned(c,submission_id);aid=r['body']['attempt_id']
            stage.require_fresh(self.runtime,c,r['body']['execution_id'])
            self.admission._current(c,intent['request'],expires_at=binding['expires_at'])
            require(binding['grant'] is None and self.runtime._meta(c,SEND+submission_id) is None,
                    'Send already consumed or START already granted')
            wire=self.runtime._meta(c,WIRE+aid);require(wire is not None,'Whole original wire custody required')
            value=wire['publication']['result'];generation=self._generation(c,r,intent,fresh=True)
            require(value['generation_sha256']==digest(generation),'Configured generation changed before send')
            raw=_private(self.runtime,c,value['protobuf_sha256'],2*MAX_WIRE)
            envelope=_private(self.runtime,c,value['envelope_sha256'],MAX_WIRE)
            from .modal_rpc import prepare_send
            fid=intent['observer_pins']['deployment_identity']['function_id']
            require(raw==prepare_send(fid,envelope),'Retained fixed unary request changed')
            body=dict(schema='fixed-role-send-consumption/2',submission_id=submission_id,attempt_id=aid,
                execution_id=r['body']['execution_id'],intent_sha256=digest(intent),function_id=fid,
                protobuf_sha256=value['protobuf_sha256'],generation_sha256=digest(generation),
                wire_sha256=digest(wire),nonce=secrets.token_hex(16),resend_authorized=False)
            executed.append(raw);return body
        result=self._write_effect(COMMIT,payload,action,expected_head=expected_head,command_id=command_id)
        require(len(executed)==1,'Historical send receipt is not a new permit')
        permit=SendPermit(submission_id,result['nonce'],executed[0],result['function_id'],
                          result['generation_sha256'],result['head'])
        with self._lock:
            require(submission_id not in self._issued,'Locally consumed send cannot repeat')
            self._issued[submission_id]=permit
        return permit

    @staticmethod
    def _ack(receipt):
        from .modal_rpc import SendReceipt,MAX_ACK_BYTES,_sdk,_id
        require(type(receipt) is SendReceipt and receipt.state in ('accepted','unknown'),
                'Exact original send receipt required')
        require_digest(receipt.request_sha256)
        require(receipt.reason in ('rpc_cancelled','rpc_exception','response_type_mismatch',
            'response_size_exceeded','response_size_changed','ack_binding_incomplete',
            'ack_retry_policy_unqualified','single_input_acknowledged','owner_send_unknown'),
            'Closed send outcome reason required')
        raw=receipt.raw_response
        require(raw is None or type(raw) is bytes and len(raw)<=MAX_ACK_BYTES,
                'Bounded unmodified ACK required')
        require(receipt.raw_response_size is None or type(receipt.raw_response_size) is int
                and 0<=receipt.raw_response_size<=2**31-1,'Bounded reported ACK size')
        if raw is not None:require(receipt.raw_response_size==len(raw),'Whole ACK size differs')
        if receipt.state=='accepted':
            require(receipt.reason=='single_input_acknowledged' and raw is not None and len(raw)>0,
                    'Accepted ACK requires whole actual bytes')
            api=_sdk();ack=api.FunctionMapResponse.FromString(raw)
            require(ack.SerializeToString()==raw and len(ack.pipelined_inputs)==1,
                    'Exact single-input original ACK required')
            item=ack.pipelined_inputs[0]
            require(receipt.call_id==_id(ack.function_call_id,'fc')
                    and receipt.input_id==_id(item.input_id,'in') and item.idx==0
                    and ack.retry_policy.retries==0 and not ack.sync_client_retries_enabled,
                    'Original ACK IDs/retry policy differ')
        return receipt

    def record_send_receipt_once(self,permit,receipt):
        self._client('retain_send');require(type(permit) is SendPermit,'Exact live send permit required')
        self._ack(receipt)
        with self._lock:require(self._issued.get(permit.submission_id) is permit,'Restored permit cannot retain as live owner')
        require(receipt.request_sha256==hashlib.sha256(permit.prepared_request).hexdigest(),
                'Receipt belongs to consumed original protobuf')
        payload=dict(submission_id=permit.submission_id,nonce=permit.nonce)
        def action(c):
            self._client('retain_send')
            r,intent,_=self._owned(c,permit.submission_id)
            commit=self.runtime._meta(c,SEND+permit.submission_id)
            require(commit is not None and commit['publication']['result']['head']==permit.publication_head
                and commit['body']['nonce']==permit.nonce
                and commit['body']['intent_sha256']==digest(intent)
                and commit['body']['generation_sha256']==permit.generation_sha256
                and commit['body']['protobuf_sha256']==receipt.request_sha256
                and self.runtime._meta(c,ACK+permit.submission_id) is None,'Exact first consumed send custody required')
            raw=receipt.raw_response
            # Empty response and absent response are distinct; empty is encoded
            # in the record, never confused with an unregistered zero-byte file.
            ref=None if raw is None or not raw else _put_private(self.runtime,c,raw)
            return dict(schema='fixed-role-send-receipt/2',submission_id=permit.submission_id,
                nonce=permit.nonce,request_sha256=receipt.request_sha256,state=receipt.state,reason=receipt.reason,
                call_id=receipt.call_id,input_id=receipt.input_id,response_sha256=ref,
                response_present=raw is not None,response_size=receipt.raw_response_size,
                generation_sha256=permit.generation_sha256,resend_authorized=False)
        result=self._write_effect(RECEIPT,payload,action)
        with self._lock:self._issued.pop(permit.submission_id,None)
        return result

    def _accepted_ack(self,c,submission_id):
        from .modal_rpc import SendReceipt,MAX_ACK_BYTES
        record=self.runtime._meta(c,ACK+submission_id)
        require(record is not None,'Known retained ACK required')
        body=record['body']
        raw=(_private(self.runtime,c,body['response_sha256'],MAX_ACK_BYTES)
             if body['response_sha256'] is not None else b'' if body['response_present'] else None)
        receipt=SendReceipt(body['state'],body['request_sha256'],body['reason'],body['call_id'],body['input_id'],raw,body['response_size'])
        self._ack(receipt);require(receipt.state=='accepted','Unknown send remains held; no START or resend')
        return receipt

    def _start_guard(self,c,r,payload):
        require(self._owner is not None and not self._owner.stop_requested(),'Original START owner stopped')
        sid=self.runtime._meta(c,OWNER+r['body']['attempt_id']);_,intent,binding=self._owned(c,sid)
        ack=self._accepted_ack(c,sid);generation=self._generation(c,r,intent,fresh=True)
        require(payload==dict(binding_id=intent['binding_id'],remote_job_id=ack.call_id,
            remote_invocation_id=ack.input_id) and binding['grant'] is None
            and self.runtime._meta(c,STARTED+sid) is None
            and self.runtime._meta(c,ACK+sid)['body']['generation_sha256']==digest(generation),
            'Exact original ACK, fresh generation and unused START required')
        stage.require_fresh(self.runtime,c,r['body']['execution_id'])

    def _start_after(self,c,r,payload,old,now):
        bid=payload['binding_id'];expected=dict(old);before=old[remote.BINDING+bid]
        expected[remote.BINDING+bid]={**before,'grant':{**payload,'request_sha256':before['request']['request_sha256']}}
        require(now==expected,'Only genuine original START binding may change')

    def admit_start_once(self,binding_id,*,token,remote_job_id,remote_invocation_id):
        self.admission.validate_start(binding_id,token=token,remote_job_id=remote_job_id,
                                      remote_invocation_id=remote_invocation_id)
        require(self._owner is not None,'Original owned lifecycle required')
        with self.runtime._read() as c:
            binding=self.runtime._meta(c,remote.BINDING+binding_id)
            require(type(binding) is dict and type(binding.get('token_sha256')) is str
                    and hmac.compare_digest(binding['token_sha256'],hashlib.sha256(token.encode('ascii')).hexdigest())
                    and binding.get('grant') is None and time.time()<binding['expires_at']
                    and not self._owner.stop_requested(),'Live original unused START binding required')
            sid=self.runtime._meta(c,OWNER+binding['request']['binding']['attempt_id'])
            self._owned(c,sid)
        self._owner.wait_for_ack(sid,timeout_seconds=60)
        payload=dict(binding_id=binding_id,remote_job_id=remote_job_id,remote_invocation_id=remote_invocation_id)
        with self._call(start.START,payload,None):
            return start.admit_start(self.runtime,binding_id,token=token,remote_job_id=remote_job_id,
                                     remote_invocation_id=remote_invocation_id)

    def begin_read_once(self,submission_id):
        self._client('read',fresh=True);payload=dict(submission_id=submission_id,nonce=secrets.token_hex(16))
        captured=[]
        def action(c):
            self._client('read',fresh=True);r,intent,_=self._owned(c,submission_id)
            ack=self._accepted_ack(c,submission_id);generation=self._generation(c,r,intent,fresh=False)
            require(self.runtime._meta(c,ACK+submission_id)['body']['generation_sha256']==digest(generation),
                    'Read belongs to original consumed generation')
            require(len(_rows(c,READ+submission_id+':',32))<32,'Original finite observation bound reached')
            rid=submission_id+':'+payload['nonce'];captured.append((canonical_json(intent),ack))
            return dict(schema='fixed-role-read-consumption/2',submission_id=submission_id,read_id=rid,
                intent_sha256=digest(intent),generation_sha256=digest(generation),call_id=ack.call_id,input_id=ack.input_id,
                timeout_seconds=self._owner._rpc_timeout)
        result=self._write_effect(READ_BEGIN,payload,action)
        require(len(captured)==1,'No replayed read capability')
        permit=ReadPermit(submission_id,captured[0][0],captured[0][1],result['call_id'],result['input_id'],
                          result['generation_sha256'],result['read_id'])
        with self._lock:self._issued[permit.read_id]=permit
        return permit

    def retain_read_once(self,permit,receipt):
        from .modal_rpc import OutputReceipt,MAX_RESPONSE_BYTES
        self._client('retain_read');require(type(permit) is ReadPermit and type(receipt) is OutputReceipt,
                                           'Exact live original read result required')
        with self._lock:require(self._issued.get(permit.read_id) is permit,'Original live read consumption required')
        require(receipt.call_id==permit.call_id and receipt.input_id==permit.input_id
                and receipt.state in ('pending','completed','failed','unknown'),'Original read result IDs changed')
        require_digest(receipt.request_sha256)
        require(receipt.reason in ('rpc_cancelled','rpc_exception','response_type_mismatch','response_size_exceeded',
            'response_size_changed','output_index_invalid','no_terminal_output','output_count_invalid',
            'output_binding_mismatch','output_task_mismatch','output_retry_unqualified','terminal_binding_incomplete',
            'opaque_provider_failure','output_status_unqualified','success_payload_unqualified',
            'success_failure_metadata','success_cbor_invalid','bound_cbor_bytes','owner_read_unknown'),
            'Closed original output reason required')
        raw=receipt.raw_response
        require(raw is None or type(raw) is bytes and len(raw)<=MAX_RESPONSE_BYTES,'Whole bounded output required')
        require(receipt.raw_response_size is None or type(receipt.raw_response_size) is int
                and 0<=receipt.raw_response_size<=2**31-1,'Bounded output size required')
        if raw is not None:require(receipt.raw_response_size==len(raw),'Whole output byte count changed')
        require(receipt.payload is None or type(receipt.payload) is bytes and len(receipt.payload)<=MAX_WIRE,
                'Bounded original decoded return bytes required')
        payload=dict(submission_id=permit.submission_id,read_id=permit.read_id)
        def action(c):
            self._client('retain_read');r,intent,_=self._owned(c,permit.submission_id)
            require(canonical_json(intent)==permit.intent_bytes and self.runtime._meta(c,OUTPUT+permit.read_id) is None,
                    'Original immutable intent and unused read retention required')
            consumed=self.runtime._meta(c,READ+permit.read_id)
            require(consumed is not None and consumed['body']['generation_sha256']==permit.generation_sha256
                    and consumed['body']['intent_sha256']==digest(intent),'Original read publication changed')
            _qualified_output(receipt,consumed['body']['timeout_seconds'])
            # Raw protobuf is retained once. Its decoded payload is committed by
            # digest, not duplicated/base64-expanded into a larger private file.
            values={name:getattr(receipt,name) for name in ('state','reason','call_id','input_id','request_sha256',
                'task_id','provider_status','data_format','num_unfinished_inputs')}
            return dict(schema='fixed-role-read-retention/2',submission_id=permit.submission_id,read_id=permit.read_id,
                generation_sha256=permit.generation_sha256,**values,response_present=raw is not None,
                response_sha256=_put_private(self.runtime,c,raw) if raw else None,response_size=receipt.raw_response_size,
                payload_sha256=hashlib.sha256(receipt.payload).hexdigest() if receipt.payload is not None else None,
                payload_size=len(receipt.payload) if receipt.payload is not None else None)
        result=self._write_effect(READ_RETAIN,payload,action)
        with self._lock:self._issued.pop(permit.read_id,None)
        return result

    def observe_once(self,submission_id,*,expected_head,command_id):
        """Use the original observer/acceptance writer, never forge its facts."""
        require(_OBSERVE.get() is None and _OBSERVATION_WRITER.get() is None,'No nested original observation')
        with self.runtime._read() as c:r,_,_=self._owned(c,submission_id)
        token=_OBSERVE.set((self,submission_id))
        try:return _METHODS[6](self._acceptance(r),submission_id,expected_head=expected_head,command_id=command_id)
        finally:
            _OBSERVATION_WRITER.set(None)
            _OBSERVE.reset(token)

    def accept_once(self,submission_id,*,expected_head,command_id):
        """Original whole-completion effect acceptance; never billing/science."""
        with self.runtime._read() as c:
            r,_,_=self._owned(c,submission_id)
            require(self.runtime._meta(c,STARTED+submission_id) is not None,'Genuine original START required')
        return self._acceptance(r).accept(submission_id,expected_head=expected_head,command_id=command_id)

    def mark_unknown(self,submission_id,*,expected_head,command_id):
        with self.runtime._read() as c:r,_,_=self._owned(c,submission_id)
        return self._acceptance(r).mark_unknown(submission_id,expected_head=expected_head,command_id=command_id)

    def _observe_after(self,c,r,payload,old,now):
        from .remote_acceptance import OBSERVATION
        sid=payload['submission_id'];_,intent,_=self._owned(c,sid)
        observed=self.runtime._meta(c,OBSERVATION+payload['observation_id'])
        require(type(observed) is dict and payload['observation_id']=='robs_'+digest(observed),
                'Original whole observation required')
        ack=self._accepted_ack(c,sid)
        require(observed['dispatch_response']==dict(sha256=hashlib.sha256(ack.raw_response).hexdigest(),
                size_bytes=len(ack.raw_response)),'Observed original ACK changed')
        candidates=[]
        for key,record in _rows(c,OUTPUT+sid+':',32).items():
            b=record['body']
            if b['response_sha256']==observed['terminal_response']['sha256'] and b['response_size']==observed['terminal_response']['size_bytes']:
                candidates.append(b)
        require(candidates,'Original observation lacks an owned whole output receipt')
        facts=observed['facts'];self._acceptance(r)._facts(intent,facts)
        require(any(all(b[k]==facts[k] for k in ('call_id','input_id','task_id'))
                    and b['state']==facts['terminal_state'] for b in candidates),
                'Owned output identity/state differs')
        from .modal_rpc import _sdk
        from .modal_wire import decode_return_bytes
        from .modal_observer import _return_binding
        raw=_private(self.runtime,c,observed['terminal_response']['sha256'],2*MAX_WIRE)
        response=_sdk().FunctionGetOutputsResponse.FromString(raw)
        require(len(response.outputs)==1,'Original terminal output required')
        returned=(_return_binding(decode_return_bytes(response.outputs[0].result.data),intent)
                  if facts['terminal_state']=='completed' else None)
        require(facts['return_binding']==returned,'Whole original worker return binding differs')
        expected=dict(old);history=list(old[HISTORY+sid])
        if payload['observation_id'] not in history:history.append(payload['observation_id'])
        expected[HISTORY+sid]=history
        require(now==expected,'Only authenticated original observation history may change')
        return observed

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
            committed=self.runtime._meta(c,SEND+sid) if sid else None
            ack=self.runtime._meta(c,ACK+sid) if sid else None
            started=self.runtime._meta(c,STARTED+sid) if sid else None
            return dict(attempt_id=attempt_id,submission_id=sid,
                phase=('start_granted' if started else 'ack_held' if ack else 'send_consumed' if committed else
                       'wire_held' if WIRE in present else 'published' if PUBLISHED in present else
                       'bound' if BOUND in present else 'claimed' if CLAIMED in present else 'reserved'),
                send_committed=committed is not None,resumable=False,**FALSE)

