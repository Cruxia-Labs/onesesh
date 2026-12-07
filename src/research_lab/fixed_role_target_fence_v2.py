"""694 source-qualified common ownership for a fixed configured-role lifetime.

No V1 policy is adopted. Historical technical origin is explicitly curated,
not independent source/workspace/provider-wide authentication. Ordinary writers
protect finite installed records; whole historical classification belongs only
to installation/admission, never an unconditional global-history write limit.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import asyncio
import base64
import hashlib
import json
from pathlib import Path
import secrets
import threading
import time

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map
from . import fixed_role_target_fence_v1 as original
from .finite_stage_preparation_v3 import _writer_publication

PREFIX = 'fixed.role.target.fence.v2:'
POLICY = PREFIX+'policy'
OP = PREFIX+'operation:'
PHASE = PREFIX+'phase:'
GENERATION = PREFIX+'generation:'
CURRENT = PREFIX+'current:'
INSTALL = 'fixed.role.target.fence.installed.v2'
BEGIN = 'fixed.role.generation.begun.v1'
IDENTITY = 'fixed.role.generation.identity.v1'
DEPLOYED = 'fixed.role.generation.deployment.v1'
READ_BEGIN = 'fixed.role.generation.read.consumed.v1'
READY = 'fixed.role.generation.ready.v1'
FAILED = 'fixed.role.generation.failed.v1'
LIMIT = 16
MAX_PRIVATE = original.MAX_PRIVATE
CHUNK = 1024*1024
MAX_CAPTURE = 24*CHUNK
FALSE = dict(dispatch_authorized=False, start_authorized=False,
             provider_wide_quiescence_authenticated=False,
             reservation_released=False, billing_closed=False)
_CALL = ContextVar('fixed_role_target_v2_call', default=None)
_WRITER = ContextVar('fixed_role_target_v2_writer', default=None)


@dataclass(frozen=True, slots=True, repr=False)
class GenerationPermit:
    operation_id: str
    expected_workspace_id: str
    configured_request_bytes: bytes
    lifetime_sha256: str
    policy_sha256: str
    publication_head: str


@dataclass(frozen=True, slots=True, repr=False)
class DeploymentPermit:
    generation: GenerationPermit
    identity_sha256: str
    publication_head: str


@dataclass(frozen=True, slots=True, repr=False)
class GenerationReadPermit:
    deployment: DeploymentPermit
    input_bytes: bytes
    publication_head: str


def sources():
    from . import fixed_role_effect_ownership_v2 as producer
    from . import fixed_role_execution_owner_v1 as owner
    from . import fixed_role_generation_validation_v1 as validation
    result={'src/research_lab/'+k:v for k,v in original.sources().items()}
    names=('fixed_role_target_fence_v2.py','fixed_role_configured_generation_v1.py','fixed_role_generation_validation_v1.py','retained_witness_origin_v4.py',
           'retained_witness_history_v3.py','deployment_control_v1.py',
           'finite_stage_allocation_v3.py','finite_stage_claim_v3.py',
           'finite_stage_preparation_v3.py','finite_stage_activation_v2.py',
           'finite_stage_start_v4.py','finite_provider_submission_v2.py')
    maps=[{'src/research_lab/'+k:v for k,v in source_map(Path(__file__).parent,names).items()},
          producer.sources(),owner.sources(),validation.sources(),source_map(Path(__file__).parents[2],
          ('deploy/admin_retained_witness_origin_v4.py',))]
    for mapping in maps:
        for name,sha in mapping.items():
            require(name not in result or result[name]==sha,'Conflicting closed source dependency')
            result[name]=sha
    require(len(result)<=128,'Complete fixed-role source inventory exceeds original bound')
    return dict(sorted(result.items()))


def _copy(value):return json.loads(canonical_json(value))
def _sha(raw):return hashlib.sha256(raw).hexdigest()
def _id(value):return original._id(value)
def _same(a,b):return canonical_json(a)==canonical_json(b)


def _rows(c,prefix,limit=LIMIT*8):
    # Primary-key range keeps unrelated coordinator metadata out of this scan.
    rows=c.execute('SELECT key,value FROM meta WHERE key>=? AND key<? ORDER BY key LIMIT ?',
                   (prefix,prefix+'\uffff',limit+1)).fetchall()
    require(len(rows)<=limit and all(len(r['value'].encode())<=MAX_PRIVATE for r in rows)
            and sum(len(r['value'].encode()) for r in rows)<=original.MAX_METADATA,
            'Bounded complete fixed-role metadata required')
    return {r['key']:json.loads(r['value']) for r in rows}


def _bundle_put(runtime,c,raw,maximum):
    require(type(raw) is bytes and 0<len(raw)<=maximum<=MAX_CAPTURE,'Whole private evidence bound')
    parts=[original._put(runtime,c,raw[offset:offset+CHUNK]) for offset in range(0,len(raw),CHUNK)]
    require(0<len(parts)<=24,'Whole evidence chunk bound')
    manifest=dict(schema='fixed-role-private-bundle/1',sha256=_sha(raw),size_bytes=len(raw),parts=parts)
    return original._put(runtime,c,canonical_json(manifest))


def _bundle_read(runtime,c,ref,maximum):
    raw=original._private(runtime,c,ref);value=json.loads(raw)
    require(canonical_json(value)==raw and type(value) is dict
            and set(value)=={'schema','sha256','size_bytes','parts'}
            and value['schema']=='fixed-role-private-bundle/1'
            and type(value['size_bytes']) is int and 0<value['size_bytes']<=maximum<=MAX_CAPTURE
            and type(value['parts']) is list and 0<len(value['parts'])<=24,'Closed whole-evidence manifest')
    require_digest(value['sha256'])
    pieces=[]
    for i,part in enumerate(value['parts']):
        data=original._private(runtime,c,part)
        require(len(data)<=CHUNK and (i==len(value['parts'])-1 or len(data)==CHUNK),'Fixed evidence chunk layout')
        pieces.append(data)
    raw=b''.join(pieces)
    require(len(raw)==value['size_bytes'] and _sha(raw)==value['sha256'],'Complete private evidence differs')
    return raw


def _publication(c,record):
    require(type(record) is dict and set(record)=={'body','publication'},'Exact fixed-role record')
    original._pub(c,record['publication'])
    require(_same(record['publication']['result'],{**record['body'],'head':record['publication']['result']['head']}),
            'Original fixed-role publication differs')
    return record['body']


def _require_mount():
    from . import retained_witness_origin_v4 as origin
    # The699 successor recognizes the exact665 origin/ownership/fence/stage
    # recipe. Unmounted and older-origin profiles cannot qualify this unit.
    from . import fixed_role_effect_ownership_v2 as producer
    text=Path(__file__).with_name('runtime.py').read_text()
    require('from . import fixed_role_target_fence_v2 as fence' in text
            and 'from . import fixed_role_effect_ownership_v2 as ownership' in text
            and 'from . import finite_stage_start_v4 as stage_hooks' in text,
            'Exact combined supplied writer required')
    origin._require_mount(origin.source_fingerprints())
    require(producer.Runtime is Runtime,'Same exact coordinator Runtime required')


def _legacy_snapshot(c):
    return {prefix:original._rows(c,prefix) for prefix in original.CONSUMPTION}


def _historical(runtime,c,identifiers):
    from .retained_witness_origin_v4 import read_observation
    require(type(identifiers) is list and len(identifiers)<=LIMIT
            and len(set(identifiers))==len(identifiers),'Finite distinct qualified origin publications')
    evidence={}
    for oid in identifiers:
        _id(oid);observed=read_observation(runtime,c,oid)
        require(observed['origin_attested'] is True and observed['local_lifecycle_observed'] is True,
                'Genuine trusted-root local lifecycle observation required')
        value=observed['evidence'];witness=value['witness'];eid=value['execution_id']
        require(eid==witness['execution_id'] and witness['accepted_read_consistent'] is True
                and witness['ledger_phase_consistent'] is True and eid not in evidence,
                'Whole original witness history and one selected local origin required')
        evidence[eid]=dict(observation_id=oid,domain_sha256=observed['domain_sha256'],
            observation_sha256=digest(observed),legacy_target_sha256=witness['legacy_target_sha256'],
            accepted_event_hash=witness['accepted_event_hash'])
    claims=_legacy_snapshot(c)
    admitted=('modal.runtime.witness.claim.v2:','modal.witness.recovery.claim.v1:')
    used=set()
    for prefix,rows in claims.items():
        for key,body in rows.items():
            require(prefix in admitted and type(body) is dict and body.get('execution_id') in evidence
                    and key.startswith(prefix+body['execution_id']+':'),
                    'Unknown or unaccounted prior effect consumption remains held')
            used.add(body['execution_id'])
    require(used==set(evidence),'Origin publication must account actual known claims, not empty substitutes')
    return dict(observations=evidence,claims=claims)


def _entries(generation,c,entries):
    require(type(entries) is list and 0<len(entries)<=LIMIT,'Finite configured-generation lifetimes required')
    seen=set();roles=set();targets=set()
    for entry in entries:
        require(type(entry) is dict and set(entry)=={'operation_id','release_id','release_sha256'},
                'Exact declared generation entry required')
        _id(entry['operation_id']);_id(entry['release_id']);require_digest(entry['release_sha256'])
        d=generation._release(c,entry['release_id'],entry['release_sha256'])
        cfg=d['configured'];target=digest(dict(account_scope_sha256=cfg['declared_account_scope_sha256'],
            app_name=cfg['app_name'],environment_name=cfg['environment_name']))
        require(entry['operation_id']==d['operation_id'] and entry['operation_id'] not in seen
                and d['role'] not in roles and target not in targets,'One immutable generation per role and target')
        seen.add(entry['operation_id']);roles.add(d['role']);targets.add(target)
    return targets


def _operation(runtime,c,operation_id):
    p=_policy(runtime,c);require(p is not None,'Installed common lifetime policy required')
    record=runtime._meta(c,OP+operation_id)
    require(record is not None and record['publication']['kind']==BEGIN,'Known consumed operation required')
    b=_publication(c,record)
    require(b['operation_id']==operation_id and b['policy_sha256']==digest(p),'Exact common lifetime policy binding')
    require(_legacy_snapshot(c)==p['historical']['claims'],'Prior external consumption changed after lifetime admission')
    require(original._inventory(c,{b['legacy_target_sha256']})==b['old_target_inventory'],
            'Prior target ownership changed during configured lifetime')
    return p,b,record


def require_generation(runtime,c,*,role,target_sha256,fresh):
    require(type(runtime) is Runtime,'Supplied genuine generation Runtime required')
    # Runtime._read deliberately does not start a snapshot. This read-only
    # helper does, while preserving the already enrolled writer transaction.
    if not c.in_transaction:c.execute('BEGIN')
    p=_policy(runtime,c);require(p is not None,'Installed common lifetime policy required')
    record=runtime._meta(c,CURRENT+role);require(record is not None,'No qualified current configured generation')
    ready_body=_publication(c,record);body=ready_body['generation']
    require(body['role']==role and body['legacy_target_sha256']==target_sha256,
            'Exact scientific role and legacy-scope target required')
    _,op,operation=_operation(runtime,c,body['operation_id'])
    require(body['lifetime_sha256']==op['lifetime_sha256'] and body['source_sha256']==sources()
            and runtime._meta(c,PHASE+body['operation_id']+':'+FAILED) is None,
            'Generation belongs to current nonfailed lifetime')
    ready=runtime._meta(c,PHASE+body['operation_id']+':'+READY)
    require(ready is not None and ready==record,'Original generation readiness publication required')
    run=runtime._row(c,'executions',body['execution_id']);a=runtime._row(c,'attempts',body['attempt_id'])
    require(run['status']==a['status']=='completed' and not run['needs_reconciliation']
            and run['accepted_result_id']==ready['body']['outcome']['outcome_id'],
            'Original operational outcome no longer unambiguous')
    if fresh:require(not runtime._meta(c,'paused') and runtime._budget(c)['available_nano_usd']>=0,
                     'Current pause/global financial obligations prohibit new work')
    return _copy(body)


def _policy(runtime,c):
    record=runtime._meta(c,POLICY)
    if record is None:
        require(not _rows(c,PREFIX,1),'Orphan V2 fence cannot be adopted')
        return None
    body=_publication(c,record)
    require(type(body) is dict and set(body)=={'schema','entries','historical','blocked_targets','source_sha256',*FALSE}
            and body['schema']=='fixed-role-target-fence/2'
            and all(body[k] is False for k in FALSE) and body['source_sha256']==sources(),
            'Immutable closed fixed-role source policy required')
    require(record['publication']['kind']==INSTALL,'Original fence installation required')
    _require_mount()
    require(not original._rows(c,original.PREFIX,1),'V1 fence cannot be adopted or replaced')
    return body


def _records(runtime,c,policy):
    rows=_rows(c,PREFIX,1+LIMIT*8)
    for key,record in rows.items():
        if key==POLICY:continue
        require(any(key.startswith(p) for p in (OP,PHASE,GENERATION,CURRENT)),
                'Unknown common lifetime record')
        _publication(c,record)
    return rows


def _configured_inventory(runtime,c):
    from .fixed_role_configured_generation_v1 import PREFIX as gp,BINDING
    rows=_rows(c,gp,LIMIT*2)
    structural={}
    for key,value in rows.items():
        if not key.startswith(BINDING):continue
        b=value['binding'];run=runtime._row(c,'executions',b['execution_id'])
        attempts=c.execute('SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 2',(b['execution_id'],)).fetchall()
        require(len(attempts)==1,'Original configured attempt membership required')
        a=attempts[0]
        structural[b['execution_id']]=dict(
            execution={k:run[k] for k in ('id','spec_id','resource','status','original_reservation_nano_usd',
                'reservation_nano_usd','settled_spend_nano_usd','needs_reconciliation','accepted_result_id','replication_of','investigator_id')},
            attempt={k:a[k] for k in ('id','execution_id','ordinal','status','worker_id','lease_expires_at','reservation_nano_usd','settled')},
            outcomes=[dict(r) for r in c.execute('SELECT * FROM outcomes WHERE attempt_id=? ORDER BY id LIMIT 3',(a['id'],))])
        require(len(structural[b['execution_id']]['outcomes'])<=1,'No new configured financial/adoption evidence without a qualified route')
    return dict(metadata=rows,structural=structural)


def _target_inventory(runtime,c,policy):
    return original._inventory(c,set(policy['blocked_targets'])) if policy else None


def _active(runtime,kind,payload,command):
    value=_CALL.get()
    require(value is not None and value[0].runtime is runtime
            and value[1:]==(kind,payload,command),'Exact closed lifetime call required')
    value[0]._closed();return value[0]


def before(runtime,c,*,kind,payload,command_id):
    from . import fixed_role_configured_generation_v1 as configured
    policy=_policy(runtime,c)
    generation_kind=kind in (configured.REGISTER,configured.PREPARE,configured.CLAIM)
    if policy is None and kind!=INSTALL and not generation_kind:
        # A release may precede installation, but once present its immutable
        # registration and ledger cannot become an unguarded namespace.
        if not _rows(c,configured.PREFIX,LIMIT*2):return None
    require(type(runtime) is Runtime and c.in_transaction,'Exact original supplied writer required')
    _require_mount()
    state=dict(kind=kind,payload=_copy(payload),command_id=command_id,head=runtime._head(c),
               policy=policy,own=_rows(c,PREFIX,1+LIMIT*8),legacy=_legacy_snapshot(c),
               configured=_configured_inventory(runtime,c),targets=_target_inventory(runtime,c,policy))
    if policy is not None:_records(runtime,c,policy)
    if kind in (INSTALL,BEGIN,IDENTITY,DEPLOYED,READ_BEGIN,READY,FAILED):
        state['owner']=_active(runtime,kind,payload,command_id)
        if kind==INSTALL:require(policy is None and not state['own'],'Immutable first fence installation only')
        else:require(policy is not None,'Installed fixed-role source policy required')
    if generation_kind:
        marker=configured._CALL.get()
        require(type(marker) is tuple and len(marker)==4 and type(marker[0]) is configured.FixedRoleConfiguredGeneration
                and marker[0].runtime is runtime and marker[1:]==(kind,payload,command_id),
                'Exact configured-generation producer before replay required')
        marker[0]._closed();state['generation_owner']=marker[0]
    _WRITER.set((runtime,c,state));return state


def after(runtime,c,state):
    if state is None:
        require(not _rows(c,PREFIX,1),'Unenrolled common lifetime record appeared');return
    require(_WRITER.get() is not None and _WRITER.get()[:2]==(runtime,c),'Exact current lifetime writer required')
    require(_same(_rows(c,PREFIX,1+LIMIT*8),state['own']),'Fixed lifetime records require real finalizer')
    require(_same(_legacy_snapshot(c),state['legacy']),'Competing old effect consumption refused')
    require(_same(_target_inventory(runtime,c,state['policy']),state['targets']),
            'Existing target ownership changed under common lifetime')
    now=_configured_inventory(runtime,c)
    from . import fixed_role_configured_generation_v1 as configured
    if 'generation_owner' in state:
        obj=state['generation_owner'];kind=state['kind']
        require(configured._CALL.get()==(obj,kind,state['payload'],state['command_id']),
                'Same exact generation producer must finish writer')
        old=state['configured'];added=set(now['metadata'])-set(old['metadata'])
        if kind==configured.REGISTER:
            key=configured.RELEASE+state['payload']['release_id']
            require(added=={key} and {k:v for k,v in now['metadata'].items() if k!=key}==old['metadata']
                    and now['structural']==old['structural'],'Only one closed release registration may change')
        elif kind==configured.PREPARE:
            require(len(added)==1 and next(iter(added)).startswith(configured.BINDING)
                    and {k:v for k,v in now['metadata'].items() if k not in added}==old['metadata'],
                    'Only one original configured preparation binding may appear')
            key=next(iter(added));eid=now['metadata'][key]['binding']['execution_id']
            require(set(now['structural'])-set(old['structural'])=={eid}
                    and {k:v for k,v in now['structural'].items() if k!=eid}==old['structural'],
                    'Only one configured execution may appear')
        else:
            eid=state['payload']['execution_id']
            require(now['metadata']==old['metadata'] and set(now['structural'])==set(old['structural'])
                    and {k:v for k,v in now['structural'].items() if k!=eid}==
                        {k:v for k,v in old['structural'].items() if k!=eid},'Only selected original claim may change')
            # The new stage claim guard checks the complete exact row delta.
    elif state['kind'] in (READY,FAILED):
        if state['kind']==READY:
            owner=state['owner'];owner._client('retain_generation')
            task=asyncio.current_task()
            require(not owner._owner.stop_requested() and task is not None and not task.cancelling(),
                    'Stopped or cancelled lifetime cannot publish readiness')
        eid=state.get('outcome_execution_id')
        require(now['metadata']==state['configured']['metadata'] and set(now['structural'])==set(state['configured']['structural'])
                and all(v==state['configured']['structural'][k] for k,v in now['structural'].items() if k!=eid),
                'Only the enrolled exact operational outcome may change')
        if eid is None:require(now==state['configured'],'Unclaimed generation remains held without outcome')
        else:
            expected=_copy(state['configured']['structural'][eid]);result=state['outcome_result']
            expected['execution']['status']=expected['attempt']['status']=result['status']
            if result['accepted']:expected['execution']['accepted_result_id']=result['outcome_id']
            actual=now['structural'][eid];outcomes=actual['outcomes']
            require(len(outcomes)==1 and not expected['outcomes'],'Exactly one original operational outcome required')
            row=outcomes[0];receipt=state['outcome_receipt'];aid=expected['attempt']['id']
            original_payload=dict(attempt_id=aid,status=result['status'],receipt=receipt,artifacts=[],actual_cost_nano_usd=None)
            require(row['id']==result['outcome_id'] and row['attempt_id']==aid and row['status']==result['status']
                    and row['receipt']==canonical_json(receipt).decode() and row['artifacts']=='[]'
                    and row['fingerprint']==digest(original_payload) and row['accepted']==int(result['accepted'])
                    and row['anomaly']==0 and row['actual_cost_nano_usd'] is None,
                    'Exact unchanged original operational outcome SQL required')
            expected['outcomes']=outcomes
            require(actual==expected,'Operational readiness cannot release or alter financial obligations')
    else:require(now==state['configured'],'Configured generation ledger requires its closed original operation')
    if 'owner' in state:_active(runtime,state['kind'],state['payload'],state['command_id'])


def finalize(runtime,c,state,*,result):
    if state is None:return
    after(runtime,c,state)
    _writer_publication(c,state,result)
    if state['kind'] in (INSTALL,BEGIN,IDENTITY,DEPLOYED,READ_BEGIN,READY,FAILED):
        owner=_active(runtime,state['kind'],state['payload'],state['command_id'])
        owner._finalize(c,state,result)


def writer_finished(runtime,c):
    value=_WRITER.get()
    if value is not None and value[0] is runtime and value[1] is c:_WRITER.set(None)


class FixedRoleTargetFenceV2:
    __slots__=('runtime','control','generation','_pins','_owner','_issued','_lock')
    def __init_subclass__(cls,**kw):raise TypeError('Closed common lifetime component')
    def __setattr__(self,name,value):raise AttributeError('Immutable common lifetime component')

    def __init__(self,runtime,*,control,generation,expected_sources):
        from .deployment_control_v1 import DeploymentControl
        from .fixed_role_configured_generation_v1 import FixedRoleConfiguredGeneration
        require(type(runtime) is Runtime and type(control) is DeploymentControl and control.runtime is runtime,
                'Exact same-runtime original deployment control required')
        require(type(generation) is FixedRoleConfiguredGeneration and generation.runtime is runtime,
                'Exact distinct configured-generation ledger producer required')
        require(expected_sources==sources(),'Complete closed fence sources required')
        for k,v in dict(runtime=runtime,control=control,generation=generation,_pins=canonical_json(expected_sources),
                        _owner=None,_issued={},_lock=threading.Lock()).items():object.__setattr__(self,k,v)
        generation.bind_fence_once(self)

    def _closed(self):
        require(self._pins==canonical_json(sources()),'Fixed-role source closure changed')

    def bind_owner_once(self,owner):
        from .fixed_role_execution_owner_v1 import FixedRoleExecutionOwner
        require(type(owner) is FixedRoleExecutionOwner and owner.runtime is self.runtime and self._owner is None,
                'One exact owned client composition required')
        object.__setattr__(self,'_owner',owner)

    def _client(self,route,*,fresh=False):
        self._closed();require(self._owner is not None,'Genuine registered client owner required')
        self._owner._assert_active(route)
        if fresh:
            task=asyncio.current_task()
            require(self._owner.stop_requested() is False and task is not None and not task.cancelling(),
                    'New effect admission stopped or cancelled')

    @contextmanager
    def _call(self,kind,payload,command):
        require(_CALL.get() is None,'No nested lifetime publication')
        token=_CALL.set((self,kind,payload,command))
        try:yield
        finally:_CALL.reset(token)

    def _write(self,kind,payload,action,*,expected_head=None,command_id=None):
        self._closed()
        def guarded(c):
            require(_WRITER.get() is not None and _WRITER.get()[:2]==(self.runtime,c),
                    'Hooks must enroll this real writer before its action')
            return action(c)
        with self._call(kind,payload,command_id):
            return self.runtime._mutate(kind,payload,guarded,expected_head=expected_head,command_id=command_id)

    def _finalize(self,c,state,result):
        body={k:v for k,v in result.items() if k!='head'}
        key=POLICY if state['kind']==INSTALL else OP+body['operation_id'] if state['kind']==BEGIN else PHASE+body['operation_id']+':'+state['kind']
        publication={k:state[k] for k in ('kind','payload','command_id','head')}|{'result':result}
        original._insert(c,key,dict(body=body,publication=publication))
        if state['kind']==READY:
            original._insert(c,CURRENT+body['generation']['role'],dict(body=body,publication=publication))

    def install(self,*,entries,historical_observation_ids,expected_head,command_id):
        """Explicit private-admin installation, not a new spending release."""
        self._closed();_id(command_id);require_digest(expected_head)
        entries=_copy(entries);historical_observation_ids=_copy(historical_observation_ids)
        payload=dict(entries=entries,historical_observation_ids=historical_observation_ids)
        def action(c):
            require(self.runtime._meta(c,'authority') is not None and not self.runtime._meta(c,'paused'),
                    'Existing original released authority and unpaused coordinator required')
            require(not original._rows(c,original.PREFIX,1),'No original fence policy adoption')
            targets=_entries(self.generation,c,entries)
            historical=_historical(self.runtime,c,historical_observation_ids)
            # Curated local observation does not prove provider-wide absence.
            # All known old consumption is accounted; unknown claims refuse.
            return dict(schema='fixed-role-target-fence/2',entries=entries,historical=historical,
                blocked_targets=sorted(targets),source_sha256=sources(),**FALSE)
        return self._write(INSTALL,payload,action,expected_head=expected_head,command_id=command_id)

    def require_preparation(self,c,declaration):
        self._closed();p=_policy(self.runtime,c)
        require(p is not None and dict(operation_id=declaration['operation_id'],
            release_id=declaration['release_id'],release_sha256=digest(declaration)) in p['entries'],
            'Exact configured release in immutable common lifetime policy required')
        require(self.runtime._meta(c,OP+declaration['operation_id']) is None,
                'Consumed generation cannot acquire another preparation')
        require(_legacy_snapshot(c)==p['historical']['claims'],'New old-protocol consumption remains held')
        # Refresh full original-domain evidence only at explicit new lifetime
        # admission, not on every ordinary conversation or finance write.
        ids=[v['observation_id'] for v in p['historical']['observations'].values()]
        require(_historical(self.runtime,c,ids)==p['historical'],'Qualified origin domain changed before admission')

    def _permit(self,permit,kind):
        require(type(permit) is kind,'Exact ephemeral consumed generation permit required')
        generation=permit if kind is GenerationPermit else permit.generation if kind is DeploymentPermit else permit.deployment.generation
        with self._lock:
            require(self._issued.get(generation.operation_id) is permit,'Lost or recovered permit cannot be reused')
        return generation

    def begin_generation_once(self,operation_id,*,expected_head,command_id):
        self._client('identity',fresh=True);_id(operation_id);_id(command_id);require_digest(expected_head)
        captured=[];payload=dict(operation_id=operation_id)
        def action(c):
            self._client('identity',fresh=True);p=_policy(self.runtime,c)
            selected=[e for e in p['entries'] if e['operation_id']==operation_id]
            require(len(selected)==1,'One exact declared configured lifetime required')
            entry=selected[0];d=self.generation._admitted(c,entry['release_id'],entry['release_sha256'])
            self.require_preparation(c,d)
            from .fixed_role_configured_generation_v1 import BINDING
            matches=[v['binding'] for v in _rows(c,BINDING,LIMIT).values()
                     if v['binding']['operation_id']==operation_id]
            require(len(matches)==1,'One original queued configured preparation required')
            b=matches[0];self.generation.prepared(c,b['execution_id'])
            from . import finite_stage_preparation_v3 as preparation
            stage_policy=preparation._policy(self.runtime,c)
            require(stage_policy is not None and any(v['binding']['execution_id']==b['execution_id']
                for v in preparation._bindings(self.runtime,c,stage_policy).values()),
                'Original typed preparation publication required')
            value=self.runtime._meta(c,'fixed.role.configured.generation.v1:release:'+d['release_id'])
            raw=original._private(self.runtime,c,value['request']);captured.append(raw)
            lifetime=dict(schema='fixed-role-configured-lifetime/1',operation_id=operation_id,
                binding=b,policy_sha256=digest(p),request_sha256=_sha(raw),source_sha256=sources())
            return dict(schema='fixed-role-generation-consumption/1',operation_id=operation_id,
                binding=b,role=d['role'],release_sha256=digest(d),policy_sha256=digest(p),
                legacy_target_sha256=b['target_sha256'],expected_workspace_id=d['expected_workspace_id'],
                request=value['request'],lifetime_sha256=digest(lifetime),source_sha256=sources(),
                old_target_inventory=original._inventory(c,{b['target_sha256']}),**FALSE)
        result=self._write(BEGIN,payload,action,expected_head=expected_head,command_id=command_id)
        require(len(captured)==1,'Cached/lost consumption never recreates an effect permit')
        permit=GenerationPermit(operation_id,result['expected_workspace_id'],captured[0],
            result['lifetime_sha256'],result['policy_sha256'],result['head'])
        with self._lock:self._issued[operation_id]=permit
        return permit

    def _phase(self,c,operation_id,kind):
        record=self.runtime._meta(c,PHASE+operation_id+':'+kind)
        require(record is not None and record['publication']['kind']==kind,'Required original generation phase absent')
        body=_publication(c,record)
        require(body['operation_id']==operation_id,'Generation phase identity mismatch')
        return body,record

    def record_identity_once(self,permit,receipt):
        from deploy import fixed_role_generation_evidence_v2 as codec
        from .fixed_role_generation_validation_v1 import validate_identity
        self._client('retain_identity',fresh=True);self._permit(permit,GenerationPermit)
        identity=validate_identity(receipt,permit.expected_workspace_id)
        raw=canonical_json(codec._encoded(receipt));payload=dict(operation_id=permit.operation_id,receipt_sha256=_sha(raw))
        def action(c):
            self._client('retain_identity',fresh=True);_,op,record=_operation(self.runtime,c,permit.operation_id)
            require(record['publication']['result']['head']==permit.publication_head
                    and op['lifetime_sha256']==permit.lifetime_sha256,'Exact known consumption return required')
            return dict(schema='fixed-role-generation-identity/1',operation_id=permit.operation_id,
                lifetime_sha256=permit.lifetime_sha256,workspace=identity,receipt=original._put(self.runtime,c,raw),
                identity_sha256=_sha(raw),**FALSE)
        result=self._write(IDENTITY,payload,action)
        # Identity publication is separate from the genuine original ledger
        # claim. A lost return at either boundary leaves a non-reusable hold.
        with self.runtime._read() as c:
            op=self.runtime._meta(c,OP+permit.operation_id)['body'];eid=op['binding']['execution_id']
        # The identity returned successfully; unrelated conversation may now
        # have committed. Refresh this LOCAL CAS once, while the actual claim
        # writer still rechecks the original identity, lifetime and all gates.
        # A lost return or later race is never retried and never yields a permit.
        claim=self.generation.claim(eid,lease_seconds=360,expected_head=self.runtime.snapshot()['head'],
            command_id='generation_claim_'+_sha(permit.operation_id.encode())[:48])
        require(claim['dispatch_authorized'] is True and claim['command_replayed'] is False,
                'A known fresh configured-generation claim is required before deployment')
        next_permit=DeploymentPermit(permit,result['identity_sha256'],claim['head'])
        with self._lock:self._issued[permit.operation_id]=next_permit
        return next_permit

    def claim_identity(self,c,binding,declaration,*,fresh):
        _,op,_=_operation(self.runtime,c,declaration['operation_id'])
        body,_=self._phase(c,declaration['operation_id'],IDENTITY)
        require(op['binding']==binding and op['release_sha256']==digest(declaration)
                and body['lifetime_sha256']==op['lifetime_sha256'], 'Exact original identity and declaration join required')
        if fresh:
            self._client('retain_identity',fresh=True)
            require(self.runtime._meta(c,PHASE+declaration['operation_id']+':'+FAILED) is None,
                    'Failed generation cannot be claimed')
        return body

    def record_deployment_once(self,permit,receipts):
        from deploy import fixed_role_generation_evidence_v2 as codec
        from .fixed_role_generation_validation_v1 import validate_deployment
        self._client('retain_deployment');generation=self._permit(permit,DeploymentPermit)
        checked=validate_deployment(generation.configured_request_bytes,receipts)
        raw=canonical_json([codec._encoded(r) for r in receipts])
        require(len(raw)<=MAX_CAPTURE,'Complete configured graph bound')
        payload=dict(operation_id=generation.operation_id,receipts_sha256=_sha(raw))
        def action(c):
            self._client('retain_deployment');_,op,_=_operation(self.runtime,c,generation.operation_id)
            from .finite_stage_claim_v3 import require_historical
            require_historical(self.runtime,c,op['binding']['execution_id'])
            self.generation.claimed(c,op['binding']['execution_id'],fresh=False)
            identity,_=self._phase(c,generation.operation_id,IDENTITY)
            require(identity['identity_sha256']==permit.identity_sha256,'Same predeployment identity required')
            return dict(schema='fixed-role-generation-deployment/1',operation_id=generation.operation_id,
                lifetime_sha256=generation.lifetime_sha256,identity_sha256=permit.identity_sha256,
                receipts=_bundle_put(self.runtime,c,raw,MAX_CAPTURE),receipts_sha256=_sha(raw),
                definition_id=checked['definition_id'],**FALSE)
        return self._write(DEPLOYED,payload,action)

    def consume_generation_read_once(self,permit,input_bytes):
        from deploy import fixed_role_generation_evidence_v2 as codec
        from .fixed_role_generation_validation_v1 import validate_deployment
        from .modal_deployment_transport import DeploymentReceipt
        from deploy import fixed_role_generation_read_v2 as leaf
        self._client('generation',fresh=True);generation=self._permit(permit,DeploymentPermit)
        value=codec.restore_request(input_bytes);payload=dict(operation_id=generation.operation_id,input_sha256=_sha(input_bytes))
        def action(c):
            self._client('generation',fresh=True);_,op,_=_operation(self.runtime,c,generation.operation_id)
            body,_=self._phase(c,generation.operation_id,DEPLOYED)
            raw=_bundle_read(self.runtime,c,body['receipts'],MAX_CAPTURE)
            receipts=tuple(codec._receipt(r,DeploymentReceipt,request_limit=512*1024,response_limit=1024*1024) for r in json.loads(raw))
            checked=validate_deployment(generation.configured_request_bytes,receipts)
            require(value.create==checked['create'] and value.publish==checked['publish'],
                    'Read must use exact original configured graph receipts')
            plan=json.loads(value.plan_bytes)
            require(plan['operation_id']==generation.operation_id and plan['expected_workspace_id']==generation.expected_workspace_id,
                    'Exact consumed operation/workspace read required')
            leaf._validate(value)
            return dict(schema='fixed-role-generation-read-consumption/1',operation_id=generation.operation_id,
                lifetime_sha256=generation.lifetime_sha256,input=_bundle_put(self.runtime,c,input_bytes,codec.MAX_INPUT),
                input_sha256=_sha(input_bytes),deployment_sha256=body['receipts_sha256'],**FALSE)
        result=self._write(READ_BEGIN,payload,action)
        next_permit=GenerationReadPermit(permit,input_bytes,result['head'])
        with self._lock:self._issued[generation.operation_id]=next_permit
        return next_permit

    def require_outcome_writer(self,c,eid,status,receipt):
        marker=_WRITER.get()
        require(marker is not None and marker[:2]==(self.runtime,c) and marker[2].get('owner') is self
                and marker[2]['kind']==(READY if status=='completed' else FAILED)
                and marker[2].get('outcome_execution_id')==eid and marker[2].get('outcome_receipt')==receipt,
                'Only the enrolled fixed retention writer may publish original operational outcome')

    def retain_generation_once(self,permit,capture_bytes,observation,stopped):
        from deploy import fixed_role_generation_evidence_v2 as codec
        from deploy import fixed_role_generation_read_v2 as leaf
        from .fixed_role_generation_validation_v1 import validate_current
        self._client('retain_generation');generation=self._permit(permit,GenerationReadPermit)
        require(type(stopped) is bool and stopped is False and not self._owner.stop_requested(),
                'Cancelled/stopped generation cannot become current')
        payload=dict(operation_id=generation.operation_id,capture_sha256=_sha(capture_bytes))
        def action(c):
            self._client('retain_generation');_,op,_=_operation(self.runtime,c,generation.operation_id)
            identity,_=self._phase(c,generation.operation_id,IDENTITY)
            raw=original._private(self.runtime,c,identity['receipt'])
            identity_receipt=codec._receipt(json.loads(raw),leaf.GenerationReadReceipt,
                request_limit=leaf.MAX_REQUEST_BYTES,response_limit=leaf.MAX_RESPONSE_BYTES)
            _,observed=validate_current(permit.input_bytes,capture_bytes,observation,generation.expected_workspace_id,identity_receipt)
            read,read_record=self._phase(c,generation.operation_id,READ_BEGIN)
            require(read_record['publication']['result']['head']==permit.publication_head
                    and _bundle_read(self.runtime,c,read['input'],codec.MAX_INPUT)==permit.input_bytes,
                    'Exact consumed whole generation read required')
            deploy,_=self._phase(c,generation.operation_id,DEPLOYED)
            b=op['binding'];d=self.generation._release(c,b['release_id'],b['release_sha256']);cfg=d['configured']
            from .finite_stage_claim_v3 import require_historical
            require_historical(self.runtime,c,b['execution_id'])
            capture=_bundle_put(self.runtime,c,capture_bytes,codec.MAX_CAPTURE)
            receipt=dict(schema='fixed-role-configured-generation-outcome/1',operation_id=generation.operation_id,
                lifetime_sha256=generation.lifetime_sha256,capture_sha256=_sha(capture_bytes),operationally_complete=True,
                billing_closed=False,reservation_released=False)
            state=_WRITER.get()[2];state['outcome_execution_id']=b['execution_id'];state['outcome_receipt']=receipt
            outcome=self.generation.record_operational(c,b['execution_id'],status='completed',receipt=receipt)
            state['outcome_result']=outcome
            scope=dict(schema='modal-observed-workspace-scope/1',endpoint=leaf.ENDPOINT,workspace_id=generation.expected_workspace_id)
            current=dict(schema='fixed-role-current-generation/1',operation_id=generation.operation_id,
                execution_id=b['execution_id'],attempt_id=b['attempt_id'],release_id=b['release_id'],release_sha256=b['release_sha256'],
                role=d['role'],legacy_target_sha256=b['target_sha256'],authenticated_target_sha256=digest(dict(
                    schema='modal-workspace-target/1',scope_sha256=digest(scope),app_name=cfg['app_name'],environment_name=cfg['environment_name'])),
                workspace_id=generation.expected_workspace_id,app_name=cfg['app_name'],environment_name=cfg['environment_name'],
                app_id=cfg['app_id'],function_id=cfg['function_id'],definition_id=deploy['definition_id'],
                configured_image_id=cfg['configured_image_id'],base_oci=cfg['base_oci'],profile_sha256=cfg['profile_sha256'],
                configuration_sha256=cfg['configuration_sha256'],lifetime_sha256=generation.lifetime_sha256,
                identity_receipt_sha256=identity['identity_sha256'],deployment_receipts_sha256=deploy['receipts_sha256'],
                generation_capture_sha256=_sha(capture_bytes),observer_identity=dict(
                    account_scope_sha256=cfg['declared_account_scope_sha256'],deployment_id=cfg['app_id'],
                    function_id=cfg['function_id'],image=cfg['base_oci'],worker_release_sha256=digest(d['worker_release'])),source_sha256=sources())
            return dict(schema='fixed-role-generation-ready/1',operation_id=generation.operation_id,
                generation=current,capture=capture,observation=observed,outcome=outcome,**FALSE)
        result=self._write(READY,payload,action)
        with self._lock:self._issued.pop(generation.operation_id,None)
        return result

    def retain_generation_failure_once(self,permit,phase,raw,reason):
        from deploy import fixed_role_generation_evidence_v2 as codec
        from .fixed_role_generation_validation_v1 import validate_failure
        self._client('generation_failure')
        require(type(permit) is GenerationPermit and type(raw) is bytes and 0<len(raw)<=MAX_CAPTURE
                and reason in ('phase_cancelled','phase_unqualified','control_interrupted'),'Bounded exact owner failure required')
        with self._lock:
            held=self._issued.get(permit.operation_id)
            require(held is not None,'Lost completed/unknown permit cannot publish another phase')
            root=held if type(held) is GenerationPermit else held.generation if type(held) is DeploymentPermit else held.deployment.generation
            require(root is permit,'Same actual owned generation permit required')
        value=validate_failure(raw,permit.operation_id,_sha(permit.configured_request_bytes))
        require(canonical_json(value)==raw and type(value) is dict and set(value)=={'schema','operation_id','phase',
                'configured_request_sha256','generation_input_sha256','identity','deployment_receipts','generation_capture_b64'}
                and value['schema']=='fixed-role-generation-owner-failure/1' and value['operation_id']==permit.operation_id
                and value['configured_request_sha256']==_sha(permit.configured_request_bytes)
                and value['phase']==phase and phase in ('identity','deploy','generation'),'Whole failure identity required')
        payload=dict(operation_id=permit.operation_id,reason=reason,capture_sha256=_sha(raw))
        def action(c):
            self._client('generation_failure');_,op,_=_operation(self.runtime,c,permit.operation_id)
            require(self.runtime._meta(c,PHASE+permit.operation_id+':'+READY) is None,
                    'No late failure may rewrite a committed current generation')
            b=op['binding'];_,_,run,a=self.generation._bound(c,b['execution_id'])
            receipt=dict(schema='fixed-role-configured-generation-unknown/1',operation_id=permit.operation_id,
                reason=reason,capture_sha256=_sha(raw),retry_authorized=False,reservation_released=False)
            outcome=None
            if run['status']!='queued':
                state=_WRITER.get()[2];state['outcome_execution_id']=b['execution_id'];state['outcome_receipt']=receipt
                outcome=self.generation.record_operational(c,b['execution_id'],status='uncertain',receipt=receipt)
                state['outcome_result']=outcome
            return dict(schema='fixed-role-generation-failure/1',operation_id=permit.operation_id,
                reason=reason,capture=_bundle_put(self.runtime,c,raw,MAX_CAPTURE),capture_sha256=_sha(raw),
                outcome=outcome,retry_authorized=False,**FALSE)
        result=self._write(FAILED,payload,action)
        with self._lock:self._issued.pop(permit.operation_id,None)
        return result

    def deployment_identity(self,role):
        require(role in ('training','evaluation'),'Exact configured scientific role')
        with self.runtime._read() as c:
            c.execute('BEGIN');p=_policy(self.runtime,c)
            entries=[self.generation._release(c,e['release_id'],e['release_sha256']) for e in p['entries']]
            selected=[d for d in entries if d['role']==role];require(len(selected)==1,'One configured role release')
            cfg=selected[0]['configured'];target=digest(dict(account_scope_sha256=cfg['declared_account_scope_sha256'],
                app_name=cfg['app_name'],environment_name=cfg['environment_name']))
            return require_generation(self.runtime,c,role=role,target_sha256=target,fresh=False)['observer_identity']

