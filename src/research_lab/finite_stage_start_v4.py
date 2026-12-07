"""Fixed scientific start hook; original token/start action stays unchanged.

Runtime adoption is separate. Registration is a closed in-memory collaborator,
not authority; the source-bound singleton and genuine claim are checked in SQL.
No SDK, token storage, callbacks, repeat grants or scientific acceptance.
"""
import json
import threading
from pathlib import Path
from weakref import WeakKeyDictionary

from . import finite_stage_claim_v3 as claim
from . import remote_admission as remote
from .contracts import canonical_json,digest,require
from .runtime import Runtime
from .source_phase import source_map
from .remote_worker_contracts import validate_request

RELEASE='finite.stage.start.release.v4'
INSTALL='finite.stage.start.release.installed.v4'
START='remote.admission.start_granted'
PROOF='finite.stage.start.proof.v4:'
_METHODS={n:vars(remote.RemoteAdmission)[n] for n in
    ('admit_start','_current','_release','validate_start','source_fingerprints')}
_REGISTRY=WeakKeyDictionary()
_INSTALLING=WeakKeyDictionary()
_LOCK=threading.RLock()
_CALL=threading.local()


def sources():
    require(all(vars(remote.RemoteAdmission)[n] is f for n,f in _METHODS.items()),
            'Original admission methods changed')
    return {**claim.sources(),**source_map(Path(__file__).parent,
        ('finite_stage_start_v4.py','fixed_role_stage_service_v1.py','remote_worker_http.py',
         'remote_worker_service.py','remote_completion_http_v2.py','remote_admission_http.py',
         'remote_admission.py','remote_worker_contracts.py','remote_worker_io.py','remote_completion_v2.py'))}


def register(runtime,*,admission):
    require(type(runtime) is Runtime and type(admission) is remote.RemoteAdmission
            and admission.runtime is runtime and not set(_METHODS)&set(vars(admission)),
            'Exact same-runtime original admission required')
    sources()
    with _LOCK:
        old=_REGISTRY.get(runtime)
        require(old is None or old is admission,'Immutable start collaborator')
        require(old is not None or len(_REGISTRY)<64,'Bounded start registration')
        _REGISTRY[runtime]=admission


def _admission(runtime):
    with _LOCK:a=_REGISTRY.get(runtime)
    require(type(a) is remote.RemoteAdmission and a.runtime is runtime
            and not set(_METHODS)&set(vars(a)),'Registered genuine start collaborator required')
    sources();return a


def _release(runtime,c,p):
    cap=claim._release(runtime,c,p);value=runtime._meta(c,RELEASE)
    require(type(value) is dict and set(value)=={'schema','root_sha256','claim_release_sha256','source_sha256','command_id'}
        and value['schema']=='finite-stage-start-release/5' and value['root_sha256']==digest(p)
        and value['claim_release_sha256']==digest(cap) and value['source_sha256']==sources(),
        'Exact current start protocol required')
    claim._publication(c,INSTALL,dict(root_sha256=digest(p),claim_release_sha256=digest(cap)),value['command_id'],value)
    return value


def install(runtime,*,expected_head,command_id):
    require(type(runtime) is Runtime,'Exact Runtime required');_admission(runtime)
    with runtime._read() as c:
        p=claim.base._policy(runtime,c);require(p is not None,'Stage root required')
        cap=claim._release(runtime,c,p)
    payload=dict(root_sha256=digest(p),claim_release_sha256=digest(cap))
    def action(c):
        require(_INSTALLING.get(runtime) is c,'Start hooks must participate on same connection')
        require(runtime._meta(c,RELEASE) is None,'No start protocol overwrite/adoption')
        require(claim.base._policy(runtime,c)==p and claim._release(runtime,c,p)==cap,'Root/claim changed')
        value=dict(schema='finite-stage-start-release/5',**payload,source_sha256=sources(),command_id=command_id)
        c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE,canonical_json(value).decode()));return value
    return runtime._mutate(INSTALL,payload,action,expected_head=expected_head,command_id=command_id)


def admit_start(runtime,binding_id,*,token,remote_job_id,remote_invocation_id):
    """Call only the captured original action; never retain/project the token."""
    a=_admission(runtime)
    with runtime._read() as c:
        p=claim.base._policy(runtime,c)
        require(p is not None,'Explicit scientific stage root required')
        _release(runtime,c,p)
        _fresh(runtime,c,binding_id)
    require(getattr(_CALL,'value',None) is None,'No nested start invocation')
    payload=dict(binding_id=binding_id,remote_job_id=remote_job_id,remote_invocation_id=remote_invocation_id)
    _CALL.value=(runtime,payload)
    try:
        return _METHODS['admit_start'](a,binding_id,token=token,
            remote_job_id=remote_job_id,remote_invocation_id=remote_invocation_id)
    finally:_CALL.value=None


def _rows(c,prefix,limit):
    rows=c.execute('SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT ?',
        (len(prefix),prefix,limit+1)).fetchall()
    require(len(rows)<=limit,'Bounded start history required')
    return {r['key']:r['value'] for r in rows}


def _binding(runtime,c,bid):
    b=runtime._meta(c,remote.BINDING+bid)
    require(type(b) is dict and set(b)=={'schema_version','binding_id','request','release_id','release_sha256',
        'token_sha256','expires_at','grant'} and type(b['schema_version']) is int and b['schema_version']==1
        and b['binding_id']==bid,'Exact original remote binding required')
    a=_admission(runtime);release=a._release(c,b['release_id'],b['release_sha256'])
    request=validate_request(b['request'],release=release)
    require(bid=='radm_'+request['request_sha256'],'Binding/request mismatch')
    original={**b,'grant':None}
    matches=c.execute('SELECT id FROM commands WHERE request_hash=? LIMIT 2',
        (digest(dict(kind='remote.admission.bound',payload=original)),)).fetchall()
    require(len(matches)==1,'Unique original remote binding publication required')
    result=dict(binding_id=bid,request_sha256=request['request_sha256'],start_authorized=False,**remote.FALSE_FLAGS)
    claim._publication(c,'remote.admission.bound',original,matches[0]['id'],result)
    require(runtime._meta(c,remote.ATTEMPT+request['binding']['attempt_id'])==bid
        and runtime._meta(c,remote.TOKEN+b['token_sha256'])==bid,'Original binding inverse identities changed')
    return b,request


def _fresh(runtime,c,bid):
    b,request=_binding(runtime,c,bid);a=_admission(runtime)
    p=claim.base._policy(runtime,c);release=_release(runtime,c,p)
    proof=claim.require_fresh(runtime,c,request['binding']['execution_id'])
    require(proof['kind']=='attempt.claimed' and proof['original']['role'] in ('training','evaluation')
        and proof['original']['worker_spec_sha256']==request['worker_spec_sha256']
        and request['binding']==dict(execution_id=proof['execution_identity']['id'],
            attempt_id=proof['attempt_identity']['id'],spec_id=proof['execution_identity']['spec_id'],
            claim_id=proof['command_id'],claim_head=json.loads(c.execute('SELECT response FROM commands WHERE id=?',
                (proof['command_id'],)).fetchone()[0])['head']), 'Scientific claim/request differs')
    a._current(c,request,expires_at=b['expires_at'])
    return b,proof,release


def before(runtime,c,*,kind,payload,command_id):
    previous=claim.before(runtime,c,kind=kind,payload=payload,command_id=command_id)
    _INSTALLING[runtime]=c if kind==INSTALL else None
    if previous is None:return None
    previous['start_release']=runtime._meta(c,RELEASE)
    previous['start_proofs']=_rows(c,PROOF,64)
    previous['remote_bindings']=_rows(c,remote.BINDING,4096)
    if previous.get('install'):
        require(previous['start_release'] is None and not previous['start_proofs'],
                'Root cannot adopt an old start protocol or proofs')
        return previous
    p=previous['policy']
    if previous['start_release'] is not None:_release(runtime,c,p)
    if kind==INSTALL:
        cap=claim._release(runtime,c,p);_admission(runtime)
        require(previous['start_release'] is None and payload==dict(root_sha256=digest(p),claim_release_sha256=digest(cap)),
                'Exact new start installation')
        previous['start_install']=True;previous['start_meta']=claim._meta_rows(c)
    elif kind==START:
        require(command_id is None and type(payload) is dict and set(payload)=={'binding_id','remote_job_id','remote_invocation_id'},
                'Nonreplayable original start request required')
        marker=getattr(_CALL,'value',None)
        require(marker is not None and marker[0] is runtime and marker[1]==payload,'Fixed original start invocation required')
        b,proof,release=_fresh(runtime,c,payload['binding_id'])
        require(b['grant'] is None and runtime._meta(c,PROOF+b['binding_id']) is None,'Start already consumed')
        previous['start']=dict(binding=b,claim=proof,release=release)
        previous['start_meta']=claim._meta_rows(c)
    return previous


def after(runtime,c,previous):
    if previous is None:return claim.after(runtime,c,previous)
    require(_rows(c,PROOF,64)==previous['start_proofs'],'Start proof changed outside finalizer')
    if not previous.get('start_install'):
        require(runtime._meta(c,RELEASE)==previous['start_release'],'Start release immutable')
    if 'start' in previous:
        b,proof,release=_fresh(runtime,c,previous['payload']['binding_id'])
        original=previous['start'];grant={**previous['payload'],'request_sha256':original['binding']['request']['request_sha256']}
        require(b=={**original['binding'],'grant':grant} and proof==original['claim'] and release==original['release'],
                'Exact original grant delta required')
        metadata=dict(previous['start_meta']);metadata[remote.BINDING+b['binding_id']]=canonical_json(b).decode()
        require(claim._meta_rows(c)==metadata and claim.contract.before(runtime,c)==previous['state'],
                'Only original binding grant may change at start')
    else:
        now=_rows(c,remote.BINDING,4096)
        require(all(now.get(k)==v for k,v in previous['remote_bindings'].items()),'Existing remote binding is immutable outside start')
        require(all(json.loads(v).get('grant') is None for k,v in now.items() if k not in previous['remote_bindings']),
                'New binding cannot import a grant')
        if previous.get('start_install'):
            expected=dict(schema='finite-stage-start-release/5',**previous['payload'],source_sha256=sources(),command_id=previous['command_id'])
            metadata=dict(previous['start_meta']);metadata[RELEASE]=canonical_json(expected).decode()
            require(claim._meta_rows(c)==metadata and claim.contract.before(runtime,c)==previous['state'],
                    'Start installation cannot change other state')
    claim.after(runtime,c,previous)


def _event(c,head,kind,payload,previous):
    row=c.execute('SELECT * FROM events WHERE hash=?',(head,)).fetchone()
    require(row is not None and row['kind']==kind and row['previous_hash']==previous
            and json.loads(row['payload'])==payload,'Exact original start publication required')
    body={k:row[k] for k in ('seq','id','kind','previous_hash','created_at')};body['payload']=payload
    require(digest(body)==head,'Original event hash changed')


def finalize(runtime,c,previous,*,result):
    claim.finalize(runtime,c,previous,result=result)
    if previous is None:return
    if previous.get('start_install'):
        _release(runtime,c,previous['policy']);_INSTALLING[runtime]=None
    if 'start' not in previous:return
    original=previous['start'];b=original['binding'];payload=previous['payload']
    expected=dict(**payload,request_sha256=b['request']['request_sha256'],start_authorized=True,**remote.FALSE_FLAGS)
    require(result=={**expected,'head':runtime._head(c)},'Original full start grant required')
    _event(c,result['head'],START,{**payload,'result':expected},previous['head'])
    proof=dict(schema='finite-stage-start/4',root_sha256=digest(previous['policy']),
        claim_sha256=digest(original['claim']),start_release_sha256=digest(original['release']),
        binding_sha256=digest(b),binding_id=b['binding_id'],payload=payload,result=expected,
        previous_head=previous['head'],head=result['head'])
    c.execute('INSERT INTO meta VALUES(?,?)',(PROOF+b['binding_id'],canonical_json(proof).decode()))


def require_historical(runtime,c,binding_id):
    """Pure consumed start proof, not fresh authority; no mode/expiry renewal."""
    p=claim.base._policy(runtime,c);release=_release(runtime,c,p)
    b,request=_binding(runtime,c,binding_id)
    original=claim.require_historical(runtime,c,request['binding']['execution_id'])
    proof=runtime._meta(c,PROOF+binding_id)
    require(type(proof) is dict and set(proof)=={'schema','root_sha256','claim_sha256','start_release_sha256',
        'binding_sha256','binding_id','payload','result','previous_head','head'}
        and proof['schema']=='finite-stage-start/4' and proof['root_sha256']==digest(p)
        and proof['start_release_sha256']==digest(release) and proof['binding_id']==binding_id
        and proof['binding_sha256']==digest({**b,'grant':None})
        and proof['claim_sha256']==digest({**original,'fresh_send_checks_passed':True}), 'Retained start identity changed')
    expected=dict(**proof['payload'],request_sha256=request['request_sha256'],start_authorized=True,**remote.FALSE_FLAGS)
    require(proof['payload']['binding_id']==binding_id and proof['result']==expected
        and b['grant']=={**proof['payload'],'request_sha256':request['request_sha256']},'Retained original grant differs')
    _event(c,proof['head'],START,{**proof['payload'],'result':expected},proof['previous_head'])
    return dict(proof_sha256=digest(proof),binding_id=binding_id,head=proof['head'],start_authorized=False,historical_only=True)


class StageAdmission:
    """Closed scientific consumer, not an original RemoteAdmission impersonator.

    Construction validates installed authority without creating any. Historical
    I/O keeps original validators; only new starts require fresh stage authority.
    """
    __slots__=('_runtime',)

    def __init__(self,runtime):
        require(type(runtime) is Runtime,'Exact Runtime required')
        _admission(runtime)
        with runtime._read() as c:
            p=claim.base._policy(runtime,c)
            require(p is not None,'Explicit scientific stage root required')
            _release(runtime,c,p)
        object.__setattr__(self,'_runtime',runtime)

    def __setattr__(self,name,value):
        raise AttributeError('Immutable scientific admission')

    @property
    def runtime(self):return self._runtime

    def validate_start(self,binding_id,**credentials):
        return _METHODS['validate_start'].__func__(binding_id,**credentials)

    def admit_start(self,binding_id,**credentials):
        return admit_start(self._runtime,binding_id,**credentials)
