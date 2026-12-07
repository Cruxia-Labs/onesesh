"""V3 finite allocation: writer-context, genuine claim and active-slot enforcement.

Connection guards are fixed functions, not action wrappers or a replacement ledger.
They constrain authority transitions; original outcome/settlement validators remain
responsible for authenticating evidence and financial completion.
"""
import json
import math
import time
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime, CapacityExceeded, TERMINAL
from .deployment_control_v1 import DeploymentControl, BINDING, WORKER, deployment_identity
from .deployment_capacity_v1 import CONTROL_RESOURCE
from .source_phase import source_map
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects, source_inventory

POLICY = 'control.finite.allocation.v1'
PROOF = 'control.finite.claim.v1:'
KIND = 'control.finite.allocation.installed.v1'
CLAIM = 'deployment.control.claimed.v1'
BOUND = 4096


def sources():
    root=Path(__file__).resolve().parent
    inventory=source_inventory(root)
    return {**inventory['files'],**source_map(root, ('control_allocation_v3.py', 'runtime.py',
        'deployment_control_v1.py', 'deployment_capacity_v1.py', 'contracts.py', 'source_phase.py'))}


def _control(runtime,policy):
    root=Path(__file__).resolve().parent;inventory=source_inventory(root)
    require(all(policy['sources'].get(k)==v for k,v in inventory['files'].items()),
            'Installed inventory must match authenticated allocation sources')
    return DeploymentControl(InstalledModalDeploymentEffects(runtime,source_root=root,
        inventory=inventory,inventory_sha256=digest(inventory)))


def _fresh(control,c,entry,proof,*,now):
    r=control.runtime;b=entry['binding'];lease=proof['lease_seconds'];expiry=proof['lease_expires_at']
    require(type(lease) in (int,float) and math.isfinite(lease) and 0<lease<=86400,'Finite bounded original lease required')
    require(type(expiry) in (int,float) and math.isfinite(expiry),'Finite expiry required')
    cap,release=control._admitted(c,b['release_id'],b['release_sha256'])
    d=release['declaration'];run=r._row(c,'executions',b['execution_id']);a=r._row(c,'attempts',b['attempt_id'])
    spec=control.effects._spec(d);identity=deployment_identity(spec)
    require(b==dict(execution_id=run['id'],attempt_id=a['id'],spec_id='spec_'+digest(spec),
        release_id=b['release_id'],release_sha256=b['release_sha256'],capability_sha256=digest(cap),**identity),
        'Current original capability/spec binding differs')
    require(run['status']==a['status']=='dispatching' and run['resource']==CONTROL_RESOURCE
        and run['replication_of'] is None and run['investigator_id'] is None and a['ordinal']==1
        and not a['settled'] and not run['needs_reconciliation'] and run['accepted_result_id'] is None
        and run['settled_spend_nano_usd'] is None and run['spec_id']==b['spec_id']
        and run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']==entry['reservation_nano_usd']==d['reservation_nano_usd']
        and a['worker_id']==proof['worker_id']==WORKER and a['lease_expires_at']==expiry
        and now<expiry<=d['expires_at'], 'Exact live first claim required')
    require(c.execute('SELECT body FROM specifications WHERE id=?',(b['spec_id'],)).fetchone()[0]==canonical_json(spec).decode()
        and c.execute('SELECT COUNT(*) FROM attempts WHERE execution_id=?',(run['id'],)).fetchone()[0]==1
        and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,
        'Original unobserved first attempt required')
    count=c.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')",(CONTROL_RESOURCE,)).fetchone()[0]
    if count>1:raise CapacityExceeded('More than one active control attempt')
    control._target_free(c,identity,run['id'])
    return release


def _rows(c, table):
    values = c.execute('SELECT * FROM '+table+' ORDER BY id LIMIT 4097').fetchall()
    require(len(values) <= BOUND, 'Allocation history bound exceeded')
    return {x['id']: dict(x) for x in values}


def _state(r, c):
    require(type(r) is Runtime, 'Exact Runtime required')
    state = {t: _rows(c,t) for t in ('executions','attempts','specifications','outcomes')}
    rows = c.execute('SELECT key,value FROM meta WHERE key LIKE ? OR key LIKE ? ORDER BY key LIMIT 4097',
                     (BINDING+'%',PROOF+'%')).fetchall()
    require(len(rows)<=BOUND,'Allocation binding bound exceeded')
    state['bindings'] = {x['key']:x['value'] for x in rows}
    state['ledger'] = r._ledger(c)
    return state


def _publication(c, kind, payload, command, body):
    row=c.execute('SELECT * FROM commands WHERE id=?',(command,)).fetchone()
    require(row is not None and row['request_hash']==digest(dict(kind=kind,payload=payload)),
            'Allocation command proof changed')
    result=json.loads(row['response']); head=result.pop('head')
    require(result==body,'Allocation command result changed')
    event=c.execute('SELECT * FROM events WHERE hash=?',(head,)).fetchone()
    require(event is not None and event['kind']==kind and json.loads(event['payload'])=={**payload,'result':body},
            'Allocation event proof changed')
    raw=dict(seq=event['seq'],id=event['id'],kind=event['kind'],payload=json.loads(event['payload']),
             previous_hash=event['previous_hash'],created_at=event['created_at'])
    require(digest(raw)==head,'Allocation event hash changed')


def _policy(r,c):
    p=r._meta(c,POLICY)
    if p is None:return None
    require(type(p) is dict and p['schema']=='control-finite-allocation/1' and p['sources']==sources(),
            'Allocation source mismatch')
    payload={k:p[k] for k in ('execution_ids','max_count','max_new_hold_nano_usd')}
    _publication(c,KIND,payload,p['command_id'],p)
    return p


def install(control, execution_ids, *, max_count, max_new_hold_nano_usd, expected_head, command_id):
    require(type(control) is DeploymentControl,'Exact genuine control required')
    require(type(execution_ids) in (list,tuple) and 0<len(execution_ids)<=16
            and all(type(x) is str for x in execution_ids) and len(set(execution_ids))==len(execution_ids),
            'Finite distinct prepared executions required')
    ids=sorted(execution_ids)
    require(type(max_count) is int and max_count==len(ids),'Exact first-stage count required')
    require(type(max_new_hold_nano_usd) is int and 0<max_new_hold_nano_usd<=9_000_000_000_000_000_000,
            'Finite positive aggregate required')
    control._command(expected_head,command_id);r=control.runtime
    payload=dict(execution_ids=ids,max_count=max_count,max_new_hold_nano_usd=max_new_hold_nano_usd)
    def action(c):
        prior=before(r,c,kind=KIND,payload=payload,command_id=command_id)
        require(r._meta(c,POLICY) is None,'Allocation already installed; no reset')
        state=_state(r,c); entries={}
        for eid in ids:
            b=r._meta(c,BINDING+eid);require(type(b) is dict,'Genuine control binding required')
            cap,rel=control._admitted(c,b['release_id'],b['release_sha256'])
            run=state['executions'][eid];attempts=[a for a in state['attempts'].values() if a['execution_id']==eid]
            require(len(attempts)==1,'First attempt only');a=attempts[0];amount=rel['declaration']['reservation_nano_usd']
            spec=control.effects._spec(rel['declaration']);identity=deployment_identity(spec)
            require(b==dict(execution_id=eid,attempt_id=a['id'],spec_id='spec_'+digest(spec),
                release_id=b['release_id'],release_sha256=b['release_sha256'],capability_sha256=digest(cap),**identity),
                'Exact original control binding required')
            require(run['status']==a['status']=='queued' and a['ordinal']==1 and not a['settled']
                and run['resource']==CONTROL_RESOURCE and run['replication_of'] is None
                and run['investigator_id'] is None and run['accepted_result_id'] is None
                and not run['needs_reconciliation'] and run['settled_spend_nano_usd'] is None
                and run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']==amount
                and run['spec_id']==b['spec_id'] and state['specifications'][b['spec_id']]['body']==canonical_json(spec).decode()
                and not any(o['attempt_id']==a['id'] for o in state['outcomes'].values()),'Untouched prepared A required')
            entries[eid]=dict(binding=b,reservation_nano_usd=amount)
        require(sum(state['ledger'][x]['effective_hold'] for x in ids)<=max_new_hold_nano_usd
                and r._budget(c)['available_nano_usd']>=0,'Allocation exceeds held authority')
        body=dict(schema='control-finite-allocation/1',**payload,entries=entries,baseline=state,
                  baseline_head=r._head(c),authority=r._meta(c,'authority'),sources=sources(),command_id=command_id)
        c.execute('INSERT INTO meta VALUES(?,?)',(POLICY,canonical_json(body).decode()))
        after(r,c,prior)
        return body
    return r._mutate(KIND,payload,action,expected_head=expected_head,command_id=command_id)


def before(runtime,c,*,kind=None,payload=None,command_id=None):
    """Called under the original writer; no nested connection or mutation."""
    p=_policy(runtime,c)
    if p is None:
        if kind!=KIND:return None
        require(type(payload) is dict and set(payload)=={'execution_ids','max_count','max_new_hold_nano_usd'}
                and type(command_id) is str and 0<len(command_id.strip())<=256,'Closed installation request required')
        return dict(install=True,state=_state(runtime,c),head=runtime._head(c),
                    authority=runtime._meta(c,'authority'),payload=json.loads(canonical_json(payload)),command_id=command_id)
    s=_state(runtime,c)
    base=p['baseline']
    require(set(s['executions'])==set(base['executions']) and set(s['attempts'])==set(base['attempts']),
            'Unallocated execution or attempt exists')
    for table,keys in (('executions',('id','spec_id','resource','original_reservation_nano_usd','investigator_id','replication_of','created_at')),
                       ('attempts',('id','execution_id','ordinal','created_at','reservation_nano_usd'))):
        for identifier,row in base[table].items():
            require(all(s[table][identifier][k]==row[k] for k in keys),'Allocation identity changed')
    for eid,entry in p['entries'].items():
        require(s['bindings'].get(BINDING+eid)==canonical_json(entry['binding']).decode(),'Allocated binding changed')
    for sid,row in base['specifications'].items():require(s['specifications'].get(sid)==row,'Specification changed')
    return dict(policy=p,state=s,head=runtime._head(c),kind=kind,
                payload=json.loads(canonical_json(payload)),command_id=command_id,checked_at=time.time())


def after(runtime,c,previous):
    """Validate deltas, never caller kind. Does not grant dispatch."""
    if previous is None:
        require(runtime._meta(c,POLICY) is None,'Policy must use explicit installation, not an unverified action')
        return
    if previous.get('install') is True:
        p=runtime._meta(c,POLICY);args=previous['payload'];ids=args['execution_ids']
        require(type(ids) is list and 0<len(ids)<=16 and all(type(x) is str for x in ids)
                and ids==sorted(set(ids)) and type(args['max_count']) is int and args['max_count']==len(ids)
                and type(args['max_new_hold_nano_usd']) is int and 0<args['max_new_hold_nano_usd']<=9_000_000_000_000_000_000,
                'Exact finite installation bounds required')
        state=_state(runtime,c)
        require(state==previous['state'] and runtime._head(c)==previous['head']
                and runtime._meta(c,'authority')==previous['authority'] and not runtime._meta(c,'paused'),
                'Allocation install cannot change original state or authority')
        entries={}
        for eid in ids:
            require(eid in state['executions'],'Existing prepared execution required')
            run=state['executions'][eid];b=runtime._meta(c,BINDING+eid)
            require(type(b) is dict,'Original binding required')
            attempts=[a for a in state['attempts'].values() if a['execution_id']==eid]
            require(len(attempts)==1,'First attempt required');a=attempts[0]
            spec=json.loads(state['specifications'][run['spec_id']]['body']);identity=deployment_identity(spec)
            require(spec['phase']=='A' and run['status']==a['status']=='queued' and run['resource']==CONTROL_RESOURCE
                and a['ordinal']==1 and not a['settled'] and not run['needs_reconciliation']
                and run['accepted_result_id'] is None and run['settled_spend_nano_usd'] is None
                and run['replication_of'] is None and run['investigator_id'] is None
                and 0<run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']
                and b==dict(execution_id=eid,attempt_id=a['id'],spec_id='spec_'+digest(spec),release_id=b['release_id'],
                    release_sha256=b['release_sha256'],capability_sha256=b['capability_sha256'],**identity)
                and not any(o['attempt_id']==a['id'] for o in state['outcomes'].values()),'Untouched genuine A binding required')
            entries[eid]=dict(binding=b,reservation_nano_usd=run['original_reservation_nano_usd'])
        expected=dict(schema='control-finite-allocation/1',**args,entries=entries,baseline=state,
            baseline_head=previous['head'],authority=previous['authority'],sources=sources(),command_id=previous['command_id'])
        require(p==expected and runtime._budget(c)['available_nano_usd']>=0
                and sum(state['ledger'][x]['effective_hold'] for x in ids)<=args['max_new_hold_nano_usd'],
                'Allocation installation body or exposure differs')
        return
    p=previous['policy']; old=previous['state']
    require(runtime._meta(c,POLICY)==p,'Allocation cannot be removed or replaced')
    now=before(runtime,c)['state']
    for oid,row in old['outcomes'].items():require(now['outcomes'].get(oid)==row,'Retained outcome changed')
    for key,value in old['bindings'].items():require(now['bindings'].get(key)==value,'Retained binding changed')
    newout=[o for k,o in now['outcomes'].items() if k not in old['outcomes']]
    changed_claims=[]
    for aid,a in old['attempts'].items():
        n=now['attempts'][aid]
        if (n['worker_id'],n['lease_expires_at'])!=(a['worker_id'],a['lease_expires_at']) or n['status']=='dispatching' and a['status']!='dispatching':
            eid=a['execution_id']; entry=p['entries'].get(eid)
            proof=runtime._meta(c,PROOF+aid)
            require(type(proof) is dict and type(proof.get('command_id')) is str and 0<len(proof['command_id'].strip())<=256,
                    'Bounded claim command required')
            require(entry is not None and a['status']=='queued' and n['status']=='dispatching'
                and PROOF+aid not in old['bindings'] and proof==dict(schema='control-finite-claim/1',
                    policy_sha256=digest(p),binding=entry['binding'],worker_id=WORKER,
                    lease_expires_at=n['lease_expires_at'],command_id=proof['command_id'],
                    lease_seconds=proof.get('lease_seconds'),expected_head=previous['head']) and n['worker_id']==WORKER,
                    'New claim requires exact allocation proof')
            require(previous['kind']==CLAIM and previous['payload']==dict(execution_id=eid,lease_seconds=proof['lease_seconds'])
                and previous['command_id']==proof['command_id'],'Actual writer request does not match claim proof')
            release=_fresh(_control(runtime,p),c,entry,proof,now=time.time())
            require(previous['checked_at']<proof['lease_expires_at']
                <=min(time.time()+proof['lease_seconds'],release['declaration']['expires_at']),
                'Lease expiry exceeds actual bounded writer lease')
            changed_claims.append(aid)
        elif n['status']!=a['status']:
            require(any(o['attempt_id']==aid and o['status']==n['status'] for o in newout),
                    'Status change requires retained outcome')
    for eid,r in old['executions'].items():
        n=now['executions'][eid]
        if n['reservation_nano_usd']<r['reservation_nano_usd'] or n['settled_spend_nano_usd']!=r['settled_spend_nano_usd']:
            spend=n['settled_spend_nano_usd'];prior=r['settled_spend_nano_usd'] or 0
            require(n['reservation_nano_usd']==0 and n['status'] in TERMINAL and not n['needs_reconciliation']
                and type(spend) is int and spend>=max(prior,now['ledger'][eid]['known_cost'])
                and spend-prior<=old['ledger'][eid]['effective_hold']
                and all(a['settled']==1 and a['status'] in TERMINAL for a in now['attempts'].values() if a['execution_id']==eid),
                'Reservation reduction requires original bounded settlement state')
        for aid,a in old['attempts'].items():
            if a['execution_id']==eid and now['attempts'][aid]['settled']!=a['settled']:
                require(a['settled']==0 and now['attempts'][aid]['settled']==1 and n['reservation_nano_usd']==0
                    and type(n['settled_spend_nano_usd']) is int,'Attempt settlement cannot erase an obligation')
        if n['reservation_nano_usd']>r['reservation_nano_usd']:
            require(n['reservation_nano_usd']==max(r['reservation_nano_usd'],r['original_reservation_nano_usd'])
                and n['needs_reconciliation']==1 and any(o['anomaly']==1 and now['attempts'][o['attempt_id']]['execution_id']==eid for o in newout),
                    'Discretionary reservation increase forbidden')
        if n['status']=='dispatching' and r['status']!='dispatching':
            require(any(now['attempts'][aid]['execution_id']==eid for aid in changed_claims),'Execution claim has no proof')
    fresh=set(now['bindings'])-set(old['bindings'])
    require(fresh=={PROOF+x for x in changed_claims},'Unmatched allocation proof or binding')
    if changed_claims:
        require(not runtime._meta(c,'paused') and runtime._budget(c)['available_nano_usd']>=0
            and sum(now['ledger'][x]['effective_hold'] for x in p['execution_ids'])<=p['max_new_hold_nano_usd'],
            'Current allocation exhausted or paused')


def claim(control,execution_id,*,lease_seconds=60,expected_head,command_id):
    """Fixed genuine A producer; one-shot grant, no SDK consumer yet."""
    require(type(control) is DeploymentControl,'Exact control required')
    control._command(expected_head,command_id)
    require(type(lease_seconds) in (int,float) and math.isfinite(lease_seconds) and 0<lease_seconds<=86400,'Finite lease required')
    r=control.runtime; executed=False
    def action(c):
        nonlocal executed
        previous=before(r,c,kind=CLAIM,payload=dict(execution_id=execution_id,lease_seconds=lease_seconds),command_id=command_id);require(previous is not None,'Allocation required')
        p=previous['policy'];entry=p['entries'].get(execution_id);require(entry is not None,'Unallocated execution')
        b=entry['binding'];cap,release=control._admitted(c,b['release_id'],b['release_sha256'])
        run=r._row(c,'executions',execution_id);a=r._row(c,'attempts',b['attempt_id'])
        require(digest(cap)==b['capability_sha256'] and run['status']==a['status']=='queued'
            and not a['settled'] and run['settled_spend_nano_usd'] is None and not run['needs_reconciliation']
            and run['accepted_result_id'] is None and run['reservation_nano_usd']==entry['reservation_nano_usd']
            and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,
            'Untouched allocated attempt required')
        control._target_free(c,deployment_identity(control.effects._spec(release['declaration'])),execution_id)
        count=c.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')",(CONTROL_RESOURCE,)).fetchone()[0]
        if count>=1:raise CapacityExceeded('Control slot occupied')
        now=time.time();require(now<release['declaration']['expires_at'],'Release expired')
        expiry=min(now+lease_seconds,release['declaration']['expires_at'])
        proof=dict(schema='control-finite-claim/1',policy_sha256=digest(p),binding=b,worker_id=WORKER,lease_expires_at=expiry,
                   command_id=command_id,lease_seconds=lease_seconds,expected_head=expected_head)
        require(r._meta(c,PROOF+a['id']) is None,'Allocation claim consumed')
        c.execute('INSERT INTO meta VALUES(?,?)',(PROOF+a['id'],canonical_json(proof).decode()))
        c.execute("UPDATE attempts SET status='dispatching',worker_id=?,lease_expires_at=? WHERE id=?",(WORKER,expiry,a['id']))
        c.execute("UPDATE executions SET status='dispatching' WHERE id=?",(execution_id,))
        after(r,c,previous);executed=True
        return dict(**b,status='dispatching',lease_expires_at=expiry,dispatch_authorized=True,command_replayed=False)
    value=r._mutate(CLAIM,dict(execution_id=execution_id,lease_seconds=lease_seconds),action,
                    expected_head=expected_head,command_id=command_id)
    return value if executed else {**value,'dispatch_authorized':False,'command_replayed':True}


def require_claim(control,c,execution_id):
    """Fresh pre-send proof only; historical collection must not use this gate."""
    require(type(control) is DeploymentControl,'Exact control required')
    r=control.runtime;state=before(r,c);require(state is not None,'Allocation required')
    p=state['policy'];entry=p['entries'].get(execution_id);require(entry is not None,'Unallocated claim')
    b=entry['binding'];proof=r._meta(c,PROOF+b['attempt_id'])
    require(type(proof) is dict and proof['policy_sha256']==digest(p) and proof['binding']==b,'Allocation proof differs')
    _fresh(_control(r,p),c,entry,proof,now=time.time())
    cap,release=control._admitted(c,b['release_id'],b['release_sha256'])
    a=r._row(c,'attempts',b['attempt_id']);run=r._row(c,'executions',execution_id)
    require(digest(cap)==b['capability_sha256'] and run['status']==a['status']=='dispatching'
        and a['worker_id']==proof['worker_id']==WORKER and a['lease_expires_at']==proof['lease_expires_at']
        and time.time()<min(a['lease_expires_at'],release['declaration']['expires_at'])
        and not a['settled'] and not run['needs_reconciliation'] and run['accepted_result_id'] is None
        and run['settled_spend_nano_usd'] is None and run['reservation_nano_usd']==entry['reservation_nano_usd'],
        'Current exact allocated claim required')
    payload=dict(execution_id=execution_id,lease_seconds=proof['lease_seconds'])
    result=dict(**b,status='dispatching',lease_expires_at=proof['lease_expires_at'],dispatch_authorized=True,command_replayed=False)
    _publication(c,CLAIM,payload,proof['command_id'],result)
    response=json.loads(c.execute('SELECT response FROM commands WHERE id=?',(proof['command_id'],)).fetchone()[0])
    event=c.execute('SELECT previous_hash,created_at FROM events WHERE hash=?',(response['head'],)).fetchone()
    require(event[0]==proof['expected_head'],'Claim predecessor changed')
    require(proof['lease_expires_at']<=event['created_at']+proof['lease_seconds'],
            'Published claim lease exceeds original event time bound')
    require(r._budget(c)['available_nano_usd']>=0
        and sum(state['state']['ledger'][x]['effective_hold'] for x in p['execution_ids'])<=p['max_new_hold_nano_usd'],
        'Current aggregate exceeds allocation')
    control._target_free(c,deployment_identity(control.effects._spec(release['declaration'])),execution_id)
    return proof


