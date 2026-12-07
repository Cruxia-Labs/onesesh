"""Distinct finite configured-generation ledger producer; never phase A.

This coordinator-private producer does not discover a client, send an RPC,
install spending authority, infer a bill, retry work or reuse an old attempt.
The new finite-stage hooks and common lifetime fence must both be mounted.
Released declarations are deliberate trusted-coordinator-admin inputs, not
cryptographic provider price/image attestations. Unknown cost retains its hold.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import math
from pathlib import Path
import time

from .contracts import canonical_json,digest,require,require_digest
from .runtime import Runtime,BudgetExceeded,CapacityExceeded,_id
from .investigators import _identifier
from .source_phase import source_map
from .deployment_capacity_v1 import CONTROL_RESOURCE,installed_policy
from .remote_worker_contracts import validate_release

PREFIX='fixed.role.configured.generation.v1:'
RELEASE=PREFIX+'release:'
BINDING=PREFIX+'execution:'
REGISTER='fixed.role.generation.release.registered.v1'
PREPARE='fixed.role.generation.prepared.v1'
CLAIM='fixed.role.generation.claimed.v1'
WORKER='fixed-role-configured-generation-v1'
MONEY=9_000_000_000_000_000_000
ROLES={'training':'structural_checkpoint','evaluation':'development_evaluation'}
_CALL=ContextVar('fixed_role_configured_generation_call_v1',default=None)
_OUTCOME=Runtime._outcome


def sources():
    root=Path(__file__).parents[2]
    return source_map(root,('src/research_lab/fixed_role_configured_generation_v1.py',
        'src/research_lab/fixed_role_target_fence_v2.py','src/research_lab/runtime.py',
        'src/research_lab/contracts.py','src/research_lab/source_phase.py',
        'src/research_lab/deployment_capacity_v1.py','src/research_lab/remote_worker_contracts.py',
        'src/research_lab/finite_stage_allocation_v3.py','src/research_lab/finite_stage_preparation_v3.py',
        'src/research_lab/finite_stage_claim_v3.py','deploy/fixed_role_modal_deployment_v2.py'))


def _sha(raw):return hashlib.sha256(raw).hexdigest()
def _copy(value):return json.loads(canonical_json(value))


class FixedRoleConfiguredGeneration:
    __slots__=('runtime','_pins','_fence')
    def __init_subclass__(cls,**kw):raise TypeError('Closed configured-generation producer')
    def __setattr__(self,name,value):raise AttributeError('Immutable configured-generation producer')

    def __init__(self,runtime,*,expected_sources):
        require(type(runtime) is Runtime and expected_sources==sources(),'Exact closed generation producer sources')
        object.__setattr__(self,'runtime',runtime)
        object.__setattr__(self,'_pins',canonical_json(expected_sources))
        object.__setattr__(self,'_fence',None)

    def bind_fence_once(self,fence):
        from .fixed_role_target_fence_v2 import FixedRoleTargetFenceV2
        require(type(fence) is FixedRoleTargetFenceV2 and fence.runtime is self.runtime and self._fence is None,
                'One exact same-runtime common lifetime fence required')
        object.__setattr__(self,'_fence',fence)

    def _closed(self):
        require(canonical_json(sources())==self._pins and Runtime._outcome is _OUTCOME,
                'Configured generation source or original outcome implementation changed')

    @contextmanager
    def _call(self,kind,payload,command):
        require(_CALL.get() is None,'No nested configured-generation admission')
        marker=_CALL.set((self,kind,payload,command))
        try:yield
        finally:_CALL.reset(marker)

    def _mounted(self):
        from .fixed_role_target_fence_v2 import _require_mount
        self._closed();_require_mount()

    def register_release(self,release_id,*,operation_id,role,request_bytes,expected_workspace_id,
            worker_release,reservation_nano_usd,expires_at,review,expected_head,command_id):
        """Publish the exact administrator-reviewed declaration, not authority.

        Review binds a positive worst-case allocation to this exact request and
        fixed one-container resource envelope. It is an explicit local trust
        input; no opaque artifact hash is promoted to provider price evidence.
        """
        from deploy.fixed_role_modal_deployment_v2 import validate_request
        from .fixed_role_target_fence_v1 import _put
        self._mounted();_identifier(release_id);_identifier(operation_id);_identifier(command_id)
        require_digest(expected_head);require(role in ROLES,'Exact scientific role required')
        configured=validate_request(request_bytes)
        require(configured['role']==ROLES[role],'Declared role and fixed worker profile differ')
        require(type(expected_workspace_id) is str and 0<len(expected_workspace_id.encode())<=200
                and all(x.isprintable() for x in expected_workspace_id),'Bounded declared workspace identity')
        worker_release=validate_release(worker_release);profile=json.loads(request_bytes)['profile']
        require(worker_release['image']==profile['image'] and worker_release['runtime_sha256']==profile['runtime_sha256']
                and worker_release['source_sha256']==profile['worker_sources'], 'Exact original worker release/profile required')
        require(type(reservation_nano_usd) is int and 0<reservation_nano_usd<=MONEY,
                'Positive bounded worst-case reservation required')
        require(type(expires_at) in (int,float) and math.isfinite(expires_at) and time.time()<expires_at,
                'Finite future release expiry required')
        require(type(review) is dict and set(review)=={'schema','request_sha256','resources','max_containers',
                'reservation_nano_usd','basis_sha256','trust_basis'}
                and review['schema']=='configured-generation-budget-review/1'
                and review['request_sha256']==_sha(request_bytes) and review['resources']==configured['resources']
                and type(review['max_containers']) is int and review['max_containers']==1
                and review['reservation_nano_usd']==reservation_nano_usd
                and review['trust_basis']=='trusted-coordinator-administrator-reviewed-reservation',
                'Exact local administrator-reviewed reservation envelope required')
        require_digest(review['basis_sha256'])
        declaration=dict(schema='fixed-role-configured-generation-release/1',release_id=release_id,
            operation_id=operation_id,role=role,request_sha256=_sha(request_bytes),configured=configured,
            expected_workspace_id=expected_workspace_id,worker_release=worker_release,
            reservation_nano_usd=reservation_nano_usd,expires_at=expires_at,review=_copy(review),source_sha256=sources())
        payload=dict(release_id=release_id,release_sha256=digest(declaration))
        def action(c):
            self._closed()
            require(_CALL.get()==(self,REGISTER,payload,command_id),'Exact local producer call required')
            require(self.runtime._meta(c,'authority') is not None and not self.runtime._meta(c,'paused')
                    and installed_policy(self.runtime,c) is not None,'Existing original authority/control policy required')
            require(self.runtime._meta(c,RELEASE+release_id) is None,'Immutable fresh generation release only')
            require(reservation_nano_usd<=self.runtime._budget(c)['released_nano_usd'],
                    'Reviewed declaration exceeds original released authority')
            value=dict(declaration=declaration,request=_put(self.runtime,c,request_bytes),command_id=command_id,
                       authority_sha256=digest(self.runtime._meta(c,'authority')))
            c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE+release_id,canonical_json(value).decode()))
            return dict(release_id=release_id,release_sha256=digest(declaration),registered=True,dispatch_authorized=False)
        with self._call(REGISTER,payload,command_id):
            return self.runtime._mutate(REGISTER,payload,action,expected_head=expected_head,command_id=command_id)

    def _release(self,c,release_id,sha):
        from deploy.fixed_role_modal_deployment_v2 import validate_request
        from .fixed_role_target_fence_v1 import _private
        from .control_allocation_v3 import _publication
        self._closed();_identifier(release_id);require_digest(sha)
        value=self.runtime._meta(c,RELEASE+release_id)
        require(type(value) is dict and set(value)=={'declaration','request','command_id','authority_sha256'},
                'Exact registered configured-generation release required')
        declaration=value['declaration']
        require(declaration['schema']=='fixed-role-configured-generation-release/1'
                and declaration['release_id']==release_id and digest(declaration)==sha
                and declaration['source_sha256']==sources(),'Original generation declaration changed')
        raw=_private(self.runtime,c,value['request'])
        require(_sha(raw)==declaration['request_sha256'] and validate_request(raw)==declaration['configured'],
                'Actual complete634 request changed')
        _publication(c,REGISTER,dict(release_id=release_id,release_sha256=sha),value['command_id'],
            dict(release_id=release_id,release_sha256=sha,registered=True,dispatch_authorized=False))
        require(self.runtime._meta(c,'authority') is not None
                and digest(self.runtime._meta(c,'authority'))==value['authority_sha256'],
                'Original released authority changed')
        return declaration

    @staticmethod
    def _spec(declaration):
        return dict(schema='fixed-role-configured-generation-spec/1',kind='fixed_role_configured_generation_v1',
            operation_id=declaration['operation_id'],role=declaration['role'],request_sha256=declaration['request_sha256'],
            release_sha256=digest(declaration),configured=declaration['configured'],
            expected_workspace_id=declaration['expected_workspace_id'])

    def _admitted(self,c,release_id,sha):
        declaration=self._release(c,release_id,sha)
        require(not self.runtime._meta(c,'paused') and time.time()<declaration['expires_at'],
                'Generation admission paused or release expired')
        require(installed_policy(self.runtime,c) is not None,'Original control capacity policy required')
        return declaration

    def prepare(self,release_id,*,release_sha256,expected_head,command_id):
        from .fixed_role_target_fence_v1 import _insert
        self._mounted();require_digest(expected_head);_identifier(command_id)
        payload=dict(release_id=release_id,release_sha256=release_sha256)
        def action(c):
            require(_CALL.get()==(self,PREPARE,payload,command_id),'Exact configured preparation call')
            d=self._admitted(c,release_id,release_sha256)
            require(self._fence is not None,'Installed common lifetime fence required')
            self._fence.require_preparation(c,d)
            amount=d['reservation_nano_usd']
            if self.runtime._budget(c)['available_nano_usd']<amount:raise BudgetExceeded('Generation reservation exceeds released authority')
            spec=self._spec(d);sid='spec_'+digest(spec)
            require(c.execute('SELECT 1 FROM executions WHERE spec_id=?',(sid,)).fetchone() is None,
                    'Generation preparation already consumed; no semantic adoption')
            eid,aid,now=_id('exec'),_id('attempt'),time.time()
            c.execute('INSERT INTO specifications VALUES(?,?)',(sid,canonical_json(spec).decode()))
            c.execute("INSERT INTO executions(id,spec_id,resource,status,reservation_nano_usd,original_reservation_nano_usd,created_at) VALUES(?,?,?,'queued',?,?,?)",(eid,sid,CONTROL_RESOURCE,amount,amount,now))
            c.execute("INSERT INTO attempts(id,execution_id,ordinal,status,created_at,reservation_nano_usd) VALUES(?,?,1,'queued',?,?)",(aid,eid,now,amount))
            cfg=d['configured'];target=digest(dict(account_scope_sha256=cfg['declared_account_scope_sha256'],
                app_name=cfg['app_name'],environment_name=cfg['environment_name']))
            binding=dict(execution_id=eid,attempt_id=aid,spec_id=sid,release_id=release_id,
                release_sha256=release_sha256,target_sha256=target,request_sha256=d['request_sha256'],operation_id=d['operation_id'])
            _insert(c,BINDING+eid,dict(binding=binding,command_id=command_id))
            return dict(**binding,status='queued',deduplicated=False,dispatch_authorized=False)
        with self._call(PREPARE,payload,command_id):
            return self.runtime._mutate(PREPARE,payload,action,expected_head=expected_head,command_id=command_id)

    def _bound(self,c,eid):
        from .control_allocation_v3 import _publication
        self._closed();record=self.runtime._meta(c,BINDING+eid)
        require(type(record) is dict and set(record)=={'binding','command_id'},'Original configured preparation binding required')
        b=record['binding'];d=self._release(c,b['release_id'],b['release_sha256'])
        run=self.runtime._row(c,'executions',eid)
        attempts=c.execute('SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 2',(eid,)).fetchall()
        require(len(attempts)==1,'No generation recovery attempt adoption');a=attempts[0]
        cfg=d['configured'];target=digest(dict(account_scope_sha256=cfg['declared_account_scope_sha256'],
            app_name=cfg['app_name'],environment_name=cfg['environment_name']))
        spec=self._spec(d)
        require(b==dict(execution_id=eid,attempt_id=a['id'],spec_id='spec_'+digest(spec),
            release_id=d['release_id'],release_sha256=digest(d),target_sha256=target,
            request_sha256=d['request_sha256'],operation_id=d['operation_id'])
            and run['resource']==CONTROL_RESOURCE and run['spec_id']==b['spec_id']
            and run['replication_of'] is None and run['investigator_id'] is None and a['ordinal']==1
            and run['original_reservation_nano_usd']==a['reservation_nano_usd']==d['reservation_nano_usd']
            and c.execute('SELECT body FROM specifications WHERE id=?',(b['spec_id'],)).fetchone()[0]==canonical_json(spec).decode(),
            'Original configured generation identities changed')
        _publication(c,PREPARE,dict(release_id=b['release_id'],release_sha256=b['release_sha256']),record['command_id'],
            dict(**b,status='queued',deduplicated=False,dispatch_authorized=False))
        return b,d,run,a

    def prepared(self,c,execution_id):
        b,d,run,a=self._bound(c,execution_id)
        require(run['status']==a['status']=='queued' and not a['settled'] and a['worker_id'] is None
                and a['lease_expires_at'] is None and not run['needs_reconciliation'] and run['accepted_result_id'] is None
                and run['settled_spend_nano_usd'] is None and run['reservation_nano_usd']==d['reservation_nano_usd']
                and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,
                'Untouched genuine configured-generation preparation required')
        return dict(execution_id=execution_id,attempt_id=a['id'],spec_id=b['spec_id'],kind='configured_generation',
            branch_id=None,release_id=b['release_id'],release_sha256=b['release_sha256'],
            reservation_nano_usd=d['reservation_nano_usd'],provenance_sha256=digest(b),scope=dict(role=d['role']))

    def queued_claim(self,c,eid):
        self.prepared(c,eid);b,d,_,_=self._bound(c,eid)
        require(self._fence is not None,'Same genuine common fence required')
        identity=self._fence.claim_identity(c,b,d,fresh=True)
        return dict(binding=b,identity_sha256=digest(identity),expires_at=d['expires_at'])

    def claimed(self,c,eid,*,fresh):
        b,d,run,a=self._bound(c,eid)
        require(self._fence is not None,'Same genuine common fence required')
        identity=self._fence.claim_identity(c,b,d,fresh=fresh)
        require(a['worker_id']==WORKER and type(a['lease_expires_at']) in (int,float)
                and math.isfinite(a['lease_expires_at']) and a['lease_expires_at']<=d['expires_at'],
                'Original configured-generation worker/lease required')
        if fresh:
            self._admitted(c,b['release_id'],b['release_sha256'])
            require(run['status']==a['status']=='dispatching' and time.time()<a['lease_expires_at']
                and not a['settled'] and not run['needs_reconciliation'] and run['accepted_result_id'] is None
                and run['settled_spend_nano_usd'] is None and run['reservation_nano_usd']==d['reservation_nano_usd'],
                'Exact live configured-generation claim required')
        return dict(binding=b,identity_sha256=digest(identity),expires_at=d['expires_at'])

    def claim(self,eid,*,lease_seconds,expected_head,command_id):
        self._mounted();require_digest(expected_head);_identifier(command_id);_identifier(eid)
        require(type(lease_seconds) is int and 1<=lease_seconds<=360,'Finite configured deployment lease')
        payload=dict(execution_id=eid,lease_seconds=lease_seconds);executed=[]
        def action(c):
            require(_CALL.get()==(self,CLAIM,payload,command_id),'Exact generation claim call')
            original=self.queued_claim(c,eid);b=original['binding'];d=self._admitted(c,b['release_id'],b['release_sha256'])
            self._fence._client('retain_identity',fresh=True)
            if self.runtime._budget(c)['available_nano_usd']<0:raise BudgetExceeded('Original unresolved obligations exceed release')
            occupied=c.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')",(CONTROL_RESOURCE,)).fetchone()[0]
            if occupied:raise CapacityExceeded('Original control slot occupied including uncertainty')
            expiry=min(time.time()+lease_seconds,d['expires_at'])
            c.execute("UPDATE attempts SET status='dispatching',worker_id=?,lease_expires_at=? WHERE id=?",(WORKER,expiry,b['attempt_id']))
            c.execute("UPDATE executions SET status='dispatching' WHERE id=?",(eid,))
            executed.append(True)
            return dict(**b,status='dispatching',lease_expires_at=expiry,dispatch_authorized=True,command_replayed=False)
        with self._call(CLAIM,payload,command_id):
            result=self.runtime._mutate(CLAIM,payload,action,expected_head=expected_head,command_id=command_id)
        return result if executed else {**result,'dispatch_authorized':False,'command_replayed':True}

    def current(self,c,execution_id):
        from .fixed_role_target_fence_v2 import require_generation
        from .finite_stage_claim_v3 import require_historical
        b,d,run,a=self._bound(c,execution_id)
        require_historical(self.runtime,c,execution_id)
        current=require_generation(self.runtime,c,role=d['role'],target_sha256=b['target_sha256'],fresh=True)
        require(current['execution_id']==execution_id and current['attempt_id']==a['id']
                and run['status']==a['status']=='completed' and not run['needs_reconciliation']
                and run['accepted_result_id'] is not None,'Original current operational generation required')
        return current

    def record_operational(self,c,eid,*,status,receipt):
        """Invoke the original outcome action inside the enrolled outer writer.

        Only the common fence's known retention paths can call this method.
        No cost is inferred and no reservation is released, even on completion.
        """
        require(status in ('completed','uncertain') and self._fence is not None,'Closed generation outcome')
        self._closed();b,_,_,a=self._bound(c,eid)
        self._fence.require_outcome_writer(c,eid,status,receipt)
        view=_OutcomeRuntime(self.runtime,c)
        result=_OUTCOME(view,'attempt.outcome_recorded',a['id'],status,receipt=receipt,artifacts=(),
            actual_cost_nano_usd=None,expected_head=None,command_id=None)
        require(not result['anomaly'] and not result['duplicate'] and result['accepted']==(status=='completed'),
                'Original generation operational outcome required')
        return result


class _OutcomeRuntime(Runtime):
    """Only the captured original outcome SQL, on the real owner's connection."""
    def __init__(self,runtime,c):self._coordinator=runtime;self._connection=c
    def _mutate(self,kind,payload,action,**kwargs):return action(self._connection)
    def _row(self,c,table,identifier):return self._coordinator._row(c,table,identifier)
    def _artifact_refs(self,c,artifacts):return self._coordinator._artifact_refs(c,artifacts)
