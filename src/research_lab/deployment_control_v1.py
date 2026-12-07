"""Phase-A-only canonical control preparation/claim; never sends an SDK call.

Requires explicit guard policy and per-release capability. This is a new writer
protocol, not the unchanged original deployment claim. Recovery is unsupported.
"""
import json
import math
import re
from pathlib import Path
import time

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime, BudgetExceeded, CapacityExceeded, _id
from .deployment_capacity_v1 import installed_policy, CONTROL_RESOURCE, DEPLOYMENT_KIND, FIELDS
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects
from .modal_deployment_effects import _identifier
from .source_phase import source_map

CAPABILITY = 'deployment.control.capability.v1:'
BINDING = 'deployment.control.execution.v1:'
WORKER = 'deployment-control-v1'


def deployment_identity(spec):
    # Original _release validates genuine new specs. Retained old specs are
    # conservatively classified, never adopted or treated as source authority.
    require(type(spec) is dict and set(spec) == FIELDS and type(spec['schema_version']) is int
            and spec['schema_version'] == 1 and spec['kind'] == DEPLOYMENT_KIND
            and spec['phase'] in ('A', 'B'), 'Exact original deployment spec required')
    require_digest(spec['account_scope_sha256'])
    require(type(spec['oci_image']) is str and type(spec['config']) is dict
            and type(spec['source_sha256']) is dict, 'Original deployment identity types required')
    require(len(spec['oci_image'])<=512 and re.fullmatch(r'[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}',spec['oci_image']) is not None,'Exact original OCI identity required')
    require(bool(spec['source_sha256']),'Source identity required')
    for name,sha in spec['source_sha256'].items():
        require(type(name) is str and bool(name),'Source name required');require_digest(sha)
    for name in ('app_name', 'environment_name'):
        v=spec['config'].get(name)
        require(type(v) is str and bool(v.strip()) and len(v.encode()) <= 256, 'Bounded deployment target required')
    return dict(semantic_sha256=digest({k:v for k,v in spec.items() if k != 'source_sha256'}),
        target_sha256=digest(dict(account_scope_sha256=spec['account_scope_sha256'],
            app_name=spec['config']['app_name'], environment_name=spec['config']['environment_name'])))


class DeploymentControl:
    __slots__=('effects','runtime')
    def __init_subclass__(cls, **kwargs): raise TypeError('Closed control implementation')
    def __setattr__(self, name, value): raise AttributeError('Immutable control binding')
    def __init__(self, effects):
        require(type(effects) is InstalledModalDeploymentEffects and type(effects.runtime) is Runtime,
                'Exact installed deployment effects required')
        object.__setattr__(self,'effects',effects);object.__setattr__(self,'runtime',effects.runtime)

    def _sources(self):
        self.effects._closed()
        return dict(control=source_map(Path(__file__).parent,('deployment_control_v1.py','deployment_capacity_v1.py')),
                    effects=self.effects.source_fingerprints())

    def _release(self,c,release_id,sha):
        require(type(release_id) is str and 0<len(release_id)<=128, 'Bounded release identity required')
        require(installed_policy(self.runtime,c) is not None, 'Explicit control policy required')
        release,_=self.effects._release(c,release_id,sha)
        require(release['declaration']['phase']=='A', 'Control primitive supports phase A only')
        return release

    def _capability(self,c,release_id,sha):
        release=self._release(c,release_id,sha)
        return dict(schema='deployment-control-capability/1',release_id=release_id,release_sha256=sha,
                    policy_sha256=digest(installed_policy(self.runtime,c)),source_sha256=self._sources(),
                    control_admission_implemented=True,permitted_phase='A',sdk_send_implemented=False),release

    @staticmethod
    def _command(head,command):
        require_digest(head)
        require(type(command) is str and 0<len(command.strip())<=256,'Bounded explicit command required')

    def install_capability(self,release_id,*,release_sha256,expected_head,command_id):
        self._command(expected_head,command_id)
        def action(c):
            cap,_=self._capability(c,release_id,release_sha256)
            require(self.runtime._meta(c,CAPABILITY+release_id) is None,'Capability already installed')
            c.execute('INSERT INTO meta VALUES(?,?)',(CAPABILITY+release_id,canonical_json(cap).decode()))
            return dict(capability_sha256=digest(cap),dispatch_authorized=False)
        return self.runtime._mutate('deployment.control.capability_installed.v1',dict(release_id=release_id,release_sha256=release_sha256),action,expected_head=expected_head,command_id=command_id)

    def _admitted(self,c,release_id,sha):
        cap,release=self._capability(c,release_id,sha)
        require(canonical_json(self.runtime._meta(c,CAPABILITY+release_id))==canonical_json(cap),'Exact installed control capability required')
        require(not self.runtime._meta(c,'paused'),'Paused coordinator cannot prepare or claim control work')
        require(self.runtime._meta(c,'authority') is not None,'Released authority required')
        return cap,release

    def _others(self,c):
        rows=c.execute('SELECT e.*,s.body FROM executions e JOIN specifications s ON s.id=e.spec_id ORDER BY e.id LIMIT 4097').fetchall()
        require(len(rows)<=4096,'Control history bound exceeded; no partial scan')
        for row in rows:
            spec=json.loads(row['body'])
            if spec.get('kind')==DEPLOYMENT_KIND:
                require(row['spec_id']=='spec_'+digest(spec),'Retained deployment specification identity changed')
                yield row,deployment_identity(spec)

    def _target_free(self,c,identity,exclude=None):
        for row,other in self._others(c):
            if row['id']==exclude:continue
            require(not(other['target_sha256']==identity['target_sha256'] and
                (row['status'] in ('queued','dispatching','running','uncertain') or row['needs_reconciliation'])),
                'Deployment target has outstanding work')

    def prepare(self,release_id,*,release_sha256,expected_head,command_id):
        self._command(expected_head,command_id)
        def action(c):
            cap,release=self._admitted(c,release_id,release_sha256)
            d=release['declaration'];spec=self.effects._spec(d);identity=deployment_identity(spec)
            for row,other in self._others(c):
                if other['semantic_sha256']==identity['semantic_sha256']:
                    return dict(execution_id=row['id'],spec_id=row['spec_id'],status=row['status'],deduplicated=True,dispatch_authorized=False)
            self._target_free(c,identity)
            amount=d['reservation_nano_usd']
            if self.runtime._budget(c)['available_nano_usd']<amount:raise BudgetExceeded('Control reservation exceeds authority')
            execution,attempt,now=_id('exec'),_id('attempt'),time.time();sid='spec_'+digest(spec)
            c.execute('INSERT OR IGNORE INTO specifications VALUES(?,?)',(sid,canonical_json(spec).decode()))
            c.execute("INSERT INTO executions(id,spec_id,resource,status,reservation_nano_usd,original_reservation_nano_usd,created_at) VALUES(?,?,?,'queued',?,?,?)",(execution,sid,CONTROL_RESOURCE,amount,amount,now))
            c.execute("INSERT INTO attempts(id,execution_id,ordinal,status,created_at,reservation_nano_usd) VALUES(?,?,1,'queued',?,?)",(attempt,execution,now,amount))
            binding=dict(execution_id=execution,attempt_id=attempt,spec_id=sid,release_id=release_id,release_sha256=release_sha256,capability_sha256=digest(cap),**identity)
            c.execute('INSERT INTO meta VALUES(?,?)',(BINDING+execution,canonical_json(binding).decode()))
            return dict(**binding,status='queued',deduplicated=False,dispatch_authorized=False)
        return self.runtime._mutate('deployment.control.prepared.v1',dict(release_id=release_id,release_sha256=release_sha256),action,expected_head=expected_head,command_id=command_id)

    def claim(self,execution_id,*,lease_seconds=60,expected_head,command_id):
        self._command(expected_head,command_id)
        _identifier(execution_id)
        require(type(lease_seconds) in (int,float) and math.isfinite(lease_seconds) and 0<lease_seconds<=86400,'Finite control lease required')
        executed=False
        def action(c):
            nonlocal executed
            b=self.runtime._meta(c,BINDING+execution_id);require(type(b) is dict,'Original control preparation required')
            cap,release=self._admitted(c,b['release_id'],b['release_sha256'])
            d=release['declaration'];spec=self.effects._spec(d);identity=deployment_identity(spec)
            run=self.runtime._row(c,'executions',execution_id)
            require(run['replication_of'] is None,'Control replication unsupported')
            attempts=c.execute('SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 2',(execution_id,)).fetchall()
            require(len(attempts)==1,'Control recovery unsupported');a=attempts[0];amount=d['reservation_nano_usd']
            require(canonical_json(b)==canonical_json(dict(execution_id=execution_id,attempt_id=a['id'],spec_id='spec_'+digest(spec),release_id=b['release_id'],release_sha256=b['release_sha256'],capability_sha256=digest(cap),**identity)),'Control binding changed')
            require(run['spec_id']==b['spec_id'] and run['resource']==CONTROL_RESOURCE and run['investigator_id'] is None and run['status']==a['status']=='queued' and a['ordinal']==1 and not a['settled'] and run['settled_spend_nano_usd'] is None and not run['needs_reconciliation'] and run['accepted_result_id'] is None and run['reservation_nano_usd']==run['original_reservation_nano_usd']==a['reservation_nano_usd']==amount,'Untouched control first attempt required')
            body=c.execute('SELECT body FROM specifications WHERE id=?',(b['spec_id'],)).fetchone()
            require(body is not None and body[0]==canonical_json(spec).decode() and c.execute('SELECT 1 FROM outcomes WHERE attempt_id=?',(a['id'],)).fetchone() is None,'Original control specification/outcomes changed')
            self._target_free(c,identity,execution_id)
            if self.runtime._budget(c)['available_nano_usd']<0:raise BudgetExceeded('Unresolved obligations exceed authority')
            count=c.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')",(CONTROL_RESOURCE,)).fetchone()[0]
            if count>=1:raise CapacityExceeded('Control slot occupied including uncertain work')
            now=time.time()
            require(now<d['expires_at'],'Control release expired before claim commit')
            expiry=min(now+lease_seconds,d['expires_at'])
            c.execute("UPDATE attempts SET status='dispatching',worker_id=?,lease_expires_at=? WHERE id=?",(WORKER,expiry,a['id']))
            c.execute("UPDATE executions SET status='dispatching' WHERE id=?",(execution_id,))
            executed=True
            return dict(**b,status='dispatching',lease_expires_at=expiry,dispatch_authorized=True,command_replayed=False)
        result=self.runtime._mutate('deployment.control.claimed.v1',dict(execution_id=execution_id,lease_seconds=lease_seconds),action,expected_head=expected_head,command_id=command_id)
        if not executed:result={**result,'dispatch_authorized':False,'command_replayed':True}
        return result
