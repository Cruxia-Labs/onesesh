"""Trusted-director language deployment intent and private owned-RPC custody.

One execution/attempt reserves both successful phases; A->B is not a failed-job
recovery. Phase facts are separate consumed records. No ACK, receipt absence,
expiry or caller assertion settles costs, grants a retry, or accepts science.
"""
from dataclasses import asdict
import hashlib
import json
import time

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from . import language_modal_deployment_v1 as definition

AUTHORITY = 'language.deployment.authority.v1:'
JOB = 'language.deployment.job.v1:'
TARGET = 'language.deployment.target.v1:'
PHASE = 'language.deployment.phase.v1:'
CONSUMED = 'language.deployment.consumed.v1:'
RECEIPT = 'language.deployment.receipt.v1:'
_SUBMIT, _CLAIM = Runtime.submit, Runtime.claim


def _encode(config):
    value = asdict(config)
    for key in ('enrollment_bytes','admission_bytes'):
        if value[key] is not None: value[key] = value[key].decode('ascii')
    return value


def _decode(value):
    value = dict(value)
    for key in ('enrollment_bytes','admission_bytes'):
        if value[key] is not None: value[key] = value[key].encode('ascii')
    return definition.LanguageDeploymentConfig(**value)


class _Transaction:
    """Run the unchanged Runtime submit/claim action inside this one writer."""
    def __init__(self, runtime, connection): self.runtime,self.connection = runtime,connection
    def __getattr__(self,name): return getattr(self.runtime,name)
    def _mutate(self,kind,payload,action,**kwargs):
        require(kind in ('execution.submitted','attempt.claimed'),'Closed Runtime action required')
        return action(self.connection)


class LanguageDeploymentJournalV1:
    def __init__(self, runtime, *, expected_sources):
        require(type(runtime) is Runtime and type(self) is LanguageDeploymentJournalV1,'Exact original Runtime/journal required')
        definition.check_sources(expected_sources)
        self.runtime,self.expected_sources = runtime,dict(expected_sources)

    def _closed(self):
        definition.check_sources(self.expected_sources)
        require(Runtime.submit is _SUBMIT and Runtime.claim is _CLAIM,'Original Runtime actions changed')

    def _private(self,c,sha):
        require_digest(sha)
        row = c.execute('SELECT * FROM artifacts WHERE sha256=?',(sha,)).fetchone()
        require(row is not None and row['purpose']==row['visibility']=='private_continuation'
                and 0 < row['size_bytes'] <= 2*1024**2,'Registered private director evidence required')
        raw = self.runtime.artifacts.read(sha)
        require(len(raw)==row['size_bytes'] and hashlib.sha256(raw).hexdigest()==sha,'Private evidence changed')
        return raw

    def _permission(self,c,sha,config,reservation,expires):
        value=json.loads(self._private(c,sha))
        require(value==dict(schema='language-deployment-permission/1',plan_sha256=definition.plan_sha256(config),
            reservation_nano_usd=reservation,expires_at=expires),'Exact phase/budget permission required')

    def _image(self,c,sha,config):
        from .language_publication_release import installed_release
        value=json.loads(self._private(c,sha))
        require(type(value) is dict and set(value)=={'schema','account_scope_sha256','image','modal_image_id',
            'publication_release_sha256','observation_sha256'} and value['schema']=='language-deployment-image-evidence/1'
            and value['account_scope_sha256']==config.account_scope_sha256 and value['image']==config.image
            and value['modal_image_id']==config.modal_image_id
            and value['publication_release_sha256']==digest(installed_release()),'Exact image/source evidence required')
        self._private(c,value['observation_sha256'])

    def install_bootstrap(self, authority_id, config, *, reservation_nano_usd, expires_at,
                          permission_sha256, image_qualification_sha256, expected_head, command_id):
        """Privileged installation, no HTTP route. External evidence is asserted
        provenance, not authenticated by its digest. No scientific permission.
        """
        self._closed(); definition.validate(config)
        require(type(authority_id) is str and definition.re.fullmatch(r'[A-Za-z0-9_-]{1,100}',authority_id)
                and config.phase=='A' and type(reservation_nano_usd) is int and 0 < reservation_nano_usd <= 10**15
                and type(expires_at) is int,'Explicit bounded bootstrap authority required')
        value=dict(schema='language-deployment-authority/1',config=_encode(config),plan_sha256=definition.plan_sha256(config),
            reservation_nano_usd=reservation_nano_usd,expires_at=expires_at,permission_sha256=permission_sha256,
            image_qualification_sha256=image_qualification_sha256,sources=self.expected_sources)
        def action(c):
            self._closed(); self._permission(c,permission_sha256,config,reservation_nano_usd,expires_at)
            self._image(c,image_qualification_sha256,config)
            require(time.time() < expires_at <= time.time()+3600 and self.runtime._meta(c,'authority') is not None,
                    'Current released deployment authority required')
            require(self.runtime._meta(c,AUTHORITY+authority_id) is None,'Immutable deployment authority')
            c.execute('INSERT INTO meta VALUES(?,?)',(AUTHORITY+authority_id,canonical_json(value).decode()))
            return dict(authority_id=authority_id,authority_sha256=digest(value),dispatch_authorized=False)
        return self.runtime._mutate('language.deployment.authority_installed',dict(authority_id=authority_id,authority_sha256=digest(value)),
            action,expected_head=expected_head,command_id=command_id)

    def _authority(self,c,key,sha,*,active=True):
        self._closed(); require_digest(sha)
        value=self.runtime._meta(c,AUTHORITY+key)
        require(value is not None and digest(value)==sha and value['sources']==self.expected_sources,'Original authority changed')
        if active: require(time.time()<value['expires_at'],'Deployment authority expired')
        return value

    def prepare(self, authority_id, *, authority_sha256, expected_head, command_id):
        def action(c):
            value=self._authority(c,authority_id,authority_sha256)
            config=_decode(value['config']); definition.validate(config)
            target=digest(dict(account=config.account_scope_sha256,environment=config.environment_name,app=config.app_name))
            require(self.runtime._meta(c,TARGET+target) is None and c.execute(
                "SELECT 1 FROM meta WHERE key LIKE ? AND json_extract(value,'$.target_sha256')=?",(JOB+'%',target)).fetchone() is None,
                'Deployment target already owns an execution; no reenrollment')
            spec=dict(kind='language-modal-deployment/v1',bootstrap_plan_sha256=value['plan_sha256'],source_sha256=self.expected_sources)
            job=_SUBMIT(_Transaction(self.runtime,c),spec,resource='cpu',reservation_nano_usd=value['reservation_nano_usd'])
            require(not job['deduplicated'],'Original execution cannot be rebound')
            bound=dict(execution_id=job['execution_id'],attempt_id=job['attempt_id'],spec_id=job['spec_id'],
                authority_id=authority_id,authority_sha256=authority_sha256,target_sha256=target)
            phase=dict(config=value['config'],plan_sha256=value['plan_sha256'],expires_at=value['expires_at'],
                permission_sha256=value['permission_sha256'],qualification_sha256=value['image_qualification_sha256'])
            for key,data in ((JOB+job['execution_id'],bound),(TARGET+target,job['execution_id']),(PHASE+job['execution_id']+':A',phase)):
                c.execute('INSERT INTO meta VALUES(?,?)',(key,canonical_json(data).decode()))
            return {**job,'dispatch_authorized':False}
        return self.runtime._mutate('language.deployment.prepared',dict(authority_id=authority_id,authority_sha256=authority_sha256),
            action,expected_head=expected_head,command_id=command_id)

    def _job(self,c,execution_id,*,active=True):
        bound=self.runtime._meta(c,JOB+execution_id)
        require(bound is not None and bound['execution_id']==execution_id,'Prepared deployment required')
        authority=self._authority(c,bound['authority_id'],bound['authority_sha256'],active=active)
        run=self.runtime._row(c,'executions',execution_id); attempt=self.runtime._row(c,'attempts',bound['attempt_id'])
        attempts=c.execute('SELECT id FROM attempts WHERE execution_id=?',(execution_id,)).fetchall()
        require(len(attempts)==1 and attempts[0][0]==attempt['id'] and attempt['execution_id']==execution_id
            and run['spec_id']==bound['spec_id'] and run['resource']=='cpu' and run['investigator_id'] is None
            and run['original_reservation_nano_usd']==attempt['reservation_nano_usd']==authority['reservation_nano_usd']
            and self.runtime._meta(c,TARGET+bound['target_sha256'])==execution_id,'Original deployment custody changed')
        spec=json.loads(c.execute('SELECT body FROM specifications WHERE id=?',(run['spec_id'],)).fetchone()[0])
        require(spec==dict(kind='language-modal-deployment/v1',bootstrap_plan_sha256=authority['plan_sha256'],source_sha256=self.expected_sources),
                'Original deployment specification changed')
        return bound,authority,run,attempt

    def _phase(self,c,execution_id,phase,authority):
        value=self.runtime._meta(c,PHASE+execution_id+':'+phase)
        require(value is not None and set(value)=={'config','plan_sha256','expires_at','permission_sha256','qualification_sha256'}
                and definition.plan_sha256(_decode(value['config']))==value['plan_sha256'],'Exact immutable phase required')
        if phase=='A':
            require(value==dict(config=authority['config'],plan_sha256=authority['plan_sha256'],expires_at=authority['expires_at'],
                permission_sha256=authority['permission_sha256'],qualification_sha256=authority['image_qualification_sha256']),
                'Bootstrap phase differs from authority')
        else:
            rows=c.execute("SELECT payload FROM events WHERE kind='language.deployment.armed_installed' AND json_extract(payload,'$.execution_id')=?",(execution_id,)).fetchall()
            require(len(rows)==1 and json.loads(rows[0][0])['result']['phase_sha256']==digest(value),'Armed phase audit anchor missing or changed')
        return value

    def _receipt(self,c,execution_id,phase):
        value=self.runtime._meta(c,RECEIPT+execution_id+':'+phase)
        require(value is not None and set(value)=={'manifest_sha256','complete','result'},'Owned receipt pointer required')
        body=json.loads(self._private(c,value['manifest_sha256']))
        intent=self.runtime._meta(c,CONSUMED+execution_id+':'+phase)
        require(intent is not None and body['intent']==intent and body['complete']==value['complete']
            and body['result']==value['result'] and body['authenticated_client_custody'] is True
            and body['schema']=='language-owned-deployment-receipts/1','Owned receipt/intent differs')
        return value

    def _actual_admission(self,c,config):
        from . import language_modal_contract_v1 as contract
        from .language_claim_guard import current_claim
        from .language_send_journal import SEND
        enrollment=definition.validate(config)
        original=contract._bound(self.runtime,c,enrollment)
        require(canonical_json(original)==config.admission_bytes and original['grant'] is None
                and self.runtime._meta(c,SEND+enrollment['binding_id']) is None,'Original unconsumed scientific admission required')
        current_claim(self.runtime,c,request=original['request'],release=original['release'],command=original['command'],expires_at=original['expires_at'])

    def install_armed(self, execution_id, config, *, permission_sha256, phase_a_qualification_sha256,
                      expires_at, expected_head, command_id):
        """Director-only continuation of known A, not retry or result acceptance.
        Qualification must externally verify account, image and registered IDs;
        the retained actual SDK result independently supplies the ID join here.
        """
        self._closed(); definition.validate(config); require(config.phase=='B','Armed phase required')
        def action(c):
            bound,authority,run,attempt=self._job(c,execution_id)
            prior=self._receipt(c,execution_id,'A')
            require(prior is not None and prior['complete'] and prior['result'] is not None
                    and run['status']==attempt['status']=='running','Actual complete phase A custody required')
            self._permission(c,permission_sha256,config,authority['reservation_nano_usd'],expires_at)
            qualification=json.loads(self._private(c,phase_a_qualification_sha256))
            require(type(qualification) is dict and set(qualification)=={'schema','execution_id','manifest_sha256',
                'app_id','function_id','definition_id','observation_sha256'}
                and qualification['schema']=='language-deployment-phase-a-evidence/1'
                and qualification['execution_id']==execution_id and qualification['manifest_sha256']==prior['manifest_sha256']
                and all(qualification[k]==prior['result'][k] for k in ('app_id','function_id','definition_id')),
                'Exact original phase A qualification required')
            self._private(c,qualification['observation_sha256'])
            first=_decode(authority['config']); observed=prior['result']
            require(all(getattr(first,k)==getattr(config,k) for k in ('role','app_name','other_role_app_name','environment_name',
                'modal_image_id','image','account_scope_sha256','cpu','memory_mib','timeout_seconds','gpu'))
                and observed['app_id']==config.expected_app_id and observed['function_id']==config.expected_function_id,
                'Armed phase differs from bootstrap identity')
            require(type(expires_at) is int and time.time()<expires_at<=authority['expires_at']
                    and expires_at<=attempt['lease_expires_at'],'Continuation authority expired')
            self._actual_admission(c,config)
            key=PHASE+execution_id+':B'; require(self.runtime._meta(c,key) is None,'Immutable armed phase')
            require(time.time()<expires_at<=min(authority['expires_at'],attempt['lease_expires_at'],
                    json.loads(config.admission_bytes)['expires_at']),
                    'Continuation expired during validation')
            phase=dict(config=_encode(config),plan_sha256=definition.plan_sha256(config),expires_at=expires_at,
                permission_sha256=permission_sha256,qualification_sha256=phase_a_qualification_sha256)
            c.execute('INSERT INTO meta VALUES(?,?)',(key,canonical_json(phase).decode()))
            return dict(execution_id=execution_id,phase='B',plan_sha256=phase['plan_sha256'],phase_sha256=digest(phase),dispatch_authorized=False)
        return self.runtime._mutate('language.deployment.armed_installed',dict(execution_id=execution_id,plan_sha256=definition.plan_sha256(config)),
            action,expected_head=expected_head,command_id=command_id)

    def _consume(self,execution_id,phase,*,expected_head):
        require(phase in ('A','B'),'Closed deployment phase')
        def action(c):
            bound,authority,run,attempt=self._job(c,execution_id)
            key=execution_id+':'+phase; material=self._phase(c,execution_id,phase,authority)
            require(material is not None and time.time()<material['expires_at'] and not self.runtime._meta(c,'paused')
                and self.runtime._meta(c,'authority') is not None and self.runtime._budget(c)['available_nano_usd']>=0,
                'Current phase authority required')
            require(self.runtime._meta(c,CONSUMED+key) is None and c.execute("SELECT 1 FROM events WHERE kind='language.deployment.consumed' AND json_extract(payload,'$.phase_key')=?",(key,)).fetchone() is None,
                'Phase already consumed; absence never permits retry')
            require(run['reservation_nano_usd']==authority['reservation_nano_usd'] and run['settled_spend_nano_usd'] is None
                and not run['needs_reconciliation'] and run['accepted_result_id'] is None and not attempt['settled'],'Original deployment hold required')
            config=_decode(material['config']); definition.validate(config)
            self._permission(c,material['permission_sha256'],config,authority['reservation_nano_usd'],material['expires_at'])
            self._private(c,material['qualification_sha256'])
            if phase=='A':
                require(run['status']==attempt['status']=='queued','Original queued bootstrap required')
                _CLAIM(_Transaction(self.runtime,c),execution_id,'language-deployment-v1',lease_seconds=3600)
            else:
                require(run['status']==attempt['status']=='running' and time.time()<attempt['lease_expires_at'],'Original running continuation required')
                self._actual_admission(c,config)
                prior=self._receipt(c,execution_id,'A')
                require(prior is not None and prior['complete'] and prior['result'] is not None,'Actual phase A required')
            deadlines=[material['expires_at'],authority['expires_at']]
            if phase=='B': deadlines.extend((attempt['lease_expires_at'],json.loads(config.admission_bytes)['expires_at']))
            require(time.time()<min(deadlines),
                    'Phase expired during validation; no consumption')
            value=dict(execution_id=execution_id,attempt_id=attempt['id'],phase=phase,plan_sha256=material['plan_sha256'],
                phase_sha256=digest(material),authority_sha256=bound['authority_sha256'],sources=self.expected_sources)
            c.execute('INSERT INTO meta VALUES(?,?)',(CONSUMED+key,canonical_json(value).decode()))
            return value
        result=self.runtime._mutate('language.deployment.consumed',dict(phase_key=execution_id+':'+phase),action,expected_head=expected_head)
        result.pop('head',None)
        with self.runtime._read() as c: material=self.runtime._meta(c,PHASE+execution_id+':'+phase)
        require(digest(material)==result['phase_sha256'],'Consumed phase changed')
        return result,_decode(material['config'])

    def _retain_owned(self,intent,transport,result):
        # Private method called only by the exact owned facade after SDK exit.
        from .language_modal_deployment_transport_v1 import LanguageDeploymentTransport
        from .modal_deployment_transport import MAX_CAPTURE_BYTES
        require(type(transport) is LanguageDeploymentTransport,'Exact actual transport required')
        rows=[]; total=0
        for r in transport.receipts:
            row=asdict(r)
            for name in ('request_bytes','response_bytes'):
                raw=row.pop(name); row[name+'_sha256']=None
                if raw is not None:
                    total+=len(raw); require(total<=MAX_CAPTURE_BYTES,'Bounded private receipts required')
                    row[name+'_sha256']=self.runtime.register_artifact(raw,purpose='private_continuation')['artifact']['sha256']
            rows.append(row)
        complete=bool(result is not None and not transport.unknown and rows and all(r.state=='response_received' for r in transport.receipts))
        body=dict(schema='language-owned-deployment-receipts/1',intent=intent,receipts=rows,
            result=asdict(result) if result else None,complete=complete,authenticated_client_custody=True,
            provider_context_attested=False,exact_pre_rpc_durable_receipts=False)
        raw=canonical_json(body); require(len(raw)<=2*1024**2,'Bounded manifest required')
        ref=self.runtime.register_artifact(raw,purpose='private_continuation')['artifact']
        key=intent['execution_id']+':'+intent['phase']
        pointer=dict(manifest_sha256=ref['sha256'],complete=complete,result=body['result'])
        def action(c):
            self._closed(); require(self.runtime._meta(c,CONSUMED+key)==intent,'Original consumption changed')
            require(self.runtime._meta(c,RECEIPT+key) is None,'Owned receipt already retained')
            self._private(c,ref['sha256'])
            c.execute('INSERT INTO meta VALUES(?,?)',(RECEIPT+key,canonical_json(pointer).decode()))
            return dict(manifest_sha256=ref['sha256'],complete=complete,accepted=False,reservation_released=False)
        self.runtime._mutate('language.deployment.owned_receipts_retained',dict(phase_key=key,manifest_sha256=ref['sha256']),action)
        self.runtime.record_outcome(intent['attempt_id'],'running' if complete else 'uncertain',
            receipt=dict(kind='language-deployment-phase/v1',phase=intent['phase'],manifest_sha256=ref['sha256'],pending_verification=True),
            artifacts=[ref],actual_cost_nano_usd=None,command_id='language-deployment-outcome:'+key)
        return pointer

    def status(self,execution_id):
        """Read-only historical facts; expiry does not erase held custody."""
        with self.runtime._read() as c:
            bound,_,run,attempt=self._job(c,execution_id,active=False)
            phases={p:dict(prepared=self.runtime._meta(c,PHASE+execution_id+':'+p) is not None,
                consumed=self.runtime._meta(c,CONSUMED+execution_id+':'+p) is not None,
                receipt=self.runtime._meta(c,RECEIPT+execution_id+':'+p)) for p in ('A','B')}
            return dict(execution_id=execution_id,attempt_id=attempt['id'],status=run['status'],phases=phases,
                reservation_nano_usd=run['reservation_nano_usd'],pending_verification=True,
                dispatch_authorized=False,retry_authorized=False,reservation_released=False,scientific_result_accepted=False)
