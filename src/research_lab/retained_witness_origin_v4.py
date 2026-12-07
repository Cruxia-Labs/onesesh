"""Prospective coordinator-local curation of retained technical observations.

Version4 selects one exact combined stage-v4/ownership-v2/fence-v2 recipe,
safe package-relative stage sources and a finite192-source map ceiling.
V1/V2/V3 origin records require explicit successor migration, never adoption.

No reader, constructor, locator, actor label or registered artifact is authority.
The fixed administrator entrypoint and source-qualified Runtime writer hook must
both enroll an observation. This module never executes recovered source, opens
a client, issues an RPC, settles a hold or grants target reuse. The explicit
trust basis is administrator curation, NOT independent source authentication.
"""
from __future__ import annotations

import ast
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import inspect
import json
import math
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import sys
import threading

from .contracts import ContractError, canonical_json, digest
from .runtime import Runtime
from .source_phase import SourcePhase, source_hash, source_map
from . import retained_witness_history_v3 as history

SCHEMA = 'retained-witness-origin-input/4'
POLICY_SCHEMA = 'retained-witness-origin-policy/4'
TRUST = 'coordinator-local-administrator-curation/1'
PREFIX = 'retained.witness.origin.v4:'
POLICY, OBSERVATION = PREFIX+'policy', PREFIX+'observation:'
INSTALL, CURATE = 'retained.witness.origin.installed.v4', 'retained.witness.origin.curated.v4'
HISTORY_SHA = '5e25a5c526afe79f5a597d546b839fbcf18e2899b5afcfe616e6d8c42967ad8f'
ROLES = ('operator_source','launcher_source','loop_source','launch_call','launch_handle','poll_call','terminal','provenance')
MAX_INPUT, MAX_RECORD, MAX_SOURCES, MAX_OBSERVATIONS = 16384, 65536, 192, 16
ENTRYPOINT = Path(__file__).resolve().parents[2] / 'deploy/admin_retained_witness_origin_v4.py'
FALSE = dict(source_execution_authenticated=False, import_provenance_authenticated=False,
    workspace_authenticated=False, configured_generation_authenticated=False,
    provider_wide_quiescence_authenticated=False, historical_classifier_authenticated=False,
    target_reusable=False, dispatch_authorized=False, retry_authorized=False,
    scientific_result_accepted=False, billing_closed=False, reservation_released=False)
_ADMIN = ContextVar('retained_witness_origin_admin_v4', default=None)
_WRITER = ContextVar('retained_witness_origin_writer_v4', default=None)
# Only original adapters that actually call the base Runtime writer with self
# are supported. Atomic/delegating views never reach that writer as self. This
# finite source grammar is not an invitation to register arbitrary subclasses.
ADAPTERS = {
    'cloud_effects': ('_ClaimRuntime',),
    'docker_registry_transfer_effects': ('_Claim','_Accept'),
    'docker_registry_transfer_effects_v2': ('_Claim','_Accept'),
    'ecr_effects': ('_Claim',),
    'investigation_modes_v1': ('GatedRuntime',),
    'intervention_director': ('_PreparationRuntime',),
    'intervention_execution': ('_ClaimRuntime',),
    'modal_image_effects': ('_ClaimRuntime',),
    'modal_image_recovery_effects_v1': ('_Claim',),
    'provider_recovery': ('_PublicationRuntime',),
    'recovery_service': ('_OwnershipRuntime','_ServiceRebindRuntime'),
    'remote_service': ('_WriterGuard','_RemoteOwnershipRuntime','_RemoteRebindRuntime'),
}
ADAPTER_PINS = {
    'cloud_effects':'1898b0503eeeac749a9704003276fedf60833ff8902b3b4f4ef5cd57449ea147',
    'docker_registry_transfer_effects':'4e7b07c75adb2fb4530a994895c0d66c74394efc5669a90222f653120ecdc06b',
    'docker_registry_transfer_effects_v2':'9a893853dc963f4d4c066f10afe00c4e43cf824aade4aed266f5dd9623a427fa',
    'ecr_effects':'3b20b42fc8b634320754737322ee78251a05f5f2cc5131dee133ddcbb5f65f79',
    'investigation_modes_v1':'9748bbb5c0a6fea65c1920a8a3b51ebd415cacd8fa1aa29e6964684f0705fde5',
    'intervention_director':'636acb131ccdf99fab1f10ede6647a3bb8ba70be0e938a718a8a9c999f3d1686',
    'intervention_execution':'dbee367d94b35b6ba691c494cf79cbc7af15d58c6c5055d2c410c9774cc78722',
    'modal_image_effects':'1e75e5735b010513eddde91ba220fbbda3ea966a310e6a15ab323d591af0c499',
    'modal_image_recovery_effects_v1':'a8456d2704a1a2311ea8a35f59e36d3aa16500cd9747daed66f143ee2bd76a43',
    'provider_recovery':'15ff362a3762c720468b382ad58b4dead95e80b3fdecbb98abf17a3aa95a44df',
    'recovery_service':'ae54b190a1c9b2028c3507aaaef7d51eef4e98f966ede45820105747c5b64821',
    'remote_service':'e8ab54932a594983c5318f8255b51199a82b165b7f0eec042c154d283222085c',
}


class OriginRefusal(ContractError):
    def __init__(self, code='origin_unqualified'):
        super().__init__('Retained technical origin refused; no authority or retry granted')
        self.code = code


def _need(value, code='origin_unqualified'):
    if not value: raise OriginRefusal(code)


def _safe(fn):
    def call(*args, **kwargs):
        code='origin_unqualified'
        try:return fn(*args, **kwargs)
        except OriginRefusal as exc:code=exc.code
        except Exception:pass
        raise OriginRefusal(code) from None
    return call


def _same(a,b):return canonical_json(a)==canonical_json(b)
def _fields(value,names):_need(type(value) is dict and set(value)==set(names),'closed_shape')
def _hash(value):history._hash(value)
def _id(value):history._id(value)


def _json(raw,maximum=MAX_RECORD,*,canonical=False):
    _need(type(raw) is bytes and 0<len(raw)<=maximum,'input_bound')
    def pairs(items):
        result={}
        for k,v in items:
            _need(k not in result,'duplicate_json_key');result[k]=v
        return result
    value=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    if canonical:_need(canonical_json(value)==raw,'canonical_input')
    return value


def _constants(raw):
    _need(type(raw) is bytes and len(raw)<=MAX_RECORD,'source_bound')
    tree=ast.parse(raw);result={}
    for node in tree.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and isinstance(node.value,ast.Constant):
            _need(node.targets[0].id not in result,'duplicate_source_constant')
            result[node.targets[0].id]=node.value.value
    return result


def _launch(raw):
    body=_json(raw)
    _fields(body,('schema','source_call_id','source_archive_line','cmd','workdir',
        'private_credential_bodies_included','approval_prompt_included','command_executed_now'))
    _need(body['schema']=='historical-launch-technical-command/1' and body['workdir']=='/private/tmp'
        and all(body[k] is False for k in ('private_credential_bodies_included','approval_prompt_included','command_executed_now')),'launch_record')
    _id(body['source_call_id']);_need(type(body['source_archive_line']) is int and body['source_archive_line']>0,'source_line')
    tokens=shlex.split(body['cmd'],posix=True)
    _need(len(tokens)==14 and tokens[:2]==['env','-i'] and tokens[-3:-1]==['-B','-c'],'launch_shell_grammar')
    env={}
    for item in tokens[2:-4]:
        name,sep,value=item.partition('=');_need(sep and name not in env,'launch_environment');env[name]=value
    _need(set(env)=={'PATH','MODAL_CONFIG_PATH','MODAL_IMAGE_BUILDER_VERSION','AWS_CONFIG_FILE',
        'AWS_SHARED_CREDENTIALS_FILE','AWS_EC2_METADATA_DISABLED','PYTHONDONTWRITEBYTECODE','PYTHONPATH'},'launch_environment')
    _need(_same({k:env[k] for k in env if k!='PYTHONPATH'},dict(PATH='/usr/bin:/bin',MODAL_CONFIG_PATH='/dev/null',
        MODAL_IMAGE_BUILDER_VERSION='2025.06',AWS_CONFIG_FILE='/dev/null',AWS_SHARED_CREDENTIALS_FILE='/dev/null',
        AWS_EC2_METADATA_DISABLED='true',PYTHONDONTWRITEBYTECODE='1')),'launch_environment')
    paths=env['PYTHONPATH'].split(':')
    _need(len(paths)==3 and paths[0]=='/private/tmp' and paths[1].endswith('/research-lab/src')
        and re.fullmatch(r'/private/tmp/research-lab-aws-sdk-qualification\.[A-Za-z0-9]+/venv/lib/python3\.12/site-packages',paths[2])
        and tokens[-4]=='/opt/anaconda3/bin/python3.12','launch_interpreter')
    tree=ast.parse(tokens[-1]);calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)
        and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name)
        and n.func.value.id=='w' and n.func.attr=='live_once']
    _need(len(calls)==1 and not calls[0].args,'launch_selector')
    selected={}
    for k in calls[0].keywords:
        _need(k.arg in ('release_sha256','wrapper_sha256','expected_head') and k.arg not in selected
            and isinstance(k.value,ast.Constant),'launch_selector')
        _hash(k.value.value);selected[k.arg]=k.value.value
    _need(len(selected)==3,'launch_selector')
    expected="import asyncio,json; import launch_modal_witness_recovery_134 as w\ntry:\n r=asyncio.run(w.live_once("+','.join(k+'='+repr(selected[k]) for k in ('release_sha256','wrapper_sha256','expected_head'))+")); print(json.dumps(r),flush=True)\nexcept BaseException as e:\n print(json.dumps({'stopped':type(e).__name__,'automatic_retry':False}),flush=True); raise SystemExit(1) from None"
    _need(ast.dump(tree)==ast.dump(ast.parse(expected)),'launch_statement_grammar')
    return body,selected


def _poll(raw):
    body=_json(raw)
    _fields(body,('schema','source_call_id','source_archive_line','raw_line_sha256','technical_source',
        'private_credential_bodies_included','approval_prompt_included','command_executed_now'))
    _need(body['schema']=='historical-observation-technical-command/1'
        and all(body[k] is False for k in ('private_credential_bodies_included','approval_prompt_included','command_executed_now')),'poll_record')
    _id(body['source_call_id']);_hash(body['raw_line_sha256'])
    _need(type(body['source_archive_line']) is int and body['source_archive_line']>0,'source_line')
    # This is a closed grammar for the original technical JS call, not eval or
    # an arbitrary JavaScript parser. Property order/quoting variations are not
    # silently accepted; a new recording grammar needs a new source release.
    match=re.fullmatch(r'text\(await tools\.write_stdin\(\{session_id:([1-9][0-9]{0,9}),chars:"","yield_time_ms":1000,"max_output_tokens":1500\}\)\);\n',body['technical_source'])
    _need(match is not None,'poll_statement_grammar')
    return body,int(match.group(1))


def _technical(blobs,binding):
    sources={k:blobs[k] for k in ('operator_source','launcher_source','loop_source')}
    for k,expected in zip(sources,(history.accepted.OPERATOR_SHA256,history.accepted.LAUNCHER_SHA256,history.accepted.LOOP_SHA256)):
        _need(history._sha(sources[k])==expected,'legacy_source_pin')
    constants=_constants(blobs['launcher_source']);operator=_constants(blobs['operator_source'])
    launch,selected=_launch(blobs['launch_call']);poll,session=_poll(blobs['poll_call'])
    handle=_json(blobs['launch_handle']);terminal=_json(blobs['terminal'])
    _fields(handle,('chunk_id','wall_time_seconds','session_id','original_token_count','output'))
    _fields(terminal,('chunk_id','wall_time_seconds','exit_code','original_token_count','output'))
    for row in (handle,terminal):
        _id(row['chunk_id'])
        _need(type(row['wall_time_seconds']) in (int,float) and math.isfinite(row['wall_time_seconds']) and row['wall_time_seconds']>=0
            and type(row['original_token_count']) is int and row['original_token_count']>=0,'terminal_measurement')
    _need(type(handle['session_id']) is int and handle['session_id']==session and handle['output']==''
        and handle['original_token_count']==0 and type(terminal['exit_code']) is int and terminal['exit_code']==0,'terminal_binding')
    value=_json(terminal['output'].encode(),4096)
    history.accepted.validate_operator_return(binding_bytes=canonical_json(binding),return_bytes=canonical_json(value),
        operator_source_bytes=sources['operator_source'],launcher_source_bytes=sources['launcher_source'],loop_source_bytes=sources['loop_source'])
    provenance=_json(blobs['provenance'])
    _fields(provenance,('schema','source','source_code_executed','raw_chat_corpus_imported','records'))
    _need(provenance['schema']=='narrow-technical-artifact-recovery-provenance/1'
        and provenance['source_code_executed'] is provenance['raw_chat_corpus_imported'] is False
        and type(provenance['source']) is str and 0<len(provenance['source'])<=1024,'technical_provenance')
    records=provenance['records'];_need(type(records) is list and 4<=len(records)<=32,'provenance_bound')
    lines=set();hashes=set();selected_records=[];instants={}
    for row in records:
        _fields(row,('call_id','line','name','raw_line_sha256','timestamp','type'))
        _id(row['call_id']);_hash(row['raw_line_sha256'])
        _need(type(row['line']) is int and row['line']>0 and row['line'] not in lines
            and row['raw_line_sha256'] not in hashes,'provenance_unique')
        lines.add(row['line']);hashes.add(row['raw_line_sha256'])
        _need((row['type'],row['name']) in (('custom_tool_call','exec'),('custom_tool_call_output',None)),'provenance_type')
        _need(type(row['timestamp']) is str and len(row['timestamp'])<=40,'provenance_timestamp')
        instant=datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))
        _need(instant.tzinfo is not None and instant.utcoffset() is not None,'provenance_timezone')
        instants[row['line']]=instant.astimezone(timezone.utc)
    for call in (launch,poll):
        pair=sorted((r for r in records if r['call_id']==call['source_call_id']),key=lambda r:r['line'])
        _need(len(pair)==2 and pair[0]['type']=='custom_tool_call' and pair[1]['type']=='custom_tool_call_output'
            and pair[0]['line']==call['source_archive_line'] and pair[0]['line']<pair[1]['line']
            and instants[pair[0]['line']]<instants[pair[1]['line']],'provenance_call_join')
        selected_records.extend(pair)
    _need(launch['source_call_id']!=poll['source_call_id'] and selected_records[1]['line']<selected_records[2]['line']
        and instants[selected_records[1]['line']]<instants[selected_records[2]['line']]
        and selected_records[2]['raw_line_sha256']==poll['raw_line_sha256'],'observer_join')
    # Artifact-role -> raw archive-line association is administrator-curated;
    # these supplied projections do not independently reconstruct the archive.
    return constants,operator,selected,dict(session_id=session,records=selected_records,
        launch_sha256=history._sha(blobs['launch_call']),poll_sha256=history._sha(blobs['poll_call']),
        terminal_sha256=history._sha(blobs['terminal']),provenance_sha256=history._sha(blobs['provenance']))


def _registration(r,command,sha):
    ref=r.ref(sha,media='application/json')
    return r.publication('artifact.registered',dict(artifact=ref,purpose='private_continuation'),dict(artifact=ref),command,command_required=True)


def _release(r,eid,constants,operator,selected):
    old=r.meta[history.OLD['binding']+eid];b=r.meta[history.NEW['binding']+eid];d=b['recovery_declaration']
    permission=r.body(d['permission_sha256'])
    _fields(permission,('schema_version','kind','declaration_sha256','evidence_sha256'))
    _need(_same(permission,dict(schema_version=1,kind='trusted_root_read_only_witness_recovery_v1',
        declaration_sha256=digest({k:v for k,v in d.items() if k!='permission_sha256'}),evidence_sha256=permission['evidence_sha256'])),'permission_body')
    evidence=r.body(permission['evidence_sha256']);_fields(evidence,('schema_version','kind','release','profile_helper_sha256','source_map_sha256'))
    _need(_same(evidence,{**evidence,'schema_version':1,'kind':'root_witness_recovery_operator_v1',
        'profile_helper_sha256':operator['PROFILE_SHA256'],'source_map_sha256':operator['SOURCE_MAP_SHA256']}),'release_evidence')
    release=evidence['release']
    _fields(release,('schema_version','operator_sha256','execution_id','original_attempt_id','original_manifest_sha256',
        'account_scope_sha256','approval_evidence_sha256','stopped_evidence_sha256','reservation_nano_usd','expires_at','nonce','observation_id','command_prefix'))
    prefix=release['command_prefix'];_id(prefix);_need(len(prefix)<=72,'command_prefix')
    for name in ('operator_sha256','original_manifest_sha256','account_scope_sha256','approval_evidence_sha256','stopped_evidence_sha256','nonce'):_hash(release[name])
    _need(type(release['expires_at']) is int and type(release['reservation_nano_usd']) is int
        and 0<release['reservation_nano_usd']<=10**15,'historical_allocation')
    expected=dict(schema_version=1,operator_sha256=history.accepted.OPERATOR_SHA256,execution_id=eid,
        original_attempt_id=b['original_attempt_id'],original_manifest_sha256=d['original_manifest_sha256'],
        account_scope_sha256=old['declaration']['account_scope_sha256'],approval_evidence_sha256=release['approval_evidence_sha256'],
        stopped_evidence_sha256=d['stopped_evidence_sha256'],reservation_nano_usd=d['reservation_nano_usd'],expires_at=d['expires_at'],
        nonce=release['nonce'],observation_id=prefix+'-read-1',command_prefix=prefix)
    _need(_same(release,expected) and _same({k:constants[k] for k in ('EXECUTION','ATTEMPT','MANIFEST','SCOPE','PREFIX','HOLD')},
        dict(EXECUTION=eid,ATTEMPT=b['original_attempt_id'],MANIFEST=d['original_manifest_sha256'],SCOPE=release['account_scope_sha256'],PREFIX=prefix,HOLD=release['reservation_nano_usd'])),'launcher_subject')
    _need(constants['OPERATOR_SHA']==history.accepted.OPERATOR_SHA256 and d['reconciliation_command_id']==prefix+':reconcile'
        and b['prepare_command_id']==prefix+':prepare','original_command_selector')
    scope=eid+':'+b['attempt_id'];nonce=r.meta[history.NEW['nonce']+scope]
    _need(nonce['nonce']==release['nonce'] and r.meta[history.NEW['reads']+scope]==[release['observation_id']],'release_nonce_read')
    stopped=_registration(r,prefix+':stopped',release['stopped_evidence_sha256'])
    approval=_registration(r,prefix+':approval',release['approval_evidence_sha256'])
    released=_registration(r,prefix+':release',permission['evidence_sha256'])
    permitted=_registration(r,prefix+':permission',d['permission_sha256'])
    # Approval contents remain unread. Its original registration is not a new
    # funding/authorization decision and cannot upgrade this observation.
    prepare=r.events[r.commands[b['prepare_command_id']]['decoded']['head']][0]
    reconcile=r.events[r.commands[d['reconciliation_command_id']]['decoded']['head']][0]
    _need(stopped['previous_hash']==constants['BASELINE_HEAD'] and approval['seq']==stopped['seq']+1
        and approval['previous_hash']==stopped['hash'] and permitted['seq']==released['seq']+1
        and permitted['previous_hash']==released['hash'] and prepare['seq']==permitted['seq']+1
        and prepare['previous_hash']==permitted['hash'] and approval['seq']<reconcile['seq']<released['seq'],'original_cas_edges')
    envelope=dict(schema_version=1,kind='root_witness_recovery_release_133',wrapper_sha256=history.accepted.LAUNCHER_SHA256,
        review_sha256=constants['REVIEW_SHA'],release=release,head=approval['hash'])
    _need(digest(envelope)==selected['release_sha256'] and selected['wrapper_sha256']==history.accepted.LAUNCHER_SHA256,'saved_release_selector')
    selected_head=r.events.get(selected['expected_head']);_need(selected_head is not None,'launch_head')
    claims=[row for row,body in r.events.values() if row['kind']=='modal.witness.recovery.deployment_claimed' and body.get('execution_id')==eid]
    _need(len(claims)==1 and prepare['seq']<=selected_head[0]['seq']<claims[0]['seq']
        and claims[0]['previous_hash']==selected['expected_head'],'launch_prepare_ancestry')
    return dict(envelope_sha256=digest(envelope),original_stopped_sha256=release['stopped_evidence_sha256'],
        permission_sha256=d['permission_sha256'],release_evidence_sha256=permission['evidence_sha256'],
        approval_reference_sha256=release['approval_evidence_sha256'],registration_events=[x['hash'] for x in (stopped,approval,released,permitted)],
        prepare_event=prepare['hash'],reconcile_event=reconcile['hash'],selected_prehead=selected['expected_head'])


@_safe
def inspect_origin(runtime,writer,input_bytes):
    """Pure bounded consistency, never administrator eligibility or a grant."""
    with SourcePhase():
        _need(source_hash(Path(history.__file__))==HISTORY_SHA,'history_source_changed')
        request=_json(input_bytes,MAX_INPUT,canonical=True)
        _fields(request,('schema','execution_id','refs'))
        _need(request['schema']==SCHEMA,'input_schema');_id(request['execution_id']);_fields(request['refs'],ROLES)
        observed=history.classify_history(runtime,writer)
        selected=[w for w in observed.witnesses if w.execution_id==request['execution_id']]
        _need(len(selected)==1,'historical_subject');witness=selected[0]
        r=history._Reader(runtime,writer);blobs={}
        for role,sha in request['refs'].items():
            _hash(sha);blobs[role]=r.ref(sha,read=True,maximum=MAX_RECORD,
                media='text/x-python' if role.endswith('_source') else 'application/json')
        b=r.meta[history.NEW['binding']+request['execution_id']]
        binding={k:b[k] for k in ('execution_id','original_attempt_id','attempt_id')}
        constants,operator,launch,technical=_technical(blobs,binding)
        release=_release(r,request['execution_id'],constants,operator,launch)
        # Reconsume the complete supported family with the pinned implementation
        # to collect its original used publications and private closure too.
        api=history.accepted.wire._sdk()
        for item in observed.witnesses:history._history(r,item.execution_id,api,None)
        executions=[];attempts=[];outcomes=[]
        for item in observed.witnesses:
            executions.extend(r.rows('executions','id=?',(item.execution_id,),1,()))
            aa=r.rows('attempts','execution_id=?',(item.execution_id,),3,());attempts.extend(aa)
            for attempt in aa:outcomes.extend(r.rows('outcomes','attempt_id=?',(attempt['id'],),64,()))
        aids={a['id'] for a in attempts};eids={e['id'] for e in executions}
        hashes=set(r.used_events)|set(release['registration_events'])|{release['prepare_event'],release['reconcile_event']}
        for row,body in r.events.values():
            if body.get('attempt_id') in aids or body.get('execution_id') in eids:hashes.add(row['hash'])
        artifacts=[r.ref(sha) for sha in sorted(r.private)]
        # Include referenced registrations (including unread approval) and every
        # relevant command/publication; no unrelated conversation/head coupling.
        all_artifacts={ref['sha256']:ref for ref in artifacts}
        approval=r.ref(release['approval_reference_sha256']);all_artifacts[approval['sha256']]=approval
        for row,body in r.events.values():
            if row['kind']=='artifact.registered' and type(body.get('artifact')) is dict and body['artifact'].get('sha256') in all_artifacts:hashes.add(row['hash'])
        commands=[{k:v for k,v in command.items() if k!='decoded'} for command in r.commands.values()
            if type(command['decoded']) is dict and command['decoded'].get('head') in hashes]
        specifications=[r.row('specifications',e['spec_id'],()) for e in executions]
        domain=dict(meta=r.meta,specifications=sorted(specifications,key=lambda x:x['id']),executions=sorted(executions,key=lambda x:x['id']),attempts=sorted(attempts,key=lambda x:x['id']),
            outcomes=sorted(outcomes,key=lambda x:x['id']),events=[r.events[sha][0] for sha in sorted(hashes)],
            commands=sorted(commands,key=lambda x:x['id']),artifacts=[all_artifacts[sha] for sha in sorted(all_artifacts)],
            private_sha256={sha:len(raw) for sha,raw in sorted(r.private.items())},input_sha256=history._sha(input_bytes))
        r.finish()
        return dict(schema='retained-witness-origin-consistency/4',input_sha256=history._sha(input_bytes),
            execution_id=request['execution_id'],domain_sha256=digest(domain),technical_sha256=digest(technical),
            release=release,witness=asdict(witness),private_artifact_count=len(r.private),private_bytes=sum(map(len,r.private.values())),
            technical_records_consistent=True,origin_attested=False,local_lifecycle_observed=False,
            administrator_eligible=False,**FALSE)


# Exact prospective mount relative to immutable Runtime665. Root, not this
# module, owns a separately reviewed runtime source release implementing these
# five insertions. A wrapper or monkeypatched action cannot substitute for it.
BASE_RUNTIME_SHA = '58fe9a1c445ca8512bf75e385aad3abef5ad3046708d4f5005662fd4043a35f8'
_MOUNT_EDITS = (
    ('        from . import fixed_role_target_fence_v1 as fence\n',
     '        from . import fixed_role_target_fence_v1 as fence\n        from . import retained_witness_origin_v4 as origin\n'),
    ('                if command_id:\n                    # The owner-service pending/complete journal',
     '                origin_state = origin.before(self, connection, kind=kind,\n'
     '                    payload=payload, command_id=command_id)\n'
     '                if command_id:\n                    # The owner-service pending/complete journal'),
    ('                fence.after(self, connection, fence_state)\n',
     '                origin.after(self, connection, origin_state)\n                fence.after(self, connection, fence_state)\n'),
    ('                fence.finalize(self, connection, fence_state, result=result)\n',
     '                origin.finalize(self, connection, origin_state, result=result)\n                fence.finalize(self, connection, fence_state, result=result)\n'),
    ('                    fence.writer_finished(self, connection)\n',
     '                    try:\n                        fence.writer_finished(self, connection)\n'
     '                    finally:\n                        origin.writer_finished(self, connection)\n'),
)
_COMBINED_EDITS = (
    ('from . import fixed_role_effect_ownership_v1 as ownership',
     'from . import fixed_role_effect_ownership_v2 as ownership'),
    ('from . import fixed_role_target_fence_v1 as fence',
     'from . import fixed_role_target_fence_v2 as fence'),
    ('from . import finite_stage_start_v3 as stage_hooks',
     'from . import finite_stage_start_v4 as stage_hooks'),
)
ORIGIN_PROFILE='origin-only-665/4'
COMBINED_PROFILE='origin-ownership-v2-fence-v2-stage-v4-665/4'


def _mount_profile(raw,*,allow_unmounted=False):
    if allow_unmounted and history._sha(raw)==BASE_RUNTIME_SHA:return 'unmounted-665'
    for profile,extra in ((ORIGIN_PROFILE,()),(COMBINED_PROFILE,_COMBINED_EDITS)):
        text=raw.decode();valid=True
        # Undo only the three explicitly named replacements before undoing the
        # five origin edits. No caller-supplied baseline/path/hash/profile.
        for original,mounted in (*extra,*_MOUNT_EDITS):
            if text.count(mounted)!=1:valid=False;break
            text=text.replace(mounted,original,1)
        if valid and history._sha(text.encode())==BASE_RUNTIME_SHA:return profile
    raise OriginRefusal('qualified_origin_mount_required')


def _source_bytes(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.geteuid()
            and not before.st_mode & 0o022 and 0<before.st_size<=512*1024,'qualified_local_source')
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(512*1024+1)
        after=os.fstat(fd);attrs=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')
        _need(len(raw)==before.st_size and all(getattr(before,k)==getattr(after,k) for k in attrs),'source_changed')
        return raw
    finally:os.close(fd)


def source_fingerprints():
    """Read-only finite install-policy proposal; neither install nor authority."""
    root=Path(__file__).parent
    profile=_mount_profile(_source_bytes(Path(inspect.getfile(Runtime))),allow_unmounted=True)
    names=set(history.PINS) | {n+'.py' for n in ADAPTERS} | {
        'retained_witness_origin_v4.py','retained_witness_history_v3.py','runtime.py','contracts.py','source_phase.py',
        'remote_worker_io.py','modal_runtime_witness_transport_v2.py','modal_runtime_witness_recovery_transport.py',
        'service.py','recovery_service.py','human_session_service_v1.py','onesesh_command_service_v1.py',
        'onesesh_command_service_v3.py','remote_worker_service.py'}
    result={'src/research_lab/'+name:source_hash(root/name) for name in sorted(names)}
    result['deploy/admin_retained_witness_origin_v4.py']=source_hash(ENTRYPOINT)
    if profile==COMBINED_PROFILE:
        # Genuine V2 collaborators return full repository-relative maps. Missing
        # collaborators or a changed map must refuse; never substitute V1/stubs.
        from . import fixed_role_target_fence_v2 as fence
        from . import fixed_role_effect_ownership_v2 as ownership
        from . import finite_stage_start_v4 as stage_hooks
        dependencies=(fence.sources(),ownership.sources())
        for pins,name in zip(dependencies,('fixed_role_target_fence_v2.py','fixed_role_effect_ownership_v2.py')):
            _need(type(pins) is dict and 'src/research_lab/'+name in pins,'missing_hook_source')
        dependencies=(*dependencies,_stage_sources(stage_hooks.sources()))
    else:
        from . import fixed_role_target_fence_v1 as fence
        from . import fixed_role_effect_ownership_v1 as ownership
        dependencies=tuple({'src/research_lab/'+k:v for k,v in pins.items()} for pins in (fence.sources(),ownership.sources()))
    for pins in dependencies:_merge_sources(result,pins)
    _need(len(result)<=MAX_SOURCES,'source_inventory_bound')
    return result


def _stage_sources(pins):
    """Closed package-relative map, not source authentication or a grant."""
    _need(type(pins) is dict and 0<len(pins)<=MAX_SOURCES and 'finite_stage_start_v4.py' in pins
        and all(type(name) is str and re.fullmatch(r'[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*\.py',name) for name in pins),
        'closed_stage_source_inventory')
    for sha in pins.values():_hash(sha)
    return {'src/research_lab/'+name:sha for name,sha in pins.items()}


def _merge_sources(result,pins):
    _need(type(pins) is dict and 0<len(pins)<=MAX_SOURCES,'source_inventory_bound')
    repo=Path(__file__).resolve().parents[2]
    for name,sha in pins.items():
        _need(type(name) is str and len(name)<=256 and re.fullmatch(r'[A-Za-z0-9_./-]+',name)
            and name.startswith(('src/research_lab/','deploy/'))
            and all(part not in ('','.','..') for part in name.split('/')),'source_path')
        _hash(sha)
        _need(name not in result or result[name]==sha,'source_dependency_conflict')
        _need(source_hash(repo/name)==sha,'source_dependency_changed')
        result[name]=sha
        _need(len(result)<=MAX_SOURCES,'source_inventory_bound')


def _require_mount(pins):
    raw=_source_bytes(Path(inspect.getfile(Runtime)))
    _need(history._sha(raw)==pins['src/research_lab/runtime.py'],'runtime_source_pin')
    _mount_profile(raw)


class _Bookkeeping:
    """Finite origin records and exact publication fragments, not full history.

    Ordinary writers must not inherit the historical consumer's global timeline
    ceiling. Only selected origin records, their exact command/event witnesses,
    immediate predecessors, genesis and private custody are examined here.
    These fragment checks preserve existing publications; they do not certify a
    complete event chain or refresh historical origin. Explicit curate/read does
    that separately with the frozen complete bounded historical consumer.
    """
    rows=history._Reader.rows
    ref=history._Reader.ref
    body=history._Reader.body
    finish=history._Reader.finish

    def __init__(self,runtime,c):
        _need(type(runtime) is Runtime and type(c) is sqlite3.Connection and c.in_transaction
            and c.row_factory is sqlite3.Row,'supplied_transaction_required')
        databases=c.execute('PRAGMA database_list').fetchall()
        _need(len(databases)==1 and databases[0][1]=='main'
            and Path(databases[0][2]).resolve(strict=True)==runtime.database_path.resolve(strict=True),'foreign_database')
        self.runtime,self.c,self.sql_bytes,self.private=runtime,c,0,{}
        self.changes=c.total_changes

    def _event(self,where,params):
        rows=self.rows('events',where,params,1,())
        _need(len(rows)==1,'origin_publication_event')
        row=rows[0];body=history._json(row['payload'])
        _need(type(row['seq']) is int and row['seq']>0 and type(body) is dict
            and type(row['created_at']) in (int,float) and math.isfinite(row['created_at']),'origin_event_shape')
        _id(row['id']);_id(row['kind']);_hash(row['previous_hash']);_hash(row['hash'])
        _need(row['hash']==digest(dict(seq=row['seq'],id=row['id'],kind=row['kind'],payload=body,
            previous_hash=row['previous_hash'],created_at=row['created_at'])),'origin_event_hash')
        return row,body

    def genesis(self):
        row,body=self._event('seq=?',(1,))
        _need(row['kind']=='runtime.initialized' and row['previous_hash']=='0'*64,'origin_genesis')
        return row['hash']

    def publication(self,kind,payload,result,command_id,*,event_hash):
        _id(command_id);_hash(event_hash)
        commands=self.rows('commands','id=?',(command_id,),1,())
        _need(len(commands)==1,'original_command_required')
        command=commands[0];reply=history._json(command['response'])
        _need(command['request_hash']==digest(dict(kind=kind,payload=payload))
            and _same(reply,dict(result,head=event_hash)),'command_event_join')
        row,body=self._event('hash=?',(event_hash,))
        _need(row['kind']==kind and _same(body,dict(payload,result=result)) and row['seq']>1,'origin_publication_event')
        previous,_=self._event('seq=?',(row['seq']-1,))
        _need(previous['hash']==row['previous_hash'],'origin_publication_predecessor')
        return row


def _private_policy(r,sha):
    body=r.body(sha)
    _fields(body,('schema','trust_basis','protocol','coordinator_genesis','source_sha256','maximum_observations'))
    _need(body['schema']==POLICY_SCHEMA and body['trust_basis']==TRUST and body['protocol']=='root-witness-recovery133/1'
        and type(body['maximum_observations']) is int and body['maximum_observations']==MAX_OBSERVATIONS,'install_policy')
    genesis=r.genesis()
    _need(body['coordinator_genesis']==genesis and _same(body['source_sha256'],source_fingerprints()),'installed_source_policy')
    _require_mount(body['source_sha256'])
    return body


def _own(r):
    # Primary-key range scans touch only these finite namespaces, not every
    # unrelated metadata row. ':' -> ';' closes the ASCII prefix interval.
    for prefix in ('retained.witness.origin.v1:','retained.witness.origin.v2:','retained.witness.origin.v3:'):
        _need(not r.rows('meta','key>=? AND key<?',(prefix,prefix[:-1]+';'),MAX_OBSERVATIONS+1,()),
            'legacy_origin_policy_requires_reviewed_migration')
    return {row['key']:history._json(row['value']) for row in r.rows('meta','key>=? AND key<?',
        (PREFIX,PREFIX[:-1]+';'),MAX_OBSERVATIONS+1,())}


def _record(r,value,kind):
    _fields(value,('body','publication'))
    p=value['publication'];_fields(p,('kind','payload','result','command_id','event_hash'))
    _need(p['kind']==kind,'observation_publication_kind')
    row=r.publication(kind,p['payload'],p['result'],p['command_id'],event_hash=p['event_hash'])
    _need(row['hash']==p['event_hash'],'observation_publication_event')
    return p


def _policy(r,own):
    if POLICY not in own:
        _need(not own,'orphan_origin_record');return None
    value=own[POLICY];p=_record(r,value,INSTALL)
    _fields(p['payload'],('policy_sha256',));_hash(p['payload']['policy_sha256'])
    body=_private_policy(r,p['payload']['policy_sha256'])
    _need(_same(body,value['body']) and _same(p['result'],dict(policy_sha256=p['payload']['policy_sha256'],
        installed=True,origin_attested=False,local_lifecycle_observed=False,**FALSE)),'policy_publication')
    for key,record in own.items():
        if key==POLICY:continue
        _need(key.startswith(OBSERVATION),'unknown_origin_record')
        publication=_record(r,record,CURATE);b=record['body']
        _fields(publication['payload'],('policy_sha256','observation_id','input_sha256','expected_domain_sha256'))
        _fields(b,('observation_id','policy_sha256','input_sha256','domain_sha256','evidence',
            'trust_basis','origin_attested','local_lifecycle_observed',*FALSE))
        _id(publication['payload']['observation_id'])
        for name in ('policy_sha256','input_sha256','expected_domain_sha256'):_hash(publication['payload'][name])
        _need(publication['payload']['policy_sha256']==p['payload']['policy_sha256']
            and key==OBSERVATION+publication['payload']['observation_id'] and _same(publication['result'],b)
            and b['observation_id']==publication['payload']['observation_id']
            and b['policy_sha256']==publication['payload']['policy_sha256']
            and b['input_sha256']==publication['payload']['input_sha256']
            and b['domain_sha256']==publication['payload']['expected_domain_sha256']
            and b.get('trust_basis')==TRUST and b.get('origin_attested') is True and b.get('local_lifecycle_observed') is True
            and all(b.get(k) is False for k in FALSE),'observation_record')
        # Preserve the small exact whole input's private custody on ordinary
        # writes too. Do not recursively consume its historical phase closure
        # here; explicit curate/read owns that larger bounded validation.
        r.ref(b['input_sha256'],read=True,maximum=MAX_INPUT,media='application/json')
    return p['payload']['policy_sha256']


@contextmanager
def _administrator_call(runtime,kind,payload,command_id):
    """Only the fixed reviewed local entrypoint enters this context.

    This proves the chosen code route, NOT a sandbox against malicious code
    already holding the same private coordinator/interpreter authority.
    """
    frame=inspect.currentframe().f_back.f_back  # contextmanager.__enter__ caller
    _need(frame.f_code.co_name=='perform' and Path(frame.f_code.co_filename).resolve()==ENTRYPOINT
        and Path(frame.f_globals.get('__file__','')).resolve()==ENTRYPOINT,'administrator_entrypoint_required')
    _need(type(runtime) is Runtime and kind in (INSTALL,CURATE) and type(command_id) is str
        and 0<len(command_id)<=128 and _ADMIN.get() is None,'administrator_call')
    info=runtime.root.stat(follow_symlinks=False)
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode & 0o022,'private_coordinator_boundary')
    pins=source_fingerprints();_require_mount(pins)
    _need(history._sha(_source_bytes(ENTRYPOINT))==pins['deploy/admin_retained_witness_origin_v4.py'],'entrypoint_source')
    token=_ADMIN.set((runtime,kind,canonical_json(payload),command_id,os.getpid(),threading.get_ident(),Runtime._mutate))
    try:yield
    finally:_ADMIN.reset(token)


def _active(runtime,kind,payload,command_id):
    value=_ADMIN.get()
    _need(value is not None and value[0] is runtime and value[1:4]==(kind,canonical_json(payload),command_id)
        and value[4:]==(os.getpid(),threading.get_ident(),Runtime._mutate),'administrator_entrypoint_required')


def _curation(r,payload,policy_sha):
    _fields(payload,('policy_sha256','observation_id','input_sha256','expected_domain_sha256'))
    _need(payload['policy_sha256']==policy_sha,'installed_policy_required');_id(payload['observation_id'])
    _hash(payload['input_sha256']);_hash(payload['expected_domain_sha256'])
    raw=r.ref(payload['input_sha256'],read=True,maximum=MAX_INPUT,media='application/json')
    evidence=inspect_origin(r.runtime,r.c,raw)
    _need(evidence['domain_sha256']==payload['expected_domain_sha256'],'stale_origin_domain')
    return dict(observation_id=payload['observation_id'],policy_sha256=policy_sha,
        input_sha256=payload['input_sha256'],domain_sha256=evidence['domain_sha256'],
        evidence=evidence,trust_basis=TRUST,origin_attested=True,local_lifecycle_observed=True,**FALSE)


def _writer_reader(runtime,c):
    # Existing public facades supply Runtime subclasses. This inert exact view
    # cannot confer administrator eligibility: it only reuses the same root and
    # genuine supplied connection, which the historical reader validates. No
    # overridden facade read/connection/artifact methods are invoked here.
    cls=type(runtime)
    if cls is not Runtime:
        module_name=cls.__module__.removeprefix('research_lab.')
        module=sys.modules.get(cls.__module__)
        _need(cls.__module__=='research_lab.'+module_name and cls.__name__ in ADAPTERS.get(module_name,())
            and module is not None and getattr(module,cls.__name__,None) is cls,'finite_runtime_adapter')
        path=Path(__file__).with_name(module_name+'.py')
        _need(Path(inspect.getfile(cls)).resolve()==path.resolve()
            and source_hash(path)==ADAPTER_PINS[module_name],'adapter_source_changed')
        # Read only plain instance custody fields, not caller-defined properties.
        for field in ('root','database_path'):
            _need(field in vars(runtime) and type(vars(runtime)[field]) is type(Path())
                and all(field not in base.__dict__ for base in cls.__mro__),'adapter_custody_fields')
        root=vars(runtime)['root'];database=vars(runtime)['database_path']
        view=Runtime(root)
        _need(os.path.abspath(view.database_path)==os.path.abspath(database),'foreign_database')
    else:view=runtime
    return _Bookkeeping(view,c)


@_safe
def before(runtime,c,*,kind,payload,command_id):
    r=_writer_reader(runtime,c);own=_own(r);policy_sha=_policy(r,own)
    state=dict(runtime=runtime,connection=c,kind=kind,payload=history._json(canonical_json(payload)),command_id=command_id,
        own=own,policy_sha256=policy_sha,reader=r,result=None)
    if kind in (INSTALL,CURATE):
        _active(runtime,kind,payload,command_id)
        if kind==INSTALL:
            _fields(payload,('policy_sha256',));body=_private_policy(r,payload['policy_sha256'])
            _need(policy_sha is None or policy_sha==payload['policy_sha256'],'no_policy_replacement')
            state['body']=body
            state['result']=dict(policy_sha256=payload['policy_sha256'],installed=True,
                origin_attested=False,local_lifecycle_observed=False,**FALSE)
        else:
            _need(policy_sha is not None,'installed_policy_required')
            state['result']=_curation(r,payload,policy_sha)
            prior=own.get(OBSERVATION+payload['observation_id'])
            _need(prior is None or _same(prior['body'],state['result']),'immutable_observation')
            _need(prior is not None or len(own)<=MAX_OBSERVATIONS,'observation_bound')
            if prior is not None:_need(prior['publication']['command_id']==command_id,'observation_identity_consumed')
    r.finish();_WRITER.set((runtime,c,state))
    return state


@_safe
def action(runtime,c,*,kind,payload,command_id):
    value=_WRITER.get()
    _need(value is not None and value[0] is runtime and value[1] is c and c.in_transaction,'qualified_writer_required')
    state=value[2];_active(runtime,kind,payload,command_id)
    _need(state['kind']==kind and _same(state['payload'],payload) and state['command_id']==command_id
        and state['result'] is not None,'writer_call_binding')
    return history._json(canonical_json(state['result']))


@_safe
def after(runtime,c,state):
    _need(_WRITER.get() is not None and _WRITER.get()[:2]==(runtime,c),'qualified_writer_required')
    r=_writer_reader(runtime,c);own=_own(r)
    _need(_same(own,state['own']),'origin_records_require_finalizer')
    _policy(r,own)
    if state['kind'] in (INSTALL,CURATE):
        _active(runtime,state['kind'],state['payload'],state['command_id'])
        if state['kind']==INSTALL:_private_policy(r,state['payload']['policy_sha256'])
        else:_need(_same(_curation(r,state['payload'],state['policy_sha256']),state['result']),'origin_domain_changed')
    r.finish()


@_safe
def finalize(runtime,c,state,*,result):
    if state['kind'] not in (INSTALL,CURATE):return
    _need(_WRITER.get() is not None and _WRITER.get()[:2]==(runtime,c),'qualified_writer_required')
    _active(runtime,state['kind'],state['payload'],state['command_id'])
    r=_writer_reader(runtime,c)
    event=r.publication(state['kind'],state['payload'],state['result'],state['command_id'],event_hash=result['head'])
    _need(_same(result,{**state['result'],'head':event['hash']}),'actual_origin_publication')
    body=state['body'] if state['kind']==INSTALL else state['result']
    key=POLICY if state['kind']==INSTALL else OBSERVATION+state['payload']['observation_id']
    _need(key not in _own(r),'origin_identity_consumed')
    record=dict(body=body,publication=dict(kind=state['kind'],payload=state['payload'],result=state['result'],
        command_id=state['command_id'],event_hash=event['hash']))
    r.finish();c.execute('INSERT INTO meta VALUES(?,?)',(key,canonical_json(record).decode()))


def writer_finished(runtime,c):
    current=_WRITER.get()
    if current is not None and current[0] is runtime and current[1] is c:_WRITER.set(None)


@_safe
def read_observation(runtime,writer,observation_id):
    """Revalidate current full domain; never grant an effect or reuse."""
    _id(observation_id)
    with SourcePhase():
        r=_Bookkeeping(runtime,writer);own=_own(r);policy=_policy(r,own)
        _need(OBSERVATION+observation_id in own,'observation_missing')
        record=own[OBSERVATION+observation_id]
        current=_curation(r,record['publication']['payload'],policy)
        _need(_same(current,record['body']),'stale_origin_domain');r.finish()
        return current
