"""Bounded historical witness ledger/custody consumer; NEVER an effect grant.

Called by a trusted owner with its supplied Runtime transaction, without opening
another database or invoking old prospective admission gates. The finite grammar
below is distinct from historical declarations' source maps and today's Runtime.
It authenticates chain/command/artifact *consistency*, not that a trusted original
process executed. Full import/admission/source and trusted lifecycle-origin
publication consumers are not supplied here: those remain explicit obligations.
No unsupported lifecycle locator, matching dictionary or registered synthetic
artifact can close them. No current workspace/generation/send/billing authority.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
from types import MethodType, SimpleNamespace

from .contracts import ContractError, canonical_json, digest
from .runtime import Runtime
from .source_phase import SourcePhase, source_hash
from .remote_worker_io import _read_bytes
from . import modal_runtime_witness_deployment_v1 as graph
from . import retained_witness_accepted_read_v1 as accepted

GRAMMAR = 'retained-witness-history-grammar/3'
MAX_EVENTS, MAX_COMMANDS, MAX_ROWS, MAX_EXECUTIONS = 4096, 4096, 512, 16
MAX_BODY, MAX_SQL_BYTES, MAX_PRIVATE_BYTES, MAX_ARTIFACTS = 2 * 1024**2, 64 * 1024**2, 32 * 1024**2, 256
OLD = dict(binding='modal.runtime.witness.v2:', claim='modal.runtime.witness.claim.v2:',
           result='modal.runtime.witness.result.v2:', nonce='modal.runtime.witness.nonce.v2:', reads='modal.runtime.witness.reads.v2:')
NEW = dict(binding='modal.witness.recovery.v1:', claim='modal.witness.recovery.claim.v1:',
           result='modal.witness.recovery.result.v1:', nonce='modal.witness.recovery.nonce.v1:', reads='modal.witness.recovery.reads.v1:')
PREFIXES = tuple(OLD.values()) + tuple(NEW.values())
PINS = {
    'modal_runtime_witness_effects_v2.py': 'e5d076dcda5184036d3bff5324c5256addbd41e3ae392b7773e6d3321ee21d6a',
    'modal_runtime_witness_recovery.py': 'fcdc11b8ef2402b00890a2ecc296cc48be33d40a232f674dc2603ede7c801c4b',
    'modal_runtime_witness_deployment_v1.py': 'f156485a986a5192beab99410ce5283793e73c264e27c755bec3f8a4f1828472',
    'modal_deployment_transport.py': '55378ae4e80cc2cf43863be5155f989fddd9f88f71f6baf94e4709a46e2cea07',
    'modal_rpc.py': 'a807c1fc677ddaa3e9666f0b5288488fe563e1cf83119151d03fc527b46a03b7',
    'modal_wire.py': 'f493eedef3f93f9d96570636eaa7ccdba4d8da65a6fa317107cef6759f33922b',
    'runtime_witness_report.py': '8f92283c5d0f79c723d2876fbbe7fef8dba4e03b9f75d02aed8250727fc20d3e',
    'retained_witness_accepted_read_v1.py': '39545f97e514d7742f66e96e517ccfcf451fd42b063f0bdf6d9a54f107229a6e',
}
DECLARATION = {'schema_version','account_scope_sha256','import_execution_id','import_manifest_sha256',
    'import_observation_id','recovery_manifest_sha256','registry_image','build_manifest_sha256','config','versions',
    'package_root','source_sha256','permission_sha256','reservation_nano_usd','expires_at'}
RECOVERY = {'schema_version','original_execution_id','original_attempt_id','original_manifest_sha256',
    'original_request_sha256','original_response_sha256','reconciliation_command_id','reconciliation_outcome_id',
    'stopped_evidence_sha256','loop_bridge_sha256','source_sha256','permission_sha256','reservation_nano_usd','expires_at'}
BUILD_FLAGS = {'built','installed_qualified','modal_wheels_present','deployment_configuration_included',
               'cloud_authority_installed','witness_executed','image_qualified'}
BUILD_FIXED = {'CPU_DEPENDENCIES.json','WORKER_SOURCES.json','requirements-modal-linux-074.lock',
               'requirements-linux-cpu.lock','Dockerfile','.dockerignore'}
BUILD_HELPERS = {
    'stage_linux_sources_v2.py':'fd2394be2bf1222e6889653f72290290959a5842969ce28e4f4c6c5b11fec575',
    'verify_composed_inputs_v1.py':'9241372ec134560f4e8bef5f584dee5080ee0d975f699d7afb09ee039370c7a6',
    'prepare_modal_worker_v1.py':'d7e97bf3f37c5b5ec90c2661184da9832baf24cdf59d47265c0280459ae70c14',
    'prepare_modal_worker_v2.py':'41a32e59d766d95783eea59f316a6a13a4f5433dbca26ab31b54af2757400786'}
REFUSAL = 'Retained witness history unresolved; preserve custody and do not retry'
# SQLite affinity does not constrain stored types. Bound every projected column,
# including nominal numbers, before transferring any row body into Python.
TABLE_COLUMNS = {
    'events': ('seq','id','kind','payload','previous_hash','hash','created_at'),
    'commands': ('id','request_hash','response'),
    'meta': ('key','value'),
    'specifications': ('id','body'),
    'executions': ('id','spec_id','resource','status','reservation_nano_usd','original_reservation_nano_usd',
        'settled_spend_nano_usd','investigator_id','accepted_result_id','replication_of','needs_reconciliation','created_at'),
    'attempts': ('id','execution_id','ordinal','status','worker_id','lease_expires_at','created_at','reservation_nano_usd','settled'),
    'artifacts': ('sha256','size_bytes','media_type','visibility','purpose'),
    'outcomes': ('id','attempt_id','status','receipt','artifacts','fingerprint','accepted','anomaly','actual_cost_nano_usd','created_at'),
}


class HistoryRefusal(ContractError):
    def __init__(self, code='history_unqualified'):
        super().__init__(REFUSAL)
        self.code = code


@dataclass(frozen=True, slots=True)
class WitnessHistory:
    execution_id: str
    legacy_target_sha256: str
    accepted_outcome_id: str
    accepted_event_hash: str
    binding_sha256: str
    original_source_map_sha256: str
    recovery_source_map_sha256: str
    read_manifest_sha256: str
    runtime_sha256: str
    reservation_nano_usd: int
    financial_open: bool
    unresolved: tuple[str, ...]
    unknown_graph_response_count: int
    noncanonical_graph_response_count: int
    ledger_phase_consistent: bool = True
    accepted_read_consistent: bool = True
    legacy_request_target_consistent: bool = True
    source_execution_authenticated: bool = False
    import_provenance_authenticated: bool = False
    lifecycle_origin_authenticated: bool = False
    historical_classifier_authenticated: bool = False
    target_reusable: bool = False
    workspace_authenticated: bool = False
    configured_generation_authenticated: bool = False
    dispatch_authorized: bool = False
    retry_authorized: bool = False
    scientific_result_accepted: bool = False
    billing_closed: bool = False
    reservation_released: bool = False


@dataclass(frozen=True, slots=True)
class HistoryInventory:
    grammar: str
    head: str
    inventory_sha256: str
    event_count: int
    private_artifact_count: int
    private_bytes: int
    witnesses: tuple[WitnessHistory, ...]
    writer_origin_authenticated: bool = False
    global_namespace_inventory_qualified: bool = False
    historical_classifier_authenticated: bool = False
    target_reusable: bool = False
    dispatch_authorized: bool = False
    reservation_released: bool = False


def _need(value, code='history_unqualified'):
    if not value: raise HistoryRefusal(code)


def _same(a, b): return canonical_json(a) == canonical_json(b)
def _sha(raw): return hashlib.sha256(raw).hexdigest()
def _exact(value, fields): _need(type(value) is dict and set(value) == set(fields), 'closed_shape_required')
def _hash(value): _need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value), 'digest_required')
def _id(value): _need(type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value), 'identity_required')


def _json(raw):
    _need(type(raw) in (str, bytes), 'json_type')
    blob = raw.encode() if type(raw) is str else raw
    _need(len(blob) <= MAX_BODY, 'json_bound')
    value = json.loads(blob)
    _need(canonical_json(value) == blob, 'noncanonical_json')
    return value


def _source_map(value, required):
    _need(type(value) is dict and 0 < len(value) <= 128, 'source_map_bound')
    for name, sha in value.items():
        _need(type(name) is str and len(name) <= 256 and not name.startswith('/') and '..' not in name.split('/'), 'source_path')
        _hash(sha)
    for name in required:
        _need(value.get('src/research_lab/' + name) == PINS[name], 'historical_grammar_source_mismatch')


class _Reader:
    def __init__(self, runtime, c):
        _need(type(runtime) is Runtime and type(c) is sqlite3.Connection and c.in_transaction
              and c.row_factory is sqlite3.Row, 'supplied_transaction_required')
        databases = c.execute('PRAGMA database_list').fetchall()
        _need(len(databases) == 1 and databases[0][1] == 'main'
              and os.path.abspath(databases[0][2]) == os.path.abspath(runtime.database_path), 'foreign_database')
        self.runtime, self.c, self.sql_bytes, self.private = runtime, c, 0, {}
        self.used_events = set()
        self.changes = c.total_changes
        rows = self.rows('events', '', (), MAX_EVENTS, ('id','kind','payload','previous_hash','hash'))
        self.events, previous = {}, '0' * 64
        for index, row in enumerate(sorted(rows, key=lambda r:r['seq']), 1):
            body = _json(row['payload'])
            value = dict(seq=row['seq'], id=row['id'], kind=row['kind'], payload=body,
                         previous_hash=row['previous_hash'], created_at=row['created_at'])
            _need(row['seq'] == index and row['previous_hash'] == previous and row['hash'] == digest(value), 'event_chain')
            _need(type(body) is dict and math.isfinite(row['created_at']), 'event_shape')
            previous = row['hash']; self.events[previous] = (row, body)
        self.head = previous
        self.commands = {r['id']: r for r in self.rows('commands','',(),MAX_COMMANDS,('id','request_hash','response'))}
        for row in self.commands.values(): row['decoded'] = _json(row['response'])
        # Complete inventory of these two supported families, not just keys
        # selected by an accepted pointer. Other consumers remain fence duties.
        where = ' OR '.join('substr(key,1,?)=?' for _ in PREFIXES)
        args = tuple(x for p in PREFIXES for x in (len(p), p))
        self.meta = {r['key']: _json(r['value']) for r in self.rows('meta',where,args,MAX_ROWS,('key','value'))}

    def rows(self, table, where, params, limit, text):
        # `text` is retained as call-site documentation only; the finite complete
        # projection is authoritative, so even a corrupt numeric column is sized.
        columns = TABLE_COLUMNS[table]
        suffix = (' WHERE ' + where) if where else ''
        lengths = ['length(CAST(' + col + ' AS BLOB))' for col in columns]
        size = '+'.join('coalesce(' + x + ',0)' for x in lengths) or '0'
        stat = self.c.execute('SELECT count(*),coalesce(sum(' + size + '),0),coalesce(max(' + size + '),0) FROM ' + table + suffix, params).fetchone()
        _need(stat[0] <= limit and stat[2] <= MAX_BODY and self.sql_bytes + stat[1] <= MAX_SQL_BYTES, 'sql_bound')
        self.sql_bytes += stat[1]
        return [dict(r) for r in self.c.execute('SELECT ' + ','.join(columns) + ' FROM ' + table + suffix + ' LIMIT ?', (*params, limit + 1))]

    def row(self, table, key, text):
        rows = self.rows(table, 'id=?', (key,), 1, text)
        _need(len(rows) == 1, 'missing_row'); return rows[0]

    def ref(self, sha, *, read=False, maximum=MAX_BODY, media=None):
        _hash(sha)
        rows = self.rows('artifacts','sha256=?',(sha,),1,('sha256','media_type','visibility','purpose'))
        _need(len(rows) == 1, 'artifact_registration')
        row = rows[0]
        _need(row['purpose'] == row['visibility'] == 'private_continuation'
              and type(row['size_bytes']) is int and 0 <= row['size_bytes'] <= maximum
              and (media is None or row['media_type'] == media), 'private_artifact_role')
        ref = {k:row[k] for k in ('sha256','size_bytes','media_type','visibility')} | dict(schema_version=1)
        if read:
            if sha not in self.private:
                _need(len(self.private) < MAX_ARTIFACTS and sum(len(b) for b in self.private.values()) + row['size_bytes'] <= MAX_PRIVATE_BYTES, 'private_closure_bound')
                self.private[sha] = _read_bytes(self.runtime.artifacts, sha, row['size_bytes'])
            _need(len(self.private[sha]) == row['size_bytes'], 'private_size')
            return self.private[sha]
        return ref

    def body(self, sha): return _json(self.ref(sha, read=True, media='application/json'))

    def publication(self, kind, payload, result, command_id=None, *, command_required=False):
        wanted = dict(payload, result=result)
        found = [(row, body) for row, body in self.events.values() if row['kind'] == kind and _same(body, wanted)]
        _need(len(found) == 1, 'original_event_required')
        row, _ = found[0]
        self.used_events.add(row['hash'])
        commands = [v for v in self.commands.values() if type(v['decoded']) is dict and v['decoded'].get('head') == row['hash']]
        if command_id is not None:
            _need(len(commands) == 1 and commands[0]['id'] == command_id, 'original_command_required')
        if command_required: _need(len(commands) == 1, 'original_command_required')
        _need(len(commands) <= 1, 'ambiguous_command')
        for command in commands:
            _need(command['request_hash'] == digest(dict(kind=kind, payload=payload))
                  and _same(command['decoded'], dict(result, head=row['hash'])), 'command_event_join')
        return row

    def outcome(self, outcomes, aid, key, status, receipt, ref, *, kind='attempt.outcome_recorded', command=None, accepted_result=False):
        command = command or 'witness-recovery-outcome:' + key
        _need(command in self.commands, 'outcome_command')
        reply = self.commands[command]['decoded']; _need(type(reply) is dict, 'outcome_reply')
        oid = reply.get('outcome_id'); _need(oid in outcomes, 'outcome_pointer')
        row = outcomes[oid]
        payload = dict(attempt_id=aid,status=status,receipt=receipt,artifacts=[ref],actual_cost_nano_usd=None)
        _need(row['attempt_id'] == aid and row['status'] == status and row['accepted'] == int(accepted_result)
              and row['anomaly'] == 0 and row['actual_cost_nano_usd'] is None
              and row['fingerprint'] == digest(payload) and _same(_json(row['receipt']), receipt)
              and _same(_json(row['artifacts']), [ref['sha256']]), 'outcome_join')
        result = dict(execution_id=self.execution, outcome_id=oid, accepted=accepted_result, anomaly=False,
                      duplicate=False, enrichment=False, status=status)
        event = self.publication(kind,payload,result,command,command_required=True)
        self.used_outcomes.add(oid)
        return oid, event

    def phase(self, family, binding, key, claim):
        _need(_same(self.meta.get(family['claim'] + key), claim), 'claim_changed')
        pointer = self.meta.get(family['result'] + key)
        _exact(pointer, ('manifest_sha256','usable'))
        original = family is OLD
        _need(pointer['usable'] is (not original), 'phase_unusable')
        ref = self.ref(pointer['manifest_sha256']); body = self.body(ref['sha256'])
        _exact(body, ('schema_version','kind','binding','claim','raw','detail','success','image_qualified','dispatch_authorized'))
        _need(type(body['schema_version']) is int and body['schema_version'] == (2 if original else 1)
              and body['kind'] == ('modal_runtime_witness_phase_v2' if original else 'modal_runtime_witness_recovery_phase_v1')
              and _same(body['binding'],binding) and _same(body['claim'],claim)
              and body['success'] is (not original) and body['image_qualified'] is body['dispatch_authorized'] is False, 'phase_body')
        _need(type(body['raw']) is list and 0 < len(body['raw']) <= 128, 'raw_inventory')
        raw = []
        for artifact in body['raw']:
            _exact(artifact, ('schema_version','sha256','size_bytes','media_type','visibility'))
            _need(_same(artifact, self.ref(artifact['sha256'])), 'raw_reference')
            raw.append(self.ref(artifact['sha256'],read=True,media='application/octet-stream'))
        event = self.publication('modal.witness.v2.custody_retained' if original else 'modal.witness.recovery.custody_retained',
            dict(key=key,manifest_sha256=ref['sha256']),pointer)
        return body, raw, ref, event

    def finish(self):
        _need(self.c.in_transaction and self.c.total_changes == self.changes, 'reader_mutation')
        for sha, raw in self.private.items():
            _need(_read_bytes(self.runtime.artifacts,sha,len(raw)) == raw, 'private_changed')


def _receipt(phase,key,completed=False,original=False):
    return dict(kind='modal_runtime_witness_v2' if original else 'modal_runtime_witness_recovery_v1',
        phase=phase,key=key,private_receipts_retained=True,operational_completion=completed,
        image_qualified=False,scientific_result_accepted=False,billing_closed=False)


def _proto(api,name,raw,response=False):
    _need(len(raw) <= (graph.base.MAX_RESPONSE_BYTES if response else graph.base.MAX_REQUEST_BYTES), 'wire_bound')
    # RPC names need not equal their protobuf message names: both heartbeat
    # and disconnect return shared google.protobuf.Empty in pinned Modal1.4.2.
    from google.protobuf.message_factory import GetMessageClass
    method = api.DESCRIPTOR.services_by_name['ModalClient'].methods_by_name[name]
    descriptor = method.output_type if response else method.input_type
    return accepted._proto(GetMessageClass(descriptor),raw)


def _graph_response(api,name,raw):
    # Original recovery graph grammar parses bounded responses, then checks
    # known ACK fields. It did not require canonical/known-only response bytes.
    # Retain the original bytes in custody; stripping below is on a copy solely
    # to report unknown-field presence, never to manufacture a clean receipt.
    _need(len(raw) <= graph.base.MAX_RESPONSE_BYTES, 'wire_bound')
    from google.protobuf.message_factory import GetMessageClass
    method = api.DESCRIPTOR.services_by_name['ModalClient'].methods_by_name[name]
    cls = GetMessageClass(method.output_type)
    response = cls.FromString(raw)
    serialized = response.SerializeToString(deterministic=True)
    known = cls();known.CopyFrom(response);known.DiscardUnknownFields()
    return response, int(serialized != known.SerializeToString(deterministic=True)), int(serialized != raw)


def _schema(api):
    # Pinned witness has postponed string annotations ('bytes'). Modal1.4.2
    # SchemaRegistry treats those strings as UNKNOWN, not resolved Python bytes.
    # Source-derived fixed proto, not an SDK client or caller-supplied schema.
    return api.FunctionSchema(schema_type=api.FunctionSchema.FUNCTION_SCHEMA_V1,
        arguments=[api.ClassParameterSpec(name='payload',full_type=api.GenericPayloadType(base_type=api.PARAM_TYPE_UNKNOWN))],
        return_type=api.GenericPayloadType(base_type=api.PARAM_TYPE_UNKNOWN))


def _deployment(config, body, raw, api):
    _exact(body['detail'], ('receipts','result'))
    rows = body['detail']['receipts']; _need(type(rows) is list and 0 < len(rows) <= 64, 'deployment_count')
    state = SimpleNamespace(_api=api,_witness=config,_client_mount=None,_definition=None,_client_dependencies=None,
        _schema=_schema(api),_counts={},_graph_lookup=False,_graph_ready=False,_graph_app=None,
        _graph_function=None,_unknown=False,unknown=False)
    state._formats = MethodType(graph.RuntimeWitnessDeploymentTransport._formats,state)
    state._function = MethodType(graph.RuntimeWitnessDeploymentTransport._function,state)
    used, receipts, messages, total = set(), [], {}, 0
    unknown_count, noncanonical_count = 0, 0
    for index, row in enumerate(rows):
        _exact(row, ('ordinal','method','state','reason','request_sha256','response_size','elapsed_seconds','request_index','response_index'))
        name = row['method']; _need(type(name) is str and name in graph.base.METHODS, 'deployment_method')
        _need(type(row['ordinal']) is int and row['ordinal'] == index and row['state'] == 'response_received'
              and row['reason'] == 'bounded_response_received' and type(row['elapsed_seconds']) in (int,float)
              and math.isfinite(row['elapsed_seconds']) and 0 <= row['elapsed_seconds'] <= 60, 'deployment_receipt')
        values=[]
        for pos in (row['request_index'],row['response_index']):
            _need(type(pos) is int and 0 <= pos < len(raw) and pos not in used, 'deployment_raw_index')
            used.add(pos);values.append(raw[pos])
        request_raw,response_raw=values;total+=sum(map(len,values))
        _need(total <= graph.base.MAX_CAPTURE_BYTES and row['request_sha256'] == _sha(request_raw)
              and type(row['response_size']) is int and row['response_size'] == len(response_raw), 'deployment_byte_join')
        request = _proto(api,name,request_raw)
        response, unknown_fields, noncanonical = _graph_response(api,name,response_raw)
        unknown_count += unknown_fields;noncanonical_count += noncanonical
        _need(state._counts.get(name,0) < (16 if name in graph.base.READ_METHODS else 1), 'deployment_method_count')
        graph.base._request_policy(api,name,request)
        graph.RuntimeWitnessDeploymentTransport._graph_request(state,name,request)
        state._counts[name]=state._counts.get(name,0)+1
        _need(graph.base._ack_policy(name,request,response) is None
              and graph.RuntimeWitnessDeploymentTransport._graph_ack(state,name,response) is None, 'deployment_ack')
        receipts.append(graph.base.DeploymentReceipt(**{k:v for k,v in row.items() if k not in ('request_index','response_index')},
                         request_bytes=request_raw,response_bytes=response_raw))
        messages.setdefault(name,[]).append((request,response))
    _need(used == set(range(len(raw))), 'unattached_deployment_bytes')
    state.receipts=tuple(receipts)
    result=graph._result(config,state._graph_app,state._graph_function,state)
    _need(_same(asdict(result),body['detail']['result']), 'deployment_result')
    return result, unknown_count, noncanonical_count


def _build(reader,d):
    build=reader.body(d['build_manifest_sha256'])
    # This validates report expectations against the committed manifest; it is
    # not installed-image/import authentication or approval-body consumption.
    _exact(build, {'schema_version','kind','python_base','platform','cpu_manifest_sha256','modal_lock_sha256',
        'worker_sources','numerical_sources','implementation_sha256','oci_image_digest','deployment_configuration_sha256',
        'files','runtime_witness','witness_sources','packaged_sources',*BUILD_FLAGS})
    _need(build['schema_version'] == 2 and type(build['schema_version']) is int
          and build['kind'] == 'research-lab-modal-worker-build-inputs/v2'
          and all(type(build[k]) is int and build[k]==v for k,v in dict(worker_sources=16,numerical_sources=8,witness_sources=1,packaged_sources=17).items())
          and build['implementation_sha256']==BUILD_HELPERS and build['platform']=='linux/amd64'
          and build['python_base']=='docker.io/library/python@sha256:2ed6491b93cd49272ee6de2b5a38440c3448360322c089fc23e370722d74179d'
          and build['modal_lock_sha256']=='89bec8e97c6aca8a00550bb25c287333b2a7274eb984fcf8d6e5381dcdbbf424'
          and build['oci_image_digest'] is build['deployment_configuration_sha256'] is None
          and all(build[k] is False for k in BUILD_FLAGS)
          and _same(build['runtime_witness'],dict(path='research_lab/modal_runtime_witness.py',sha256=accepted.WITNESS_SHA256,
                      entrypoint=graph.MODULE+'.'+graph.FUNCTION,kind=accepted.reports.KIND)), 'build_manifest')
    _hash(build['cpu_manifest_sha256'])
    files=build.get('files');_need(type(files) is list and len(files)==34, 'build_inventory')
    names=[];worker={};total=0
    for row in files:
        _exact(row,('path','sha256','size_bytes'));_hash(row['sha256'])
        _need(type(row['path']) is str and len(row['path'])<=256 and type(row['size_bytes']) is int
              and 0 <= row['size_bytes'] <= 512*1024**2, 'build_row')
        names.append(row['path']);total+=row['size_bytes']
        if row['path'].startswith('worker/'):worker[row['path'][7:]]=row['sha256']
    wheels={name for name in names if re.fullmatch(r'cpu-wheels/[A-Za-z0-9_.+-]+\.whl',name)}
    _need(names==sorted(set(names)) and total<=512*1024**2 and len(wheels)==11
          and set(names)==BUILD_FIXED|wheels|{'worker/research_lab/'+n for n in accepted.reports.WORKER_SOURCES}|{'worker/research_lab/modal_runtime_witness.py'}
          and set(worker)=={'research_lab/'+n for n in accepted.reports.WORKER_SOURCES}|{'research_lab/modal_runtime_witness.py'}
          and worker.pop('research_lab/modal_runtime_witness.py')==accepted.WITNESS_SHA256, 'build_worker_sources')
    return worker


def _history(r,eid,api,lifecycle_locator):
    r.execution=eid;r.used_outcomes=set()
    old=r.meta.get(OLD['binding']+eid);b=r.meta.get(NEW['binding']+eid)
    _exact(old,('schema_version','execution_id','attempt_id','spec_id','declaration','declaration_sha256','target_sha256','import_provenance'))
    _exact(b,('schema_version','execution_id','attempt_id','original_attempt_id','spec_id','target_sha256','declaration','import_provenance','recovery_declaration','prepare_command_id'))
    d=old['declaration'];rd=b['recovery_declaration'];_exact(d,DECLARATION);_exact(rd,RECOVERY)
    _exact(d['config'],('app_name','environment_name','mode','expected_app_id','expected_function_id'))
    _need(type(old['schema_version']) is int and old['schema_version']==2 and type(b['schema_version']) is int and b['schema_version']==1
          and type(d['schema_version']) is int and d['schema_version']==2 and type(rd['schema_version']) is int and rd['schema_version']==1
          and old['execution_id']==b['execution_id']==rd['original_execution_id']==eid
          and old['attempt_id']==b['original_attempt_id']==rd['original_attempt_id']
          and old['attempt_id']!=b['attempt_id'] and old['declaration_sha256']==digest(d)
          and all(_same(old[k],b[k]) for k in ('spec_id','target_sha256','declaration','import_provenance')), 'lineage')
    _source_map(d['source_sha256'],('modal_runtime_witness_effects_v2.py','modal_runtime_witness_deployment_v1.py','modal_deployment_transport.py','modal_rpc.py'))
    _source_map(rd['source_sha256'],('modal_runtime_witness_recovery.py','modal_runtime_witness_effects_v2.py'))
    _need(rd['loop_bridge_sha256']==accepted.LOOP_SHA256, 'historical_loop_source')
    _hash(d['account_scope_sha256']);_hash(d['permission_sha256']);_hash(rd['permission_sha256'])
    target=digest(dict(account_scope_sha256=d['account_scope_sha256'],app_name=d['config']['app_name'],environment_name=d['config']['environment_name']))
    _need(target==old['target_sha256'], 'target_join')
    run=r.row('executions',eid,('id','spec_id','resource','status','investigator_id','accepted_result_id','replication_of'))
    _need(all(type(run[k]) is int and run[k]>=0 for k in ('reservation_nano_usd','original_reservation_nano_usd'))
          and (run['settled_spend_nano_usd'] is None or type(run['settled_spend_nano_usd']) is int and run['settled_spend_nano_usd']>=0)
          and type(d['reservation_nano_usd']) is int, 'financial_shape')
    spec=r.row('specifications',old['spec_id'],('id','body'))
    expected_spec=dict(schema_version=2,kind='modal_runtime_witness_v2',**{k:d[k] for k in (
        'account_scope_sha256','import_execution_id','import_manifest_sha256','recovery_manifest_sha256',
        'import_observation_id','registry_image','build_manifest_sha256','config','source_sha256')},import_provenance=old['import_provenance'])
    _need(_same(_json(spec['body']),expected_spec) and spec['id']=='spec_'+digest(expected_spec)
          and run['spec_id']==spec['id'] and run['resource']=='cpu' and run['investigator_id'] is None
          and run['replication_of'] is None and run['status']=='completed' and run['needs_reconciliation']==0, 'execution_spec')
    attempts=sorted(r.rows('attempts','execution_id=?',(eid,),3,('id','execution_id','status','worker_id')),key=lambda x:x['ordinal'])
    _need(len(attempts)==2 and [(a['id'],a['ordinal'],a['status'],a['worker_id']) for a in attempts]==[
        (old['attempt_id'],1,'failed','modal-runtime-witness-v2'),(b['attempt_id'],2,'completed','modal-witness-recovery-v1')], 'attempt_lineage')
    _need(all(type(a['reservation_nano_usd']) is int and a['reservation_nano_usd']>=0
              and type(a['settled']) is int and a['settled'] in (0,1) for a in attempts), 'financial_shape')
    _need(run['original_reservation_nano_usd']==attempts[0]['reservation_nano_usd']==d['reservation_nano_usd']
          and attempts[1]['reservation_nano_usd']==rd['reservation_nano_usd']
          and type(rd['reservation_nano_usd']) is int and rd['reservation_nano_usd']>=d['reservation_nano_usd']>0, 'original_holds')
    outs=r.rows('outcomes','attempt_id IN (?,?)',(old['attempt_id'],b['attempt_id']),64,
                ('id','attempt_id','status','receipt','artifacts','fingerprint'))
    outcomes={o['id']:o for o in outs}
    _need(all(o['anomaly']==0 for o in outs),'contradictory_outcome')
    prep=r.publication('modal.witness.v2.prepared',dict(declaration_sha256=digest(d)),dict(
        execution_id=eid,attempt_id=old['attempt_id'],spec_id=old['spec_id'],status='queued',deduplicated=False,dispatch_authorized=False),command_required=True)
    oldkey=eid+':deploy';claim=dict(key=oldkey,phase='deploy',execution_id=eid,attempt_id=old['attempt_id'])
    claimed=r.publication('modal.witness.v2.deployment_claimed',dict(execution_id=eid),claim)
    body,raw,ref,custody=r.phase(OLD,old,oldkey,claim)
    _need(ref['sha256']==rd['original_manifest_sha256'] and len(raw)==2,'original_manifest')
    _exact(body['detail'],('receipts','result'));rows=body['detail']['receipts']
    _need(body['detail']['result'] is None and type(rows) is list and len(rows)==1,'original_lookup_only')
    row=rows[0];_exact(row,('ordinal','method','state','reason','request_sha256','response_size','elapsed_seconds','request_index','response_index'))
    _need(type(row['elapsed_seconds']) in (int,float) and math.isfinite(row['elapsed_seconds']) and row['elapsed_seconds']>=30,'lookup_deadline')
    expected=dict(ordinal=0,method='AppGetByDeploymentName',state='unknown',reason='deadline_expired',request_sha256=_sha(raw[0]),
                  response_size=len(raw[1]),elapsed_seconds=row['elapsed_seconds'],request_index=0,response_index=1)
    _need(_same(row,expected),'original_lookup_receipt')
    lookup=api.AppGetByDeploymentNameRequest(name=d['config']['app_name'],environment_name=d['config']['environment_name'])
    ack=_proto(api,'AppGetByDeploymentName',raw[1],True)
    _need(raw[0]==lookup.SerializeToString(deterministic=True) and not ack.app_id and not ack.previous_app_id
          and not ack.lifecycle.ListFields() and ack.environment_name==d['config']['environment_name']
          and rd['original_request_sha256']==_sha(raw[0]) and rd['original_response_sha256']==_sha(raw[1]), 'original_lookup_bytes')
    _,uncertain=r.outcome(outcomes,old['attempt_id'],oldkey,'uncertain',_receipt('deploy',oldkey,original=True),ref,command='witness-v2-outcome:'+oldkey)
    recon_receipt=dict(kind='root_verified_read_only_witness_failure_v1',original_manifest_sha256=ref['sha256'],
        original_request_sha256=_sha(raw[0]),original_response_sha256=_sha(raw[1]),lookup_only=True,late_absence_is_historical=True,
        original_dispatcher_stopped=True,original_client_closed=True,operational_failure=True,billing_closed=False,recovery_authorized=False)
    oid,reconciled=r.outcome(outcomes,old['attempt_id'],oldkey,'failed',recon_receipt,ref,kind='attempt.reconciled',command=rd['reconciliation_command_id'])
    _need(oid==rd['reconciliation_outcome_id'] and prep['seq']<claimed['seq']<custody['seq']<uncertain['seq']<reconciled['seq'],'original_order')
    stopped=r.body(rd['stopped_evidence_sha256'])
    _need(_same(stopped,dict(schema_version=1,kind='trusted_root_witness_dispatcher_stopped_v1',execution_id=eid,
        attempt_id=old['attempt_id'],manifest_sha256=ref['sha256'],dispatcher_stopped=True,client_closed=True)), 'stopped_artifact')
    admission=r.publication('modal.witness.recovery.prepared',dict(execution_id=eid,declaration_sha256=digest(rd)),dict(
        execution_id=eid,attempt_id=b['attempt_id'],status='queued',added_reservation_nano_usd=rd['reservation_nano_usd'],spec_id=b['spec_id'],dispatch_authorized=False),
        b['prepare_command_id'],command_required=True)
    scope=eid+':'+b['attempt_id'];key=scope+':deploy';claim=dict(key=key,phase='deploy',execution_id=eid,attempt_id=b['attempt_id'])
    claimed=r.publication('modal.witness.recovery.deployment_claimed',dict(execution_id=eid),claim)
    body,raw,deployed_ref,custody=r.phase(NEW,b,key,claim)
    provenance=old['import_provenance']
    _exact(provenance,('execution_id','original_attempt_id','recovery_attempt_id','app_id','image_id','account_scope_sha256',
        'environment_name','registry_image','original_manifest_sha256','recovery_manifest_sha256','observation_manifest_sha256','image_qualified'))
    _need(provenance['execution_id']==d['import_execution_id'] and provenance['original_attempt_id']!=provenance['recovery_attempt_id']
          and provenance['account_scope_sha256']==d['account_scope_sha256'] and provenance['environment_name']==d['config']['environment_name']
          and provenance['registry_image']==d['registry_image'] and provenance['original_manifest_sha256']==d['import_manifest_sha256']
          and provenance['recovery_manifest_sha256']==d['recovery_manifest_sha256'] and provenance['image_qualified'] is False,'declared_import_provenance')
    for name in ('original_manifest_sha256','recovery_manifest_sha256'):_hash(provenance[name])
    if provenance['observation_manifest_sha256'] is not None:_hash(provenance['observation_manifest_sha256'])
    config=graph.RuntimeWitnessDeploymentConfig(**d['config'],candidate_modal_image_id=provenance['image_id']);graph._validate(config)
    _need(config.mode=='create','historical_create_mode')
    deployed,unknown_graph_responses,noncanonical_graph_responses=_deployment(config,body,raw,api)
    _,deployed_event=r.outcome(outcomes,b['attempt_id'],key,'running',_receipt('deploy',key),deployed_ref)
    _need(reconciled['seq']<admission['seq']<claimed['seq']<custody['seq']<deployed_event['seq'],'deployment_order')
    nonce=r.meta.get(NEW['nonce']+scope);_exact(nonce,('nonce','prepared_sha256','deployment_manifest_sha256','app_id','function_id','definition_id'))
    _hash(nonce['nonce'])
    _need(nonce['deployment_manifest_sha256']==deployed_ref['sha256'] and all(nonce[k]==getattr(deployed,k) for k in ('app_id','function_id','definition_id')),'nonce_definition')
    prepared=r.ref(nonce['prepared_sha256'],read=True,maximum=accepted.wire.MAX_REQUEST_BYTES,media='application/octet-stream')
    _need(prepared==accepted.wire.prepare_send(deployed.function_id,nonce['nonce'].encode()),'nonce_request')
    nonce_event=r.publication('modal.witness.recovery.nonce_prepared',dict(execution_id=eid,nonce_sha256=_sha(nonce['nonce'].encode())),
        dict(execution_id=eid,prepared_sha256=nonce['prepared_sha256'],dispatch_authorized=False))
    key=scope+':send';claim=dict(key=key,phase='send',execution_id=eid,attempt_id=b['attempt_id'],request_sha256=_sha(prepared))
    send_claim=r.publication('modal.witness.recovery.rpc_claimed',dict(key=key),dict(key=key,dispatch_authorized=False))
    sent,raw,sent_ref,custody=r.phase(NEW,b,key,claim)
    _exact(sent['detail'],('receipt','transport_reason','report'));detail=sent['detail']['receipt']
    _need(type(sent['detail']['transport_reason']) is str and sent['detail']['transport_reason']=='bounded_response_received', 'send_transport_reason')
    _need(len(raw)==2 and raw[0]==prepared and sent['detail']['report'] is None,'single_send')
    ack=accepted._proto(api.FunctionMapResponse,raw[1]);accepted._id(ack.function_call_id,'fc')
    _need(len(ack.pipelined_inputs)==1 and ack.pipelined_inputs[0].idx==0 and ack.retry_policy.retries==0 and not ack.sync_client_retries_enabled,'send_ack')
    input_id=ack.pipelined_inputs[0].input_id;accepted._id(input_id,'in')
    _need(_same(detail,dict(state='accepted',request_sha256=_sha(prepared),reason='single_input_acknowledged',
        call_id=ack.function_call_id,input_id=input_id,raw_response_size=len(raw[1]))),'send_receipt')
    _,send_event=r.outcome(outcomes,b['attempt_id'],key,'running',_receipt('send',key),sent_ref)
    _need(deployed_event['seq']<nonce_event['seq']<send_claim['seq']<custody['seq']<send_event['seq'],'send_order')
    reads=r.meta.get(NEW['reads']+scope)
    _need(type(reads) is list and len(reads)==1,'prior_reads_unqualified')
    _id(reads[0]);key=scope+':read:'+reads[0]
    request=api.FunctionGetOutputsRequest(function_call_id=ack.function_call_id,max_values=2,timeout=15,last_entry_id='0-0',clear_on_success=False,start_idx=0,end_idx=0).SerializeToString(deterministic=True)
    claim=dict(key=key,phase='read',execution_id=eid,attempt_id=b['attempt_id'],request_sha256=_sha(request))
    read_claim=r.publication('modal.witness.recovery.rpc_claimed',dict(key=key),dict(key=key,dispatch_authorized=False))
    read,raw,read_ref,custody=r.phase(NEW,b,key,claim)
    _exact(read['detail'],('receipt','transport_reason','report'));_need(len(raw)==3 and raw[0]==request,'read_raw_inventory')
    _need(type(read['detail']['transport_reason']) is str and read['detail']['transport_reason']=='bounded_response_received', 'read_transport_reason')
    report_bytes=canonical_json(read['detail']['report']);worker=_build(r,d)
    contract=dict(schema=accepted.SCHEMA,bindings=dict(call_id=ack.function_call_id,input_id=input_id,expected_task_id=None),
        report_contract=dict(nonce=nonce['nonce'],worker_sources=worker,witness_sha256=accepted.WITNESS_SHA256,
                             versions=d['versions'],package_root=d['package_root']),receipt=read['detail']['receipt'],
        artifacts={name:dict(sha256=_sha(blob),size_bytes=len(blob)) for name,blob in zip(('request','response','payload','report'),(*raw,report_bytes))})
    checked=accepted.validate_accepted_read(contract_bytes=canonical_json(contract),request_bytes=raw[0],response_bytes=raw[1],payload_bytes=raw[2],report_bytes=report_bytes)
    oid,accepted_event=r.outcome(outcomes,b['attempt_id'],key,'completed',_receipt('read',key,True),read_ref,accepted_result=True)
    _need(run['accepted_result_id']==oid and send_event['seq']<read_claim['seq']<custody['seq']<accepted_event['seq'],'accepted_publication')
    allowed={OLD['binding']+eid,OLD['claim']+oldkey,OLD['result']+oldkey,NEW['binding']+eid,NEW['nonce']+scope,NEW['reads']+scope}
    for phase in ('deploy','send','read:'+reads[0]):
        allowed.update((NEW['claim']+scope+':'+phase,NEW['result']+scope+':'+phase))
    _need({k for k in r.meta if any(k==p+eid or k.startswith(p+eid+':') for p in PREFIXES)}==allowed,'extra_inventory')
    unresolved=['historical_source_execution_unqualified','import_admission_provenance_unqualified','lifecycle_origin_unqualified']
    if unknown_graph_responses:unresolved.append('unknown_graph_response_fields_uninterpreted')
    if noncanonical_graph_responses:unresolved.append('noncanonical_graph_response_encoding_retained')
    extra=set(outcomes)-r.used_outcomes
    if extra:
        for oid in extra:
            row=outcomes[oid]
            _need(row['accepted']==0 and row['anomaly']==0 and row['status'] in ('failed','completed')
                and type(row['actual_cost_nano_usd']) is int and row['actual_cost_nano_usd']>=0
                and any(base['attempt_id']==row['attempt_id'] and base['status']==row['status']
                        and base['receipt']==row['receipt'] and base['artifacts']==row['artifacts'] for k,base in outcomes.items() if k in r.used_outcomes),
                'late_outcome_unqualified')
            payload=dict(attempt_id=row['attempt_id'],status=row['status'],receipt=_json(row['receipt']),
                artifacts=[r.ref(sha) for sha in _json(row['artifacts'])],actual_cost_nano_usd=row['actual_cost_nano_usd'])
            _need(row['fingerprint']==digest(payload),'financial_outcome_fingerprint')
            events=[(ev,body) for ev,body in r.events.values() if ev['kind'] in ('attempt.outcome_recorded','attempt.reconciled')
                    and all(_same(body.get(k),v) for k,v in payload.items())
                    and type(body.get('result')) is dict and body['result'].get('outcome_id')==oid]
            _need(len(events)==1,'financial_outcome_publication')
            ev,event_body=events[0];reply=event_body['result']
            _need(reply.get('status') in ('failed','completed') and _same(reply,dict(execution_id=eid,outcome_id=oid,
                accepted=False,anomaly=False,duplicate=False,enrichment=True,status=reply['status'])),'financial_outcome_result')
            r.publication(ev['kind'],payload,reply)
            # This is a custody/publication join, not validation of cost authority
            # or of the complete historical enrichment/settlement state machine.
        unresolved.append('financial_enrichment_publication_unqualified')
    _need(all(ev['hash'] in r.used_events for ev,body in r.events.values()
              if ev['kind'] in ('attempt.outcome_recorded','attempt.reconciled')
              and body.get('attempt_id') in (old['attempt_id'],b['attempt_id'])), 'unaccounted_lineage_event')
    settled=run['settled_spend_nano_usd'] is not None or any(a['settled'] for a in attempts)
    settlement_events=[(ev,body) for ev,body in r.events.values() if ev['kind']=='execution.settled' and body.get('execution_id')==eid]
    # Settlement semantics are deliberately not certified by this consumer.
    # A retained settlement event cannot disappear merely because current
    # SQL fields were changed back; it remains an explicit obligation too.
    if settlement_events: settled=True
    if settled: unresolved.append('financial_settlement_publication_unqualified')
    else: _need(run['reservation_nano_usd']==d['reservation_nano_usd']+rd['reservation_nano_usd'],'retained_hold')
    if lifecycle_locator is not None:
        # Locator is never a boolean grant. No trusted-root publication grammar
        # is mounted yet, so even perfectly shaped registered bytes cannot pass.
        _hash(lifecycle_locator);r.ref(lifecycle_locator)
        unresolved.append('unsupported_lifecycle_origin_publication')
    return WitnessHistory(eid,target,run['accepted_result_id'],accepted_event['hash'],digest(b),digest(d['source_sha256']),
        digest(rd['source_sha256']),read_ref['sha256'],checked.runtime_sha256,run['reservation_nano_usd'],
        bool(run['reservation_nano_usd'] or not all(a['settled'] for a in attempts)),tuple(unresolved),
        unknown_graph_responses,noncanonical_graph_responses)


def classify_history(runtime, writer, *, lifecycle_origin_publication_sha256=None):
    """Consume the complete two-family inventory on the supplied transaction.

    The caller owns the actual writer/lock/source policy. Exact object/database
    checks prevent accidental foreign-connection use, not hostile-interpreter
    impersonation or proof of a mounted owner. No SQL mutation, callback, client,
    artifact registration, replay, settlement or automatic release is performed.
    Multiple prior reads are specifically unqualified by this first grammar;
    they are never ignored. All unresolved dimensions remain explicit.
    """
    code='history_unqualified'
    try:
        with SourcePhase():
            for name,sha in PINS.items():
                _need(source_hash(Path(__file__).with_name(name))==sha,'classifier_grammar_source_changed')
            r=_Reader(runtime,writer)
            bindings=[k[len(OLD['binding']):] for k in r.meta if k.startswith(OLD['binding'])]
            _need(0<len(bindings)<=MAX_EXECUTIONS,'witness_inventory_required')
            _need({k[len(NEW['binding']):] for k in r.meta if k.startswith(NEW['binding'])}==set(bindings),'orphan_recovery')
            api=accepted.wire._sdk()
            results=[]
            for eid in sorted(bindings):
                _id(eid);results.append(_history(r,eid,api,lifecycle_origin_publication_sha256))
            _need(all(any(k==p+eid or k.startswith(p+eid+':') for eid in bindings for p in PREFIXES) for k in r.meta),'orphan_inventory')
            _need(all(row['hash'] in r.used_events for row,body in r.events.values()
                      if row['kind'].startswith(('modal.witness.v2.','modal.witness.recovery.'))), 'unaccounted_family_event')
            r.finish()
            return HistoryInventory(GRAMMAR,r.head,digest(r.meta),len(r.events),len(r.private),sum(map(len,r.private.values())),tuple(results))
    except HistoryRefusal as exc: code=exc.code
    except Exception: pass
    raise HistoryRefusal(code) from None
