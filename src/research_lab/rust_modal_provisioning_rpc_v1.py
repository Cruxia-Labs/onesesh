"""Fixed raw provisioning acquisition, not a Rust permit or financial authority.

There is no CLI, FD server or production origin constructor. The future qualified
Rust/FD caller supplies actual consumed custody; comparison metadata cannot prove
it. Credentials are explicit, never discovered. Full RPC originals are PRIVATE,
including registry-secret request bytes. Only safe_projection is public-safe.
"""
from __future__ import annotations

import asyncio
from contextvars import ContextVar
from dataclasses import dataclass
import math
import json
import os
from pathlib import Path
import re
import sys
import time
import threading

from .modal_rpc import SDK_VERSION, PROTO_SHA256, _sdk
from .rust_modal_sandbox_rpc_v1 import (ENDPOINT, PREFIX, sha, digest, identifier,
    decode, raw_object, client_reference, _check_client)
from .rust_modal_sidecar_v1 import _close_client

CONFIG_PROFILE = 'rust_modal_provisioning_rpc_config_v1'
REGISTRY_PROFILE = 'fixed_olmo_digest_only_provisioning_v2'
WORKER = ('005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker@sha256:'
          '8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d')
IMPORT_APP = "research-lab-olmo-alpha-import-v1"
RESULT_PROFILE = 'rust_modal_provisioning_result_v1'
SOURCE_FILES = ('rust_modal_provisioning_rpc_v1.py', 'rust_modal_sandbox_rpc_v1.py',
    'rust_modal_sidecar_v1.py', 'modal_rpc.py', 'modal_wire.py', 'contracts.py', '__init__.py')
METHODS = ('TokenInfoGet', 'EnvironmentGetOrCreate', 'AppGetOrCreate', 'SecretGetOrCreate', 'ImageGetOrCreate', 'ImageJoinStreaming')
OPERATIONS = {'app_create': 'AppGetOrCreate', 'registry_secret_enroll': 'SecretGetOrCreate', 'image_build_import': 'ImageGetOrCreate'}
MAX_REQUEST, MAX_RESPONSE, MAX_CAPTURE, MAX_MESSAGES = 512*1024, 1024*1024, 8*1024*1024, 64
MAX_LEASE_NS = 60_000_000_000
CONTEXT_NAMES = frozenset({'.dockerignore', 'Dockerfile', 'INPUT_SELECTION_V1.json', 'RUST_TINY_SANDBOX_CONTEXT_V1.json',
    'payload/base-runtime-v1.json', 'payload/entrypoint.py', 'payload/numerical-release-v1.json', 'payload/public-ca.pem',
    'payload/runtime-manifest-v1.json', 'payload/rust-remote-tiny-enrollment-v2.json',
    *('payload/src/research_lab/' + p for p in ('__init__.py', 'contracts.py', 'rust_tiny_local_v1.py', 'rust_tiny_bridge_v1.py',
        'rust_remote_tiny_worker_v1.py', 'rust_remote_worker_tls_v1.py', 'backends/__init__.py', 'backends/tiny_worker.py',
        'backends/tiny_revision.py', 'backends/tiny_data.py', 'backends/tiny_evaluation_check_v1.py'))})
_CALL = ContextVar('fixed_provisioning_raw_entry', default=None)
REASONS = frozenset({'pending', 'response_received', 'rpc_unknown', 'cleanup_unknown', 'source_mismatch', 'workspace_mismatch',
    'environment_refused', 'credential_expired', 'expired', 'response_refused', 'request_refused', 'duplicate_consumption', 'capacity'})


class ProvisioningRefusal(ValueError): pass
def need(ok, reason='request_refused'):
    if not ok: raise ProvisioningRefusal(reason)
def record(value):
    raw = None
    try: raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, TypeError, UnicodeError, RecursionError): pass
    need(raw is not None and 0 < len(raw) <= 16*1024*1024); return raw
def source_hashes():
    root = Path(__file__).parent
    return {name: sha((root / name).read_bytes()) for name in SOURCE_FILES}
def registry(v):
    return type(v) is str and re.fullmatch(r'[0-9]{12}\.dkr\.ecr\.us-east-2\.amazonaws\.com/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}', v) is not None and '..' not in v
def dockerfile(base):
    return ('FROM --platform=linux/amd64 ' + base + '\nCOPY --chown=0:0 payload/ /opt/research-lab/\n'
        'ENV PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 MKL_NUM_THREADS=2 CUDA_VISIBLE_DEVICES=""\n'
        'USER 65532:65532\nWORKDIR /tmp\nENTRYPOINT ["/usr/local/bin/python3.12","-I","-S","-B","/opt/research-lab/entrypoint.py","--sandbox"]\nCMD []\n').encode()


@dataclass(frozen=True, slots=True)
class Config:
    expected_workspace_name: str
    expected_workspace_id: str
    expected_client_reference_sha256: str
    account_reference: str
    builder_version: str
    base_repository_digest: str
    context_sha256: str
    context_tar_sha256: str
    context_files: dict
    source_sha256: dict

    def validate(self):
        need(all(identifier(v) for v in (self.expected_workspace_name, self.expected_workspace_id, self.account_reference)))
        need(all(digest(v) for v in (self.expected_client_reference_sha256, self.context_sha256, self.context_tar_sha256)))
        need(self.builder_version == '2025.06' and registry(self.base_repository_digest))
        need(type(self.source_sha256) is dict and set(self.source_sha256) == set(SOURCE_FILES) and all(digest(v) for v in self.source_sha256.values()))
        need(type(self.context_files) is dict)
        if not self.context_files:
            need(self.base_repository_digest == WORKER and self.context_sha256 == sha(b'{}')
                 and self.context_tar_sha256 == sha(b''))
            return self
        need(set(self.context_files) == CONTEXT_NAMES)
        total = 0
        for item in self.context_files.values():
            need(type(item) is dict and set(item) == {'sha256', 'size_bytes'} and digest(item['sha256'])
                and type(item['size_bytes']) is int and 0 <= item['size_bytes'] <= MAX_REQUEST)
            total += item['size_bytes']
        need(total <= MAX_REQUEST and self.context_files['RUST_TINY_SANDBOX_CONTEXT_V1.json']['sha256'] == self.context_sha256)
        return self


def config_document(c):
    c.validate()
    return {'schema_version': 1 if c.context_files else 2, 'profile': CONFIG_PROFILE if c.context_files else REGISTRY_PROFILE, **{k: getattr(c, k) for k in Config.__dataclass_fields__}}


def config(raw):
    v = decode(raw, MAX_REQUEST)
    need(set(v) == {'schema_version', 'profile', *Config.__dataclass_fields__} and type(v['schema_version']) is int
        and (v.pop('schema_version'), v.pop('profile')) == ((1, CONFIG_PROFILE) if v['context_files'] else (2, REGISTRY_PROFILE)))
    return Config(**v).validate()


class Prepared:
    __slots__ = ('_config', '_instrument', '_request', '_proto', '_method', '_phase', '_used', '_origin', '_expires')
    def __repr__(self): return '<PreparedProvisioning private bytes; no authority>'
    @property
    def prepared_proto_sha256(self): return sha(self._proto)
    @property
    def request_sha256(self): return sha(self._request)


def _purpose(c, i, q):
    need(type(i) is dict and set(i) in ({'schema_version', 'profile', 'purpose', 'timeout_seconds', 'maximum_request_bytes', 'maximum_response_bytes'},
        {'schema_version', 'profile', 'purpose', 'timeout_seconds', 'maximum_request_bytes', 'maximum_response_bytes', 'credential_expiry_unix_seconds'}))
    need(type(i['schema_version']) is int and i['schema_version'] == 1 and i['profile'] == 'fixed_image_provisioning_v1')
    p = i['purpose']
    need(type(p) is dict and set(p) == {'enrollment_id', 'operation', 'declaration_sha256', 'account_reference', 'workspace_id', 'sender_config_sha256', 'cost_policy_sha256'})
    need(all(digest(p[k]) for k in ('enrollment_id', 'declaration_sha256', 'sender_config_sha256', 'cost_policy_sha256')))
    need(p['operation'] in OPERATIONS and p['account_reference'] == c.account_reference and p['workspace_id'] == c.expected_workspace_id
        and p['sender_config_sha256'] == sha(record(config_document(c))))
    need(type(q['schema_version']) is int and q['schema_version'] == 1 and set(q) == {'schema_version', 'declaration'}
        and q['declaration']['operation'] == p['operation'] and sha(record(q['declaration'])) == p['declaration_sha256'])
    need(type(i['timeout_seconds']) is int and 1 <= i['timeout_seconds'] <= 3600
        and type(i['maximum_request_bytes']) is int and 0 < i['maximum_request_bytes'] <= MAX_REQUEST
        and type(i['maximum_response_bytes']) is int and 0 < i['maximum_response_bytes'] <= MAX_RESPONSE)
    return p, q['declaration']


def image_source(c):
    if c.context_files:
        return {'kind': 'context', 'context_sha256': c.context_sha256, 'base_repository_digest': c.base_repository_digest}
    return {'kind': 'registry', 'repository_digest': WORKER}


def image_request(c, app_id, secret_id, files, api):
    need(identifier(secret_id, 'st'))
    if c.context_files:
        need(type(files) is dict and set(files) == CONTEXT_NAMES)
        for name, raw in files.items():
            need(type(raw) is bytes and len(raw) == c.context_files[name]['size_bytes'] and sha(raw) == c.context_files[name]['sha256'])
        need(files['Dockerfile'] == dockerfile(c.base_repository_digest))
        commands = files['Dockerfile'].decode('ascii').splitlines()
        context = [api.ImageContextFile(filename=name, data=files[name]) for name in sorted(files)]
    else:
        need(files is None and c.base_repository_digest == WORKER)
        commands, context = ['FROM ' + WORKER], []
    return api.ImageGetOrCreateRequest(app_id=app_id, builder_version=c.builder_version, namespace=api.DEPLOYMENT_NAMESPACE_WORKSPACE,
        image=api.Image(dockerfile_commands=commands, context_files=context, gpu_config=api.GPUConfig(),
            image_registry_config=api.ImageRegistryConfig(registry_auth_type=api.REGISTRY_AUTH_TYPE_STATIC_CREDS, secret_id=secret_id)))


def _prepare(c, instrument_raw, request_raw, *, context_files=None, registry_secret=None, credential=None, api=None):
    """No client/effect. Byte inputs and binding records are comparison data only.

    credential is (selected metadata, password), supplied by future private FD
    custody, never core Request JSON. registry_secret is a separately qualified
    enrollment projection; this pure function cannot authenticate either input.
    """
    c = config(record(config_document(c)))
    i, q = decode(instrument_raw, MAX_REQUEST), decode(request_raw, MAX_REQUEST)
    p, d = _purpose(c, i, q); need(record(i) == instrument_raw and record(q) == request_raw)
    need(len(request_raw) <= i['maximum_request_bytes']); api = api or _sdk()
    if p['operation'] == 'app_create':
        need(bool(c.context_files) or d.get("app_name") == IMPORT_APP)
        need(set(d) == {'operation', 'app_name', 'environment_name'} and identifier(d['app_name']) and d['environment_name'] == 'main')
        need(credential is None and registry_secret is None and context_files is None and 'credential_expiry_unix_seconds' not in i)
        r = api.AppGetOrCreateRequest(app_name=d['app_name'], environment_name='main', object_creation_type=api.OBJECT_CREATION_TYPE_CREATE_IF_MISSING)
    elif p['operation'] == 'registry_secret_enroll':
        need(set(d) == {'operation', 'app_id', 'registry_domain', 'principal_sha256', 'credential_enrollment_sha256', 'expires_unix_seconds'}
            and identifier(d['app_id'], 'ap') and digest(d['principal_sha256']) and digest(d['credential_enrollment_sha256'])
            and d['registry_domain'] == c.base_repository_digest.split('/')[0] and registry_secret is None and context_files is None)
        need(type(credential) is tuple and len(credential) == 2)
        selected, password = credential
        need(type(selected) is dict and set(selected) == {'principal_sha256', 'credential_enrollment_sha256', 'registry_domain', 'expires_unix_seconds', 'credential_sha256'}
            and all(selected[k] == d[k] for k in selected if k != 'credential_sha256') and digest(selected['credential_sha256'])
            and type(password) is str and 16 <= len(password) <= 16384 and re.fullmatch(r'[\x21-\x7e]+', password) is not None
            and sha(password.encode()) == selected['credential_sha256'] and type(d['expires_unix_seconds']) is int
            and i.get('credential_expiry_unix_seconds') == d['expires_unix_seconds'] and d['expires_unix_seconds'] > time.time())
        r = api.SecretGetOrCreateRequest(app_id=d['app_id'], environment_name='main', object_creation_type=api.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP,
            env_dict={'REGISTRY_USERNAME': 'AWS', 'REGISTRY_PASSWORD': password})
    else:
        need(set(d) == {'operation', 'app_id', 'source', 'registry_secret_enrollment_sha256'} and identifier(d['app_id'], 'ap')
            and 'credential_expiry_unix_seconds' not in i and credential is None)
        need(d['source'] == image_source(c))
        need(type(registry_secret) is dict and set(registry_secret) == {'enrollment_sha256', 'app_id', 'secret_id', 'registry_domain', 'expires_unix_seconds'}
            and digest(registry_secret['enrollment_sha256']) and registry_secret['enrollment_sha256'] == d['registry_secret_enrollment_sha256']
            and registry_secret['app_id'] == d['app_id'] and identifier(registry_secret['secret_id'], 'st')
            and registry_secret['registry_domain'] == c.base_repository_digest.split('/')[0]
            and type(registry_secret['expires_unix_seconds']) is int and registry_secret['expires_unix_seconds'] > time.time())
        r = image_request(c, d['app_id'], registry_secret['secret_id'], context_files, api)
    raw = r.SerializeToString(deterministic=True); need(len(raw) <= min(i['maximum_request_bytes'], MAX_REQUEST if p['operation'] == 'image_build_import' else 65536))
    out = Prepared(); out._config, out._instrument, out._request, out._proto = c, i, request_raw, raw
    out._phase, out._method, out._used, out._origin = p['operation'], OPERATIONS[p['operation']], False, None
    out._expires = d['expires_unix_seconds'] if p['operation'] == 'registry_secret_enroll' else registry_secret['expires_unix_seconds'] if registry_secret else None
    return out


def prepare(c, instrument_raw, request_raw, **inputs):
    failure = None
    try: return _prepare(c, instrument_raw, request_raw, **inputs)
    except ProvisioningRefusal as error: failure = str(error)
    except Exception: failure = 'request_refused'
    raise ProvisioningRefusal(failure)


def consumed_context(prepared, value):
    need(type(value) is dict and set(value) == {'authority_generation', 'execution_id', 'attempt_id', 'worker_id', 'consumption_command_id',
        'consumption_sequence', 'request_sha256', 'instrument_sha256', 'enrollment_id', 'prepared_proto_sha256', 'exchange_nonce', 'deadline_monotonic_ns'})
    need(all(identifier(value[k]) for k in ('authority_generation', 'execution_id', 'attempt_id', 'worker_id', 'consumption_command_id'))
        and all(digest(value[k]) for k in ('request_sha256', 'instrument_sha256', 'enrollment_id', 'prepared_proto_sha256', 'exchange_nonce')))
    need(type(value['consumption_sequence']) is int and 0 < value['consumption_sequence'] < 2**63
        and type(value['deadline_monotonic_ns']) is int and 0 < value['deadline_monotonic_ns'] < 2**63
        and 0 < value['deadline_monotonic_ns'] - time.monotonic_ns() <= min(MAX_LEASE_NS, prepared._instrument['timeout_seconds']*1_000_000_000))
    need(value['request_sha256'] == sha(prepared._request) and value['instrument_sha256'] == sha(record(prepared._instrument))
        and value['enrollment_id'] == prepared._instrument['purpose']['enrollment_id'] and value['prepared_proto_sha256'] == sha(prepared._proto))
    if prepared._phase == 'image_observe':
        need(all(value[k] == v for k, v in prepared._origin['consumption'].items()))
    return dict(value)


async def _guarded_wait(client, method, coroutine, entered=False):
    call = _CALL.get(); began = False
    async def guarded():
        nonlocal began
        need(time.monotonic_ns() < call[0], 'expired')
        need(call[3] is None or time.time() < call[3], 'credential_expired')
        if entered: call[2]['rpc_entered'] = True
        began = True
        return await coroutine
    try:
        need(call is not None and method.name == PREFIX + call[1] and call[1] in METHODS)
        return await client._call_safely(guarded(), method.name)
    finally:
        if not began: coroutine.close()


def _client_type(base):
    class ProvisioningClient(base):
        async def _call_unary(self, method, r, *, timeout=None, metadata=None):
            call = _CALL.get(); need(call is not None and metadata is None and call[1] != 'ImageJoinStreaming')
            left = (call[0] - time.monotonic_ns())/1e9; need(left > 0 and (timeout is None or math.isfinite(timeout) and timeout > 0))
            return await _guarded_wait(self, method, method(r, timeout=left if timeout is None else min(left, timeout), metadata=None), True)
        def _call_stream(self, method, r, *, metadata=None):
            call = _CALL.get(); need(call is not None and call[1] == 'ImageJoinStreaming' and metadata is None)
            need(len(call) == 5 and type(call[4]) is list and not call[4])
            async def owned_stream():
                left = (call[0] - time.monotonic_ns())/1e9; need(left > 0)
                context = method.open(timeout=left, metadata=None)
                stream = await _guarded_wait(self, method, context.__aenter__(), True)
                primary = None
                try:
                    await _guarded_wait(self, method, stream.send_message(r, end=True))
                    while True:
                        try: yield await _guarded_wait(self, method, stream.__anext__())
                        except StopAsyncIteration: break
                except BaseException as error: primary = error; raise
                finally:
                    async with asyncio.timeout(1): await context.__aexit__(type(primary) if primary else None, primary, primary.__traceback__ if primary else None)
            # SDK UnaryStreamWrapper forwards yields without forwarding aclose.
            # Retain the exact inner iterator, so partial rejection closes the
            # actual grpclib context before client cleanup or returning a result.
            stream = owned_stream(); call[4].append(stream); return stream
    return ProvisioningClient


class ExchangeGuard:
    """Bounded process-local duplicate suppression, never durable send authority."""
    def __init__(self): self._seen, self._lock = set(), threading.Lock()
    def claim(self, value, phase):
        key = tuple(value[k] for k in ('authority_generation', 'attempt_id', 'consumption_command_id', 'consumption_sequence'))
        if phase == 'image_observe': key += ('read', value['exchange_nonce'])
        with self._lock:
            need(key not in self._seen, 'duplicate_consumption'); need(len(self._seen) < 1024, 'capacity'); self._seen.add(key)


class ProductionFactory:
    """Positive installed-client code, not exposed through any CLI/FD server."""
    def __init__(self, credentials):
        need(not any(k == 'modal' or k.startswith('modal.') for k in sys.modules), 'client_unavailable')
        need(set(os.environ) <= {'PATH', 'LANG', 'LC_ALL', 'PYTHONDONTWRITEBYTECODE'} and type(credentials) is dict
            and set(credentials) == {'token_id', 'token_secret'} and all(type(v) is str and re.fullmatch(r'[\x21-\x7e]{1,512}', v) for v in credentials.values()), 'client_unavailable')
        os.environ.update(MODAL_CONFIG_PATH='/dev/null', MODAL_PROFILE='default', MODAL_LOGLEVEL='ERROR')
        self.api = _sdk()
        from modal.client import _Client
        self._type, self._credentials, self.guard = _client_type(_Client), dict(credentials), ExchangeGuard()
    @property
    def token_id(self): return self._credentials['token_id']
    async def open(self):
        client = self._type(ENDPOINT, self.api.CLIENT_TYPE_CLIENT, (self._credentials['token_id'], self._credentials['token_secret']))
        try: await client._open(); _check_client(client, self.api); return client, self.api
        except BaseException: await _close_client(client); raise


async def _one(client, api, name, request, deadline, dst, bound, expires=None):
    need(name in METHODS and name != 'ImageJoinStreaming' and type(request) is getattr(api, name + 'Request'))
    dst.update(method=name, request=raw_object(request.SerializeToString(deterministic=True)), response=None, rpc_entered=False)
    _check_client(client, api); method = getattr(client.stub, name)
    need(method.client is client and method.server_url == ENDPOINT and method.name == PREFIX + name)
    token = _CALL.set((deadline, name, dst, expires))
    try:
        left = (deadline-time.monotonic_ns())/1e9; need(left > 0, 'expired')
        response = await method(request, retry=None, timeout=left)
        need(type(response) is getattr(api, name + 'Response') and response.ByteSize() <= bound, 'response_refused')
        raw = response.SerializeToString(); need(len(raw) == response.ByteSize(), 'response_refused'); dst['response'] = raw_object(raw)
        need(time.monotonic_ns() < deadline, 'expired'); return response
    finally: _CALL.reset(token)


def _build_result(response, api, builder):
    status = int(response.result.status)
    need(status in (0, api.GenericResult.GENERIC_STATUS_SUCCESS, api.GenericResult.GENERIC_STATUS_FAILURE,
        api.GenericResult.GENERIC_STATUS_TERMINATED, api.GenericResult.GENERIC_STATUS_TIMEOUT), 'response_refused')
    if status == api.GenericResult.GENERIC_STATUS_SUCCESS:
        need(response.HasField('metadata') and response.metadata.image_builder_version == builder, 'response_refused')
    return status


async def _observe(client, api, request, deadline, dst, bound, builder):
    dst.update(method='ImageJoinStreaming', request=raw_object(request.SerializeToString(deterministic=True)), responses=[], rpc_entered=False, stream_complete=False, eof_observed=False)
    _check_client(client, api); method = client.stub.ImageJoinStreaming
    need(method.client is client and method.server_url == ENDPOINT and method.name == PREFIX + 'ImageJoinStreaming')
    owned = []
    token = _CALL.set((deadline, 'ImageJoinStreaming', dst, None, owned)); stream, terminal, total = None, None, 0
    try:
        stream = method.unary_stream(request)
        async for response in stream:
            need(type(response) is api.ImageJoinStreamingResponse and response.ByteSize() <= bound
                and len(dst['responses']) < MAX_MESSAGES, 'response_refused')
            raw = response.SerializeToString(); total += len(raw); need(len(raw) == response.ByteSize() and total <= MAX_CAPTURE, 'response_refused')
            dst['responses'].append(raw_object(raw)); need(time.monotonic_ns() < deadline, 'expired')
            need(len(response.entry_id) <= 256, 'response_refused'); dst['last_entry_id'] = response.entry_id or dst.get('last_entry_id', '')
            dst['eof_observed'] |= response.eof
            status = _build_result(response, api, builder)
            if status:
                current = response.result.SerializeToString(deterministic=True)
                need(terminal is None or terminal == current, 'response_refused'); terminal = current; dst['provider_status'] = status
        dst['stream_complete'] = True
        return dst.get('provider_status', 0)
    finally:
        try:
            try:
                if stream is not None:
                    async with asyncio.timeout(1): await stream.aclose()
            finally:
                for inner in owned:
                    async with asyncio.timeout(1): await inner.aclose()
        finally: _CALL.reset(token)


def prepare_image_observation(prepared, original_result, *, last_entry_id='', api=None):
    """Comparison-only original-ACK join. Rust must authenticate retained origin."""
    need(type(prepared) is Prepared and prepared._phase == 'image_build_import' and type(original_result) is dict
        and original_result['operation'] == 'image_build_import'
        and original_result['private_original']['config_sha256'] == sha(record(config_document(prepared._config))))
    prior = original_result['private_original']['context']
    need(prior['request_sha256'] == prepared.request_sha256 and prior['instrument_sha256'] == sha(record(prepared._instrument))
        and prior['enrollment_id'] == prepared._instrument['purpose']['enrollment_id'])
    op = original_result['private_original']['operation']
    need(op['method'] == 'ImageGetOrCreate' and op['rpc_entered'] is True and op['request'] == raw_object(prepared._proto) and op['response'] is not None)
    api = api or _sdk()
    from .rust_modal_sandbox_rpc_v1 import unbase64
    raw = unbase64(op['response']['raw_base64'], MAX_RESPONSE)
    need(sha(raw) == op['response']['sha256'] and len(raw) == op['response']['size_bytes'])
    response = api.ImageGetOrCreateResponse.FromString(raw); need(identifier(response.image_id, 'im'))
    need(type(last_entry_id) is str and len(last_entry_id) <= 256)
    out = Prepared(); out._config, out._instrument, out._request = prepared._config, prepared._instrument, prepared._request
    out._method, out._phase, out._used, out._expires = 'ImageJoinStreaming', 'image_observe', False, None
    out._proto = api.ImageJoinStreamingRequest(image_id=response.image_id, timeout=55, last_entry_id=last_entry_id, include_logs_for_finished=True).SerializeToString(deterministic=True)
    out._origin = dict(image_id=response.image_id, original_prepared_proto_sha256=sha(prepared._proto), original_result_sha256=sha(record(original_result)),
        consumption={k: v for k, v in prior.items() if k not in ('prepared_proto_sha256', 'exchange_nonce', 'deadline_monotonic_ns')})
    return out


def restore_image_observation(c, instrument_raw, request_raw, original_result_raw, *, last_entry_id='', api=None):
    """Pure retained-ACK comparison, without mutation preparation or credentials.

    Rust must supply/authenticate the owned original and mint only a read probe.
    An uploaded result, parsed protobuf or returned Prepared supplies no origin.
    The original registry credential may have expired; reading its image ID does
    not recreate that credential, call ImageGetOrCreate or authorize a resend.
    """
    c = config(record(config_document(c)))
    i, q = decode(instrument_raw, MAX_REQUEST), decode(request_raw, MAX_REQUEST)
    purpose, declaration = _purpose(c, i, q)
    need(record(i) == instrument_raw and record(q) == request_raw and purpose['operation'] == 'image_build_import'
        and set(declaration) == {'operation', 'app_id', 'source', 'registry_secret_enrollment_sha256'}
        and identifier(declaration['app_id'], 'ap') and digest(declaration['registry_secret_enrollment_sha256'])
        and declaration['source'] == image_source(c)
        and 'credential_expiry_unix_seconds' not in i)
    original = decode(original_result_raw, 16*1024*1024)
    need(record(original) == original_result_raw and original.get('schema_version') == 1
        and original.get('profile') == RESULT_PROFILE and original.get('operation') == 'image_build_import')
    retained = original['private_original']
    need(retained['config_sha256'] == sha(record(config_document(c))) and retained['source_sha256'] == c.source_sha256
        and retained['sdk_version'] == SDK_VERSION and retained['proto_sha256'] == PROTO_SHA256)
    from .rust_modal_sandbox_rpc_v1 import unbase64
    selected = retained['operation']['request']
    proto = unbase64(selected['raw_base64'], MAX_REQUEST)
    need(sha(proto) == selected['sha256'] and len(proto) == selected['size_bytes'])
    api = api or _sdk(); prior = api.ImageGetOrCreateRequest.FromString(proto)
    files = {entry.filename: bytes(entry.data) for entry in prior.image.context_files}
    need(len(prior.image.context_files) == len(files))
    expected = image_request(c, declaration['app_id'], prior.image.image_registry_config.secret_id,
                             files if c.context_files or files else None, api)
    need(expected.SerializeToString(deterministic=True) == proto)
    prepared = Prepared()
    prepared._config, prepared._instrument, prepared._request, prepared._proto = c, i, request_raw, proto
    prepared._method, prepared._phase, prepared._used, prepared._origin, prepared._expires = 'ImageGetOrCreate', 'image_build_import', False, None, None
    return prepare_image_observation(prepared, original, last_entry_id=last_entry_id, api=api)


async def exchange(prepared, context, factory):
    """One process-local use; supplied context is NOT proof of Rust consumption."""
    need(type(prepared) is Prepared and not prepared._used, 'duplicate_consumption'); prepared._used = True
    c = prepared._config.validate(); value = consumed_context(prepared, context); deadline = value['deadline_monotonic_ns']
    original = {'schema_version': 1, 'profile': 'rust_modal_provisioning_original_v1', 'config_sha256': sha(record(config_document(c))),
        'context': value, 'source_sha256': None, 'sdk_version': SDK_VERSION, 'proto_sha256': PROTO_SHA256,
        'token_info': {}, 'environment': {}, 'operation': {}, 'prior_image': prepared._origin}
    result = {'schema_version': 1, 'profile': RESULT_PROFILE, 'operation': prepared._phase, 'outcome': 'uncertain', 'state': 'unknown',
        'reason': 'rpc_unknown', 'object_id': None, 'provider_status': None, 'terminal': False, 'private_original': original,
        'origin_authenticated': False, 'financial_bound': False, 'settled': False}
    client = None
    try:
        need(type(factory.guard) is ExchangeGuard); factory.guard.claim(value, prepared._phase)
        original['source_sha256'] = source_hashes(); need(original['source_sha256'] == c.source_sha256, 'source_mismatch')
        need(client_reference(factory.token_id) == c.expected_client_reference_sha256, 'workspace_mismatch')
        async with asyncio.timeout_at(deadline/1e9):
            client, api = await factory.open(); _check_client(client, api)
            token = await _one(client, api, 'TokenInfoGet', api.TokenInfoGetRequest(), deadline, original['token_info'], MAX_RESPONSE)
            need(token.token_id == factory.token_id and token.workspace_name == c.expected_workspace_name and token.workspace_id == c.expected_workspace_id,
                'workspace_mismatch')
            identity = token.WhichOneof('identity'); need(identity in ('user_identity', 'service_user_identity'), 'workspace_mismatch')
            owner = token.user_identity.user_id if identity == 'user_identity' else token.service_user_identity.service_user_id
            need(identifier(owner) and (not token.HasField('expires_at') or token.expires_at.seconds == 0 or token.expires_at.seconds > time.time()), 'workspace_mismatch')
            env = await _one(client, api, 'EnvironmentGetOrCreate', api.EnvironmentGetOrCreateRequest(deployment_name='main', object_creation_type=api.OBJECT_CREATION_TYPE_UNSPECIFIED),
                deadline, original['environment'], MAX_RESPONSE)
            need(identifier(env.environment_id, 'en') and env.metadata.name == 'main', 'environment_refused')
            if prepared._phase in ('image_build_import', 'image_observe'):
                need(env.metadata.settings.image_builder_version == c.builder_version, 'environment_refused')
            original.update(workspace_id=token.workspace_id, client_reference_sha256=client_reference(factory.token_id))
            request = getattr(api, prepared._method + 'Request').FromString(prepared._proto)
            need(request.SerializeToString(deterministic=True) == prepared._proto)
            if prepared._expires is not None:
                need(prepared._expires > time.time() + max(0, deadline-time.monotonic_ns())/1e9, 'credential_expired')
            if prepared._phase == 'image_observe':
                status = await _observe(client, api, request, deadline, original['operation'], prepared._instrument['maximum_response_bytes'], c.builder_version)
                result['object_id'] = request.image_id
            else:
                response = await _one(client, api, prepared._method, request, deadline, original['operation'], prepared._instrument['maximum_response_bytes'], prepared._expires)
                field, prefix = ('app_id', 'ap') if prepared._phase == 'app_create' else ('secret_id', 'st') if prepared._phase == 'registry_secret_enroll' else ('image_id', 'im')
                result['object_id'] = getattr(response, field); need(identifier(result['object_id'], prefix), 'response_refused')
                status = _build_result(response, api, c.builder_version) if prepared._phase == 'image_build_import' else None
            result['provider_status'] = status
            if status == 0: result.update(state='image_accepted', reason='pending')
            else:
                success = status is None or status == api.GenericResult.GENERIC_STATUS_SUCCESS
                result.update(outcome='completed' if success else 'failed', state='completed' if success else 'failed', reason='response_received', terminal=True)
    except ProvisioningRefusal as error:
        result['reason'] = str(error) if str(error) in REASONS else 'request_refused'
        result['outcome'] = 'uncertain' if original['operation'].get('rpc_entered') else 'refused'
    except (Exception, asyncio.CancelledError): result.update(outcome='uncertain', reason='rpc_unknown')
    finally:
        if client is not None and not await _close_client(client): result.update(outcome='uncertain', reason='cleanup_unknown', terminal=False)
        if time.monotonic_ns() >= deadline: result.update(outcome='uncertain', reason='expired', terminal=False)
        try: stable = original['source_sha256'] is None or source_hashes() == c.source_sha256
        except Exception: stable = False
        if not stable: result.update(outcome='uncertain', reason='source_mismatch', terminal=False)
        original['completed_monotonic_ns'] = time.monotonic_ns()
        if result['outcome'] == 'uncertain' and result['reason'] != 'pending': result.update(state='unknown', terminal=False)
    record(result)  # Private bounded caller custody, never HTTP/model output.
    return result


def safe_projection(result):
    need(result.get('profile') == RESULT_PROFILE and result.get('operation') in {*OPERATIONS, 'image_observe'}
        and result.get('outcome') in ('completed', 'failed', 'refused', 'uncertain') and result.get('reason') in REASONS
        and result.get('state') in ('unknown', 'image_accepted', 'completed', 'failed') and type(result.get('terminal')) is bool
        and (result.get('provider_status') is None or type(result['provider_status']) is int and 0 <= result['provider_status'] <= 4))
    need(result.get('object_id') is None or identifier(result['object_id']))
    return {'schema_version': 1, 'profile': RESULT_PROFILE, 'operation': result['operation'], 'outcome': result['outcome'],
        'state': result['state'], 'reason': result['reason'], 'terminal': result['terminal'], 'provider_status': result['provider_status'],
        'object_id_sha256': sha(result['object_id'].encode()) if result['object_id'] else None,
        'private_original_sha256': sha(record(result['private_original'])), 'origin_authenticated': False, 'financial_bound': False, 'settled': False}
