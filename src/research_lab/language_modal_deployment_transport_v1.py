"""Closed language-only Modal 1.4.2 deployment RPC facade, not permission.

Reuses original genuine-wrapper ownership and private receipt types. The bounded
unary loop is deliberately separate: the frozen tiny upload/Secret policy must
not be broadened. No SDK global, credential, live client or event loop is made.
"""
import asyncio
import hashlib
import json
import time

from . import modal_deployment_transport as base
from . import language_modal_deployment_v1 as definition

METHODS = tuple(n for n in base.METHODS if n not in ('AppClientDisconnect','FunctionGet')) + ('VolumeGetById',)
READ_METHODS = base.READ_METHODS | {'VolumeGetById'}
_BASE_CHECK = base.ModalDeploymentTransport._check_client
_BASE_INIT = base.ModalDeploymentTransport.__init__


def _fields(message, names): return {f.name for f,_ in message.ListFields()} <= set(names.split())


class _Stub:
    def __init__(self, owner): self._methods = {name: base._Method(owner, name) for name in METHODS}
    def __getattr__(self, name):
        if name not in self._methods: raise base.DeploymentTransportError('rpc_outside_language_profile')
        return self._methods[name]


class _Facade:
    def __init__(self, owner): self._owner, self.stub = owner, _Stub(owner)
    @property
    def _snapshotted(self): self._owner._check_client(); return False


class LanguageDeploymentTransport(base.ModalDeploymentTransport):
    """A single bounded phase. Unknown outcomes prohibit this facade's reuse.

    Source pins must come from an explicit reviewed release, not a constructor
    default. They are identity checks, not durable deployment authorization.
    """
    def __init_subclass__(cls, **kwargs): raise TypeError('Closed language transport')

    def __init__(self, client, *, expected_sources, timeout_seconds=30):
        definition.check_sources(expected_sources)
        self._expected_sources = json.loads(json.dumps(expected_sources))
        self._config = self._schema = self._definition = self._client_dependencies = None
        self._client_mount = self._enrollment_mount = self._secret = None
        self._volumes = set(); self._upload_probe = self._upload_data = False
        _BASE_INIT(self, client, timeout_seconds=timeout_seconds)
        from google.protobuf.message_factory import GetMessageClass
        service = self._api.DESCRIPTOR.services_by_name['ModalClient']
        method = service.methods_by_name['VolumeGetById']
        self._types['VolumeGetById'] = (GetMessageClass(method.input_type), GetMessageClass(method.output_type))
        wrapper = getattr(self._stub, 'VolumeGetById')
        self._methods['VolumeGetById'] = wrapper
        self._routes['VolumeGetById'] = (wrapper.server_url, wrapper.wrapped_method)
        self._facade = _Facade(self)
        self._check_client()

    def _check_client(self):
        definition.need(base.ModalDeploymentTransport.__init__ is _BASE_INIT
                        and base.ModalDeploymentTransport._check_client is _BASE_CHECK, 'base_methods')
        _BASE_CHECK(self)

    def claim_worker_graph(self, **kwargs): raise definition.LanguageDeploymentError('tiny_graph_excluded')

    def claim(self, config):
        definition.check_sources(self._expected_sources); definition.validate(config); self._check_client()
        from .language_modal_entry_v1 import modal_language_worker
        from modal._serialization import get_callable_schema
        definition.need(modal_language_worker.__module__ == definition.MODULE
                        and modal_language_worker.__qualname__ == definition.FUNCTION, 'fixed_target')
        with self._graph_lock:
            definition.need(self._graph is None and not self.receipts and not self.unknown, 'graph_consumed')
            self._graph = self._config = config
            self._schema = get_callable_schema(modal_language_worker, is_web_endpoint=False)
            self._graph_app, self._graph_function = config.expected_app_id, config.expected_function_id

    def _formats(self, message):
        return (list(message.supported_input_formats) == [self._api.DATA_FORMAT_PICKLE,self._api.DATA_FORMAT_CBOR]
                and list(message.supported_output_formats) == [self._api.DATA_FORMAT_CBOR])

    def _function(self, f):
        api, c = self._api, self._config
        allowed = '''module_name function_name implementation_name mount_ids image_id secret_ids volume_mounts
            definition_type function_type resources retry_policy concurrency_limit timeout_secs app_name object_dependencies
            max_inputs class_parameter_info _experimental_concurrent_cancellations untrusted method_definitions_set
            autoscaler_settings function_schema mount_client_dependencies startup_timeout_secs supported_input_formats
            supported_output_formats single_use_containers i6pn_enabled'''
        mounts = [self._client_mount] + ([self._enrollment_mount] if c.phase == 'B' else [])
        volume_ids = (c.asset_volume_id,c.publication_volume_id,c.scratch_volume_id) if c.phase == 'B' else ()
        volumes = [api.VolumeMount(mount_path=path,volume_id=volume,allow_background_commits=True,read_only=readonly)
                   for path,volume,readonly in ((c.asset_root,c.asset_volume_id,True),
                       (c.publication_root,c.publication_volume_id,c.role == 'reader'),
                       (c.scratch_root,c.scratch_volume_id,False))] if c.phase == 'B' else []
        # SDK dependency order is observed but has no authority; exact set and
        # cardinality prevent additional objects or hidden credentials.
        deps = [c.modal_image_id] + ([self._secret] if c.phase == 'B' else []) + list(volume_ids)
        return (_fields(f, allowed) and f.module_name == definition.MODULE and f.function_name == definition.FUNCTION
            and f.implementation_name == definition.FUNCTION and not f.i6pn_enabled
            and f.app_name == c.app_name and f.image_id == c.modal_image_id
            and f.definition_type == api.Function.DEFINITION_TYPE_FILE and f.function_type == api.Function.FUNCTION_TYPE_FUNCTION
            and all(mounts) and len(f.mount_ids) == len(mounts) and set(f.mount_ids) == set(mounts)
            and list(f.secret_ids) == ([self._secret] if c.phase == 'B' else [])
            and list(f.volume_mounts) == volumes and self._volumes == set(volume_ids)
            and f.resources == api.Resources(milli_cpu=c.cpu*1000,milli_cpu_max=c.cpu*1000,
                memory_mb=c.memory_mib,memory_mb_max=c.memory_mib,
                gpu_config=api.GPUConfig(gpu_type=c.gpu,count=1) if c.gpu else api.GPUConfig())
            and f.retry_policy == api.FunctionRetryPolicy(backoff_coefficient=1,initial_delay_ms=1000,max_delay_ms=60000)
            and not f.class_parameter_info.ListFields()
            and f.timeout_secs == f.startup_timeout_secs == c.timeout_seconds
            and f.autoscaler_settings == api.AutoscalerSettings(min_containers=0,max_containers=1,buffer_containers=0)
            and f.concurrency_limit == 1 and f.single_use_containers and f.max_inputs == 1
            and f.untrusted and f._experimental_concurrent_cancellations and f.method_definitions_set
            and f.function_schema == self._schema and self._formats(f)
            and self._client_dependencies is not None and f.mount_client_dependencies == self._client_dependencies
            and len(f.object_dependencies) == len(deps) and {x.object_id for x in f.object_dependencies} == set(deps)
            and all(_fields(x,'object_id') for x in f.object_dependencies))

    def _graph_request(self, name, r):
        c, api = self._config, self._api
        known = type(r)(); known.CopyFrom(r); known.DiscardUnknownFields()
        valid = c is not None and known == r
        if name in ('AppCreate','FunctionPrecreate','FunctionCreate','AppPublish','ImageFromId','SecretGetOrCreate'):
            valid &= self._counts.get(name,0) == 0
        if valid and name == 'EnvironmentGetOrCreate':
            valid = _fields(r,'deployment_name') and r.deployment_name == c.environment_name
        elif valid and name == 'AppGetByDeploymentName':
            valid = _fields(r,'name environment_name') and r.name == c.app_name and r.environment_name == c.environment_name
        elif valid and name == 'ImageFromId': valid = _fields(r,'image_id') and r.image_id == c.modal_image_id
        elif valid and name == 'VolumeGetById':
            valid = c.phase == 'B' and _fields(r,'volume_id') and r.volume_id in (c.asset_volume_id,c.publication_volume_id,c.scratch_volume_id) and (name,hashlib.sha256(r.SerializeToString(deterministic=True)).hexdigest()) not in self._seen
        elif valid and name == 'AppCreate':
            valid = c.phase == 'A' and self._graph_lookup and self._graph_app is None and _fields(r,'description environment_name app_state') and r.description == c.app_name and r.environment_name == c.environment_name and r.app_state == api.APP_STATE_INITIALIZING
        elif valid and name == 'AppGetLayout':
            valid = c.phase == 'B' and self._graph_lookup and _fields(r,'app_id') and r.app_id == self._graph_app
        elif valid and name == 'AppHeartbeat': valid = self._graph_ready and _fields(r,'app_id') and r.app_id == self._graph_app
        elif valid and name == 'MountPutFile':
            valid = (c.phase == 'B' and self._graph_ready and _fields(r,'sha256_hex data')
                and r.sha256_hex == c.expected_enrollment_sha256
                and ((not r.data and not self._upload_probe) or (r.data == c.enrollment_bytes and not self._upload_data)))
            if valid:
                if r.data: self._upload_data = True
                else: self._upload_probe = True
        elif valid and name == 'MountGetOrCreate':
            lookup = (self._client_mount is None and _fields(r,'deployment_name namespace environment_name')
                and r.deployment_name == 'modal-client-mount-1.4.2' and r.namespace == api.DEPLOYMENT_NAMESPACE_GLOBAL
                and r.environment_name == c.environment_name)
            upload = (c.phase == 'B' and self._graph_ready and self._enrollment_mount is None
                and _fields(r,'app_id files object_creation_type') and r.app_id == self._graph_app
                and r.object_creation_type == api.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP
                and len(r.files) == 1
                and _fields(r.files[0],'filename sha256_hex mode')
                and r.files[0].filename == str(definition.ENROLLMENT_PATH)
                and r.files[0].sha256_hex == c.expected_enrollment_sha256
                and r.files[0].mode == 0o600)
            valid = lookup or upload
        elif valid and name == 'SecretGetOrCreate':
            valid = (c.phase == 'B' and self._graph_ready and _fields(r,'app_id environment_name object_creation_type env_dict')
                and r.app_id == self._graph_app and r.environment_name == c.environment_name
                and r.object_creation_type == api.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP
                and dict(r.env_dict) == {definition.TOKEN_ENV:c.token})
        elif valid and name == 'FunctionPrecreate':
            valid = (self._graph_ready and _fields(r,'app_id function_name existing_function_id function_type function_schema supported_input_formats supported_output_formats')
                and r.app_id == self._graph_app and r.function_name == definition.FUNCTION
                and r.existing_function_id == (self._graph_function or '') and r.function_type == api.Function.FUNCTION_TYPE_FUNCTION
                and r.function_schema == self._schema and self._formats(r))
        elif valid and name == 'FunctionCreate':
            valid = (self._graph_ready and self._graph_function is not None and _fields(r,'app_id existing_function_id function')
                and r.app_id == self._graph_app and r.existing_function_id == self._graph_function and self._function(r.function))
        elif valid and name == 'AppPublish':
            valid = (self._graph_ready and self._definition is not None and _fields(r,'app_id name app_state function_ids definition_ids')
                and r.app_id == self._graph_app and r.name == c.app_name and r.app_state == api.APP_STATE_DEPLOYED
                and dict(r.function_ids) == {definition.FUNCTION:self._graph_function}
                and dict(r.definition_ids) == {self._graph_function:self._definition})
        else: valid = False
        if not valid:
            self._unknown = True
            raise definition.LanguageDeploymentError('request_binding')

    def _graph_ack(self, name, r, request):
        c = self._config
        if name == 'AppGetByDeploymentName':
            if r.app_id != (c.expected_app_id or ''): return 'app_lookup_mismatch'
            self._graph_lookup, self._graph_app = True, r.app_id or None
        elif name == 'AppGetLayout':
            if r.app_layout.class_ids or dict(r.app_layout.function_ids) != {definition.FUNCTION:c.expected_function_id}: return 'layout_mismatch'
            self._graph_ready = True
        elif name == 'AppCreate': self._graph_app, self._graph_ready = r.app_id, True
        elif name == 'ImageFromId': self._client_dependencies = r.metadata.image_builder_version > '2024.10'
        elif name == 'VolumeGetById':
            if r.volume_id != request.volume_id: return 'volume_identity_mismatch'
            self._volumes.add(r.volume_id)
        elif name == 'MountGetOrCreate':
            if request.files:
                if r.mount_id == self._client_mount: return 'mount_identity_collision'
                self._enrollment_mount = r.mount_id
            else:
                if r.mount_id == self._enrollment_mount: return 'mount_identity_collision'
                self._client_mount = r.mount_id
        elif name == 'SecretGetOrCreate': self._secret = r.secret_id
        elif name in ('FunctionPrecreate','FunctionCreate'):
            if (self._graph_function is not None and self._graph_function != r.function_id
                    or r.handle_metadata.function_name != definition.FUNCTION): return 'function_identity_mismatch'
            self._graph_function = r.function_id
            if name == 'FunctionCreate':
                value = r.handle_metadata.definition_id
                if not base.re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}', value): return 'definition_missing'
                self._definition = value
        return None

    async def _call(self, name, request, caller_timeout):
        self._check_client()
        loop = asyncio.get_running_loop()
        if self._loop is None: self._loop = loop
        task = asyncio.current_task()
        if self._loop is not loop or task is None or task.cancelling(): raise base.DeploymentTransportError('loop_or_cancellation')
        if self._unknown or len(self._receipts) >= base.MAX_CALLS or name not in METHODS: raise base.DeploymentTransportError('phase_unknown_or_exhausted')
        timeout = min(self._timeout, base.MAX_PHASE_SECONDS-(time.monotonic()-self._started))
        if caller_timeout is not None: timeout = min(timeout, base._timeout(caller_timeout))
        if timeout <= 0: raise base.DeploymentTransportError('phase_deadline_exceeded')
        req_type, resp_type = self._types[name]
        if type(request) is not req_type or request.ByteSize() > 1024**2: raise base.DeploymentTransportError('request_type_or_size')
        raw_request = request.SerializeToString(deterministic=True); request = req_type.FromString(raw_request)
        self._graph_request(name,request)
        key = (name,hashlib.sha256(raw_request).hexdigest()); count = self._counts.get(name,0)
        if (name not in READ_METHODS and key in self._seen or name in READ_METHODS and count >= base.MAX_READ_CALLS): raise base.DeploymentTransportError('repeat_outside_phase_bound')
        if self._bytes+self._reserved+len(raw_request)+base.MAX_RESPONSE_BYTES > base.MAX_CAPTURE_BYTES: raise base.DeploymentTransportError('phase_capture_bound')
        self._seen.add(key); self._counts[name] = count+1
        ordinal, started = len(self._receipts), time.monotonic()
        self._receipts.append(base.DeploymentReceipt(ordinal,name,'unknown','in_flight',key[1],raw_request))
        self._bytes += len(raw_request); self._reserved += base.MAX_RESPONSE_BYTES
        def finish(reason, raw=None, size=None):
            state = 'response_received' if reason == 'bounded_response_received' else 'unknown'
            receipt = base.DeploymentReceipt(ordinal,name,state,reason,key[1],raw_request,raw,size,time.monotonic()-started)
            self._receipts[ordinal] = receipt; self._bytes += len(raw) if raw is not None else 0
            self._reserved -= base.MAX_RESPONSE_BYTES; self._unknown |= state == 'unknown'
            return receipt
        deadline = loop.time()+timeout; scope = asyncio.timeout_at(deadline)
        try:
            async with scope: response = await self._methods[name](request,retry=None,timeout=timeout)
        except asyncio.CancelledError: raise base.DeploymentTransportCancelled(finish('rpc_cancelled')) from None
        except BaseException as error:
            receipt = finish('deadline_expired' if scope.expired() or loop.time() >= deadline else 'rpc_exception')
            if not isinstance(error,Exception): raise
            if task.cancelling(): raise base.DeploymentTransportCancelled(receipt) from None
            raise base.DeploymentTransportError(receipt.reason,receipt) from None
        size = response.ByteSize() if type(response) is resp_type else None
        raw = response.SerializeToString() if size is not None and size <= base.MAX_RESPONSE_BYTES else None
        if task.cancelling(): raise base.DeploymentTransportCancelled(finish('rpc_cancelled',raw,size))
        if scope.expired() or loop.time() >= deadline: raise base.DeploymentTransportError('deadline_expired',finish('deadline_expired',raw,size))
        if size is None or raw is None: raise base.DeploymentTransportError('response_type_or_size',finish('response_type_or_size',size=size))
        try:
            self._check_client()
            reason = base._ack_policy(name,request,response) or self._graph_ack(name,response,request)
        except BaseException as error:
            receipt = finish('late_validation_failure',raw,size)
            if not isinstance(error,Exception): raise
            raise base.DeploymentTransportError(receipt.reason,receipt) from None
        if reason: raise base.DeploymentTransportError(reason,finish(reason,raw,size))
        finish('bounded_response_received',raw,size)
        return response

    def result(self, app_id, function_id):
        c, api = self._config, self._api
        definition.check_sources(self._expected_sources); definition.validate(c)
        definition.need(not self.unknown and self.receipts and all(r.state == 'response_received' for r in self.receipts),'unknown_result')
        def one(name):
            rows = [r for r in self.receipts if r.method == name]
            definition.need(len(rows) == 1, 'receipt_cardinality'); return rows[0]
        row = one('FunctionCreate'); request = api.FunctionCreateRequest.FromString(row.request_bytes)
        response = api.FunctionCreateResponse.FromString(row.response_bytes)
        pre = api.FunctionPrecreateRequest.FromString(one('FunctionPrecreate').request_bytes)
        pub = api.AppPublishRequest.FromString(one('AppPublish').request_bytes)
        observed = (api.AppCreateResponse.FromString(one('AppCreate').response_bytes).app_id if c.phase == 'A'
                    else api.AppGetByDeploymentNameResponse.FromString(one('AppGetByDeploymentName').response_bytes).app_id)
        definition.need(app_id == observed == self._graph_app == request.app_id == pre.app_id == pub.app_id
            and function_id == self._graph_function == request.existing_function_id == response.function_id
            and response.handle_metadata.definition_id == self._definition and self._function(request.function)
            and dict(pub.function_ids) == {definition.FUNCTION:function_id}
            and dict(pub.definition_ids) == {function_id:self._definition}, 'receipt_join')
        return definition.LanguageDeploymentResult(c.phase,c.role,app_id,function_id,self._definition,c.modal_image_id,
            definition.plan_sha256(c),c.expected_enrollment_sha256,tuple(r.ordinal for r in self.receipts))
