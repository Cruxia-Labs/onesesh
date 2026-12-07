"""Fixed candidate-image witness deployment, not import or execution authority.

Reuse the frozen bounded unary transport; do not generalize its science target.
The caller owns authenticated clients, original import provenance, durable claim,
budget and private receipt custody. No credential discovery or SDK graph input.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from . import modal_deployment_transport as base
from .contracts import ContractError

MODULE = "research_lab.modal_runtime_witness"
FUNCTION = "modal_runtime_witness"
BASE_SHA256 = "55378ae4e80cc2cf43863be5155f989fddd9f88f71f6baf94e4709a46e2cea07"
CLIENT_MOUNT = "modal-client-mount-1.4.2"
_BASE_CHECK = base.ModalDeploymentTransport._check_client
_BASE_CALL = base.ModalDeploymentTransport._call


class RuntimeWitnessDeploymentError(ContractError):
    def __init__(self, reason):
        super().__init__("Fixed witness deployment refused: " + reason)


def _need(value, reason):
    if not value:
        raise RuntimeWitnessDeploymentError(reason)


@dataclass(frozen=True, slots=True)
class RuntimeWitnessDeploymentConfig:
    app_name: str
    environment_name: str
    candidate_modal_image_id: str
    mode: str  # create (must be absent) or existing (both exact IDs required)
    expected_app_id: str | None = None
    expected_function_id: str | None = None


@dataclass(frozen=True, slots=True)
class RuntimeWitnessDeploymentResult:
    app_id: str
    function_id: str
    definition_id: str
    candidate_modal_image_id: str
    receipt_ordinals: tuple[int, ...]
    status: str = "deployment_response_received"
    image_qualified: bool = False
    deployment_qualified: bool = False
    dispatch_authorized: bool = False
    scientific_result_accepted: bool = False


def _validate(config):
    _need(type(config) is RuntimeWitnessDeploymentConfig, "config_type")
    _need(all(type(s) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", s)
              for s in (config.app_name, config.environment_name)), "explicit_names")
    _need(base._identifier(config.candidate_modal_image_id, "im"), "candidate_image_id")
    _need(type(config.mode) is str and config.mode in {"create", "existing"}, "mode")
    if config.mode == "create":
        _need(config.expected_app_id is None and config.expected_function_id is None, "create_ids")
    else:
        _need(base._identifier(config.expected_app_id, "ap")
              and base._identifier(config.expected_function_id, "fu"), "existing_ids")


def _base_source():
    path = Path(__file__).with_name("modal_deployment_transport.py")
    _need(hashlib.sha256(path.read_bytes()).hexdigest() == BASE_SHA256, "base_source_changed")


def _fields(message, names):
    return {field.name for field, _ in message.ListFields()} <= set(names.split())


class RuntimeWitnessDeploymentTransport(base.ModalDeploymentTransport):
    """Closed witness-only profile over the unchanged bounded RPC machinery.

    Only the global SDK client mount lookup is allowed; its returned ID must be
    the sole Function.mount_ids member. No mount upload/creation or secrets.
    """
    __slots__ = ("_witness", "_client_mount", "_definition", "_schema", "_client_dependencies")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Witness transport is a closed profile")

    def __init__(self, client, *, timeout_seconds=30):
        _base_source()
        self._witness, self._client_mount, self._definition, self._schema = None, None, None, None
        self._client_dependencies = None
        super().__init__(client, timeout_seconds=timeout_seconds)

    def _check_client(self):
        _need(base.ModalDeploymentTransport._check_client is _BASE_CHECK
              and base.ModalDeploymentTransport._call is _BASE_CALL, "base_methods_changed")
        _BASE_CHECK(self)

    def claim_worker_graph(self, **kwargs):
        raise RuntimeWitnessDeploymentError("science_graph_excluded")

    def claim_runtime_witness_graph(self, config):
        _validate(config)
        self._check_client()
        from .modal_runtime_witness import modal_runtime_witness
        from modal._serialization import get_callable_schema
        _need(modal_runtime_witness.__module__ == MODULE
              and modal_runtime_witness.__qualname__ == FUNCTION, "fixed_target")
        schema = get_callable_schema(modal_runtime_witness, is_web_endpoint=False)
        with self._graph_lock:  # synchronous one-use claim, never held across I/O
            _need(self._graph is None and not self.receipts and not self.unknown, "graph_already_used")
            self._witness, self._graph, self._schema = config, config, schema
            self._graph_app, self._graph_function = config.expected_app_id, config.expected_function_id

    def _formats(self, value):
        api = self._api
        return (list(value.supported_input_formats) == [api.DATA_FORMAT_PICKLE, api.DATA_FORMAT_CBOR]
                and list(value.supported_output_formats) == [api.DATA_FORMAT_CBOR])

    def _function(self, f):
        api, c = self._api, self._witness
        allowed = """module_name function_name mount_ids image_id definition_type function_type resources
            retry_policy concurrency_limit timeout_secs app_name object_dependencies block_network max_inputs
            class_parameter_info _experimental_concurrent_cancellations untrusted method_definitions_set
            autoscaler_settings function_schema mount_client_dependencies startup_timeout_secs
            supported_input_formats supported_output_formats single_use_containers implementation_name i6pn_enabled"""
        return (_fields(f, allowed)
                and f.module_name == MODULE and f.function_name == FUNCTION
                and f.implementation_name == FUNCTION and not f.i6pn_enabled
                and f.app_name == c.app_name and f.image_id == c.candidate_modal_image_id
                and f.definition_type == api.Function.DEFINITION_TYPE_FILE
                and f.function_type == api.Function.FUNCTION_TYPE_FUNCTION
                and self._client_mount is not None and list(f.mount_ids) == [self._client_mount]
                and _fields(f.resources, "milli_cpu milli_cpu_max memory_mb memory_mb_max gpu_config")
                and not f.resources.gpu_config.ListFields()
                and f.resources.milli_cpu == f.resources.milli_cpu_max == 2000
                and f.resources.memory_mb == f.resources.memory_mb_max == 2048
                and _fields(f.retry_policy, "backoff_coefficient initial_delay_ms max_delay_ms")
                and f.retry_policy.backoff_coefficient == 1 and f.retry_policy.initial_delay_ms == 1000
                and f.retry_policy.max_delay_ms == 60000 and not f.class_parameter_info.ListFields()
                and f.timeout_secs == f.startup_timeout_secs == 120
                and f.autoscaler_settings == api.AutoscalerSettings(min_containers=0, max_containers=1, buffer_containers=0)
                and f.concurrency_limit == 1 and f.single_use_containers and f.max_inputs == 1
                and f.block_network and f.untrusted and f._experimental_concurrent_cancellations
                and f.method_definitions_set and f.function_schema == self._schema and self._formats(f)
                and self._client_dependencies is not None
                and f.mount_client_dependencies == self._client_dependencies
                and list(f.object_dependencies) == [api.ObjectDependency(object_id=c.candidate_modal_image_id)])

    def _graph_request(self, name, request):
        c, api = self._witness, self._api
        # Unknown protobuf fields cannot smuggle a future route/profile option.
        known = type(request)()
        known.CopyFrom(request)
        known.DiscardUnknownFields()
        valid = c is not None and known == request
        if name in {"AppCreate", "FunctionPrecreate", "FunctionCreate", "AppPublish", "MountGetOrCreate", "ImageFromId"}:
            valid &= self._counts.get(name, 0) == 0
        if valid and name == "EnvironmentGetOrCreate":
            valid = (_fields(request, "deployment_name") and request.deployment_name == c.environment_name)
        elif valid and name == "AppGetByDeploymentName":
            valid = (_fields(request, "name environment_name") and request.name == c.app_name
                     and request.environment_name == c.environment_name)
        elif valid and name == "ImageFromId":
            valid = _fields(request, "image_id") and request.image_id == c.candidate_modal_image_id
        elif valid and name == "MountGetOrCreate":
            valid = (self._client_mount is None and _fields(request, "deployment_name namespace environment_name")
                     and request.deployment_name == CLIENT_MOUNT
                     and request.environment_name == c.environment_name
                     and request.namespace == api.DEPLOYMENT_NAMESPACE_GLOBAL)
        elif valid and name == "AppCreate":
            valid = (c.mode == "create" and self._graph_lookup and self._graph_app is None
                     and _fields(request, "description environment_name app_state")
                     and request.description == c.app_name and request.environment_name == c.environment_name
                     and request.app_state == api.APP_STATE_INITIALIZING)
        elif valid and name == "AppGetLayout":
            valid = (c.mode == "existing" and self._graph_lookup
                     and _fields(request, "app_id") and request.app_id == self._graph_app)
        elif valid and name == "AppHeartbeat":
            valid = self._graph_ready and _fields(request, "app_id") and request.app_id == self._graph_app
        elif valid and name == "FunctionPrecreate":
            valid = (self._graph_ready and _fields(request, "app_id function_name existing_function_id "
                     "function_type function_schema supported_input_formats supported_output_formats")
                     and request.app_id == self._graph_app and request.function_name == FUNCTION
                     and request.existing_function_id == (self._graph_function or "")
                     and request.function_type == api.Function.FUNCTION_TYPE_FUNCTION
                     and request.function_schema == self._schema and self._formats(request))
        elif valid and name == "FunctionCreate":
            valid = (self._graph_ready and self._graph_function is not None
                     and _fields(request, "app_id existing_function_id function")
                     and request.app_id == self._graph_app
                     and request.existing_function_id == self._graph_function and self._function(request.function))
        elif valid and name == "AppPublish":
            valid = (self._graph_ready and self._definition is not None
                     and _fields(request, "app_id name app_state function_ids definition_ids")
                     and request.app_id == self._graph_app and request.name == c.app_name
                     and request.app_state == api.APP_STATE_DEPLOYED
                     and dict(request.function_ids) == {FUNCTION: self._graph_function}
                     and dict(request.definition_ids) == {self._graph_function: self._definition})
        else:
            valid = False  # includes secrets, uploads, FunctionGet and cleanup mutation
        if not valid:
            self._unknown = True  # fence SDK cleanup and later sends, even on local mismatch
            raise RuntimeWitnessDeploymentError("witness_request_binding_mismatch")

    def _graph_ack(self, name, response):
        c = self._witness
        if name == "AppGetByDeploymentName":
            if response.app_id != (c.expected_app_id or ""):
                return "witness_app_lookup_mismatch"
            self._graph_lookup, self._graph_app = True, response.app_id or None
        elif name == "AppGetLayout":
            if (response.app_layout.class_ids
                    or dict(response.app_layout.function_ids) != {FUNCTION: c.expected_function_id}):
                return "witness_layout_mismatch"
            self._graph_ready = True
        elif name == "AppCreate":
            self._graph_app, self._graph_ready = response.app_id, True
        elif name == "MountGetOrCreate":
            self._client_mount = response.mount_id
        elif name == "ImageFromId":
            self._client_dependencies = response.metadata.image_builder_version > "2024.10"
        elif name in {"FunctionPrecreate", "FunctionCreate"}:
            if (self._graph_function is not None and response.function_id != self._graph_function
                    or response.handle_metadata.function_name != FUNCTION):
                return "witness_function_ack_mismatch"
            self._graph_function = response.function_id
            if name == "FunctionCreate":
                definition = response.handle_metadata.definition_id
                if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", definition):
                    return "witness_definition_missing"
                self._definition = definition
        return None


def _result(config, app_id, function_id, transport):
    api, receipts = transport._api, transport.receipts
    _need(not transport.unknown and receipts and all(r.state == "response_received" for r in receipts),
          "unsuccessful_transport")
    def one(name):
        found = [r for r in receipts if r.method == name]
        _need(len(found) == 1, "receipt_cardinality")
        return found[0]
    created = one("FunctionCreate")
    request = api.FunctionCreateRequest.FromString(created.request_bytes)
    response = api.FunctionCreateResponse.FromString(created.response_bytes)
    precreated = one("FunctionPrecreate")
    pre = api.FunctionPrecreateRequest.FromString(precreated.request_bytes)
    pre_ack = api.FunctionPrecreateResponse.FromString(precreated.response_bytes)
    publish = api.AppPublishRequest.FromString(one("AppPublish").request_bytes)
    lookup = api.AppGetByDeploymentNameResponse.FromString(one("AppGetByDeploymentName").response_bytes)
    observed = (lookup.app_id if config.mode == "existing"
                else api.AppCreateResponse.FromString(one("AppCreate").response_bytes).app_id)
    definition = response.handle_metadata.definition_id
    _need(base._identifier(app_id, "ap") and base._identifier(function_id, "fu")
          and app_id == observed == pre.app_id == request.app_id == publish.app_id == transport._graph_app
          and function_id == response.function_id == pre_ack.function_id == transport._graph_function
          and definition == transport._definition
          and dict(publish.function_ids) == {FUNCTION: function_id}
          and dict(publish.definition_ids) == {function_id: definition}
          and transport._function(request.function), "sdk_receipt_identity_mismatch")
    return RuntimeWitnessDeploymentResult(app_id, function_id, definition, config.candidate_modal_image_id,
                                          tuple(r.ordinal for r in receipts))


async def deploy_fresh_runtime_witness(config, *, transport):
    """Deploy a fresh fixed graph. Always retain receipts in caller finally.

    Candidate image provenance must be checked against the caller's original
    durable import receipts before this call. No import qualification is claimed.
    Public SDK git inspection/output require an isolated non-repository CWD and
    private output handling. Git metadata is refused, never silently stripped.
    """
    _validate(config)
    _need(type(transport) is RuntimeWitnessDeploymentTransport, "exact_transport_required")
    _base_source()
    transport.claim_runtime_witness_graph(config)  # synchronous, before first await
    from .modal_runtime_witness import modal_runtime_witness
    import modal
    image = modal.Image.from_id(config.candidate_modal_image_id)  # no client override
    app = modal.App(config.app_name, include_source=False)
    function = app.function(
        image=image, secrets=[], cpu=(2, 2), memory=(2048, 2048), timeout=120, startup_timeout=120,
        gpu=None, min_containers=0, buffer_containers=0, max_containers=1, retries=0, serialized=False,
        include_source=False, enable_memory_snapshot=False, single_use_containers=True,
        block_network=True, restrict_modal_access=True, is_generator=False, i6pn=False,
        _experimental_restrict_output=True,
    )(modal_runtime_witness)
    await app.deploy.aio(client=transport.client, environment_name=config.environment_name, strategy="rolling")
    return _result(config, app.app_id, function.object_id, transport)
