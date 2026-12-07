"""694 pure byte-consistency checks for whole634/663 evidence, not authority.

No transport/reader/client is constructed, called, resumed, or certified here.
The genuine owner/fence must separately join these bytes to the consumed live
task, source policy and actual writer publications. Unknown or incomplete data
is not a successful generation; retain it separately with the original codec.

Request bytes are exact closed canonical protobufs. Response bytes are parsed
as the original known descriptors while retaining unknown/noncanonical fields;
the returned hashes always identify the complete supplied bytes. Ordinals do
not prove completion timing, provider authenticity, image contents or custody.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import wraps
import hashlib
import math
from pathlib import Path

from deploy import fixed_role_generation_evidence_v2 as codec
from deploy import fixed_role_generation_read_v2 as leaf
from deploy import fixed_role_modal_deployment_v2 as deployment
from deploy import fixed_role_modal_transport_v3 as transport
from . import modal_deployment_transport as original
from .contracts import ContractError, canonical_json, digest, require
from .modal_rpc import _sdk
from .source_phase import NOFOLLOW, source_map

REFUSAL = 'Whole fixed-role generation evidence refused; preserve private custody'
MAX_FAILURE_CAPTURE = 24 * 1024 * 1024
_FAILURE_KEYS = {'schema', 'operation_id', 'phase', 'configured_request_sha256',
    'generation_input_sha256', 'identity', 'deployment_receipts', 'generation_capture_b64'}
_DEPLOYMENT_FAILURE_REASONS = frozenset({'in_flight', 'rpc_cancelled', 'deadline_expired',
    'rpc_exception', 'response_type', 'response_size', 'late_client_change',
    'ack_identifier_missing', 'ack_identifier_invalid', 'ack_image_mismatch', 'ack_function_mismatch'})
_REQUEST = transport.FixedRoleDeploymentTransport._request_check
_ACK = transport.FixedRoleDeploymentTransport._ack_check
_MATCH = leaf.FixedRoleGenerationRead._match
_HANDLE = leaf.FixedRoleGenerationRead._handle
_METHODS = (deployment.validate_request, original._request_policy, original._ack_policy,
    leaf._validate, leaf._binding, codec.restore_request, codec.restore_capture,
    codec.freeze_request, codec._receipt, codec._json, codec._bytes, codec._encoded,
    transport._closed, transport._wire)


def sources():
    """Local flat repo keys; no owner/fence import or recursive inventory."""
    names = set(deployment.SOURCES) | set(leaf.SOURCES) | {
        'deploy/fixed_role_generation_evidence_v2.py',
        'src/research_lab/fixed_role_generation_validation_v1.py'}
    return source_map(Path(__file__).absolute().parents[2], sorted(names), policy=NOFOLLOW)


def _methods():
    require(_REQUEST is transport.FixedRoleDeploymentTransport._request_check
        and _ACK is transport.FixedRoleDeploymentTransport._ack_check
        and _MATCH is leaf.FixedRoleGenerationRead._match and _HANDLE is leaf.FixedRoleGenerationRead._handle
        and _METHODS == (deployment.validate_request, original._request_policy, original._ack_policy,
            leaf._validate, leaf._binding, codec.restore_request, codec.restore_capture,
            codec.freeze_request, codec._receipt, codec._json, codec._bytes, codec._encoded,
            transport._closed, transport._wire), REFUSAL)


def _safe(function):
    @wraps(function)
    def call(*args, **kwargs):
        try:
            _methods()
            return function(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
        except BaseException as error:
            raise leaf._safe_control(error) from None
    return call


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _receipt(value, cls, *, ordinal, method, request_limit, response_limit, elapsed_limit, reason):
    require(type(value) is cls and type(value.ordinal) is int and value.ordinal == ordinal
        and type(value.method) is str and value.method == method
        and value.state == 'response_received' and value.reason == reason, REFUSAL)
    require(type(value.request_bytes) is bytes and len(value.request_bytes) <= request_limit
        and value.request_sha256 == _sha(value.request_bytes)
        and type(value.response_bytes) is bytes and len(value.response_bytes) <= response_limit
        and type(value.response_size) is int and value.response_size == len(value.response_bytes), REFUSAL)
    require(type(value.elapsed_seconds) in (int, float) and math.isfinite(value.elapsed_seconds)
        and 0 <= value.elapsed_seconds <= elapsed_limit, REFUSAL)
    return value


@dataclass(slots=True)
class _DeploymentState:
    """Only fields read/written by the two original pure graph checks."""
    _api: object
    _binding: dict
    _lookup: bool = False
    _ready: bool = False
    _mount: str | None = None
    _definition: str | None = None
    _completed: set = field(default_factory=set)


@dataclass(slots=True)
class _CurrentState:
    """Only parse/match state; deliberately has no RPC, loop, client or read_once."""
    _plan: dict
    _binding: dict
    _value: leaf.GenerationReadRequest

    def _handle(self, handle, *, optional):
        return _HANDLE(self, handle, optional=optional)


@_safe
def validate_deployment(request_bytes, receipts):
    """Recheck a complete successful634 graph, returning private typed inputs.

    receipts_sha256 commits the WHOLE canonical codec encoding (including raw
    bytes/state/timing), not634's narrower request/response-hash projection.
    Optional environment/heartbeat/cleanup calls are not invented when absent;
    every call that is present must match the original finite contract.
    """
    require(type(receipts) in (tuple, list) and 0 < len(receipts) <= original.MAX_CALLS, REFUSAL)
    receipts = tuple(receipts)
    binding = deployment.validate_request(request_bytes)
    api = _sdk()
    # RPC names do not reliably imply FooResponse classes (heartbeat/disconnect
    # use google.protobuf.Empty). Use the genuine service descriptors instead.
    from google.protobuf.message_factory import GetMessageClass
    service = api.DESCRIPTOR.services_by_name['ModalClient']
    state = _DeploymentState(api, binding)
    counts = {}; total = 0
    for index, receipt in enumerate(receipts):
        require(type(receipt) is original.DeploymentReceipt and receipt.method in transport.METHODS, REFUSAL)
        name = receipt.method
        _receipt(receipt, original.DeploymentReceipt, ordinal=index, method=name,
            request_limit=original.MAX_REQUEST_BYTES, response_limit=original.MAX_RESPONSE_BYTES,
            elapsed_limit=original.MAX_PHASE_SECONDS, reason='bounded_response_received')
        total += len(receipt.request_bytes) + len(receipt.response_bytes)
        require(total <= original.MAX_CAPTURE_BYTES, REFUSAL)
        counts[name] = counts.get(name, 0) + 1
        require(counts[name] <= (original.MAX_READ_CALLS if name == 'AppHeartbeat' else 1), REFUSAL)
        descriptor = service.methods_by_name[name]
        request_type, response_type = (GetMessageClass(descriptor.input_type), GetMessageClass(descriptor.output_type))
        request = request_type.FromString(receipt.request_bytes)
        response = response_type.FromString(receipt.response_bytes)
        transport._closed(request)
        require(transport._wire(request) == receipt.request_bytes, REFUSAL)
        # The original scoped transport strips public-SDK commit_info before
        # forwarding. A captured request containing it cannot be that request.
        if name == 'AppPublish':
            require(not request.HasField('commit_info'), REFUSAL)
        original._request_policy(api, name, request)
        _REQUEST(state, name, request)
        require(original._ack_policy(name, request, response) is None, REFUSAL)
        _ACK(state, name, response)
        state._completed.add(name)
    required = {'AppGetByDeploymentName', 'AppGetLayout', 'ImageFromId', 'MountGetOrCreate',
                'FunctionPrecreate', 'FunctionCreate', 'AppPublish'}
    require(required <= state._completed and state._definition is not None, REFUSAL)
    create = next(r for r in receipts if r.method == 'FunctionCreate')
    publish = next(r for r in receipts if r.method == 'AppPublish')
    # Reuse663's strict create/publish/optional ACK-function join, not a caller's
    # cached projection; this also ensures they can be the whole663 input.
    joined = leaf._binding(api, create, publish)
    require(joined['app_id'] == binding['app_id'] and joined['function_id'] == binding['function_id']
        and joined['app_name'] == binding['app_name'] and joined['definition_id'] == state._definition, REFUSAL)
    return dict(binding=binding, create=create, publish=publish, definition_id=state._definition,
                receipts_sha256=digest([codec._encoded(r) for r in receipts]))


@_safe
def validate_identity(identity_receipt, expected_workspace_id):
    """Reparse bounded predeployment TokenInfoGet, exposing no token/principal."""
    leaf._name(expected_workspace_id)
    receipt = _receipt(identity_receipt, leaf.GenerationReadReceipt, ordinal=0, method='TokenInfoGet',
        request_limit=leaf.MAX_REQUEST_BYTES, response_limit=leaf.MAX_RESPONSE_BYTES,
        elapsed_limit=leaf.MAX_PHASE_SECONDS, reason='bounded_response_matched')
    require(receipt.request_bytes == b'', REFUSAL)
    response = _sdk().TokenInfoGetResponse.FromString(receipt.response_bytes)
    require(response.workspace_id == expected_workspace_id
        and type(response.workspace_name) is str and 0 < len(response.workspace_name.encode('utf-8')) <= 512
        and all(char.isprintable() for char in response.workspace_name), REFUSAL)
    return dict(provider_endpoint=leaf.ENDPOINT, workspace_id=response.workspace_id,
                workspace_name=response.workspace_name, response_sha256=_sha(receipt.response_bytes))


@_safe
def validate_current(input_bytes, capture_bytes, observation, expected_workspace_id, identity_receipt):
    """Return (whole original request, independently derived663 observation).

    Both TokenInfoGet calls must name the expected stable workspace ID. Display
    names and incidental token/principal fields need not be identical over time.
    A supplied observation must match every derived field, including all false
    authority axes. It is not used to infer any response or missing receipt.
    """
    validate_identity(identity_receipt, expected_workspace_id)
    wanted = codec.restore_request(input_bytes)
    request, receipts, unknown = codec.restore_capture(capture_bytes)
    require(codec.freeze_request(request).raw == input_bytes and request == wanted
        and unknown is False and len(receipts) == len(leaf.METHODS), REFUSAL)
    plan, binding = leaf._validate(request)
    require(plan['expected_workspace_id'] == expected_workspace_id, REFUSAL)
    state = _CurrentState(plan, binding, request)
    api = _sdk(); responses = []
    service = api.DESCRIPTOR.services_by_name['ModalClient']
    from google.protobuf.message_factory import GetMessageClass
    for index, (name, receipt) in enumerate(zip(leaf.METHODS, receipts)):
        _receipt(receipt, leaf.GenerationReadReceipt, ordinal=index, method=name,
            request_limit=leaf.MAX_REQUEST_BYTES, response_limit=leaf.MAX_RESPONSE_BYTES,
            elapsed_limit=leaf.MAX_PHASE_SECONDS, reason='bounded_response_matched')
        response = GetMessageClass(service.methods_by_name[name].output_type).FromString(receipt.response_bytes)
        _MATCH(state, name, response)
        responses.append(response)
    workspace = responses[0]
    derived = dict(schema='fixed-role-generation-read-observation/2', operation_id=plan['operation_id'],
        plan_sha256=_sha(request.plan_bytes),
        observed_workspace=dict(provider_endpoint=leaf.ENDPOINT, workspace_id=workspace.workspace_id,
            workspace_name=workspace.workspace_name, response_sha256=_sha(receipts[0].response_bytes)),
        supplied_create_publish_binding=dict(binding), current_handle_definition_matched=True,
        independent_configuration_read=False, configured_image_contents_verified=False,
        supplied_binding_custody_authenticated=False, owner_lifecycle_authenticated=False,
        current_generation_qualified=False, dispatch_authorized=False,
        receipts_sha256=_sha(canonical_json([dict(ordinal=r.ordinal, method=r.method,
            request_sha256=r.request_sha256, response_sha256=_sha(r.response_bytes)) for r in receipts])))
    require(type(observation) is dict and set(observation) == set(derived), REFUSAL)
    raw = canonical_json(observation)
    require(len(raw) <= leaf.MAX_PLAN_BYTES and raw == canonical_json(derived), REFUSAL)
    return request, derived


def _hash(value):
    require(type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value), REFUSAL)
    return value


def _failure_receipt(value, cls, *, ordinal, method, request_limit, response_limit, success, reasons):
    receipt = codec._receipt(value, cls, request_limit=request_limit, response_limit=response_limit)
    require(receipt.ordinal == ordinal and receipt.method == method
        and receipt.state in {'response_received', 'unknown'}, REFUSAL)
    if receipt.state == 'response_received':
        require(receipt.reason == success and receipt.response_bytes is not None, REFUSAL)
    else:
        require(receipt.reason in reasons, REFUSAL)
        if receipt.reason == 'in_flight':
            require(receipt.response_bytes is None and receipt.response_size is None
                and receipt.elapsed_seconds == 0, REFUSAL)
    # No upper elapsed-time bound: a late actual ACK remains retainable failure
    # evidence even after cooperative cancellation's deadline. No retry grant.
    return receipt


@_safe
def validate_failure(raw, operation_id, request_sha256):
    """Parse the entire PRIVATE owner failure envelope; never qualify a result.

    Phase-zero, in-flight, malformed-semantic ACKs and late/cancelled returned
    bytes remain retainable. This does not reinterpret a partial graph as a
    successful deployment, authenticate custody, or release any one-use grant.
    The parent still joins the configured-request hash and whole input to its
    actual permits/publications. Returned dictionaries include private bodies.
    """
    leaf._name(operation_id); _hash(request_sha256)
    value = codec._json(raw, MAX_FAILURE_CAPTURE)
    require(set(value) == _FAILURE_KEYS and value['schema'] == 'fixed-role-generation-owner-failure/1'
        and value['operation_id'] == operation_id and value['configured_request_sha256'] == request_sha256
        and value['phase'] in {'identity', 'deploy', 'generation'}
        and type(value['deployment_receipts']) is list, REFUSAL)
    phase = value['phase']
    if phase != 'identity':
        require(value['identity'] is None, REFUSAL)
    if phase != 'deploy':
        require(value['deployment_receipts'] == [], REFUSAL)
    if phase != 'generation':
        require(value['generation_input_sha256'] is None and value['generation_capture_b64'] is None, REFUSAL)
    if phase == 'identity' and value['identity'] is not None:
        receipt = _failure_receipt(value['identity'], leaf.GenerationReadReceipt, ordinal=0,
            method='TokenInfoGet', request_limit=leaf.MAX_REQUEST_BYTES, response_limit=leaf.MAX_RESPONSE_BYTES,
            success='bounded_response_matched', reasons=codec._REASONS - {'bounded_response_matched'})
        require(receipt.request_bytes == b'', REFUSAL)
        if receipt.response_bytes is not None:
            _sdk().TokenInfoGetResponse.FromString(receipt.response_bytes)
    if phase == 'deploy':
        rows = value['deployment_receipts']
        require(len(rows) <= original.MAX_CALLS, REFUSAL)
        api = _sdk(); service = api.DESCRIPTOR.services_by_name['ModalClient']
        from google.protobuf.message_factory import GetMessageClass
        total = 0; counts = {}
        for index, row in enumerate(rows):
            require(type(row) is dict and row.get('method') in transport.METHODS, REFUSAL)
            name = row['method']
            receipt = _failure_receipt(row, original.DeploymentReceipt, ordinal=index, method=name,
                request_limit=original.MAX_REQUEST_BYTES, response_limit=original.MAX_RESPONSE_BYTES,
                success='bounded_response_received', reasons=_DEPLOYMENT_FAILURE_REASONS)
            counts[name] = counts.get(name, 0) + 1
            require(counts[name] <= (original.MAX_READ_CALLS if name == 'AppHeartbeat' else 1), REFUSAL)
            total += len(receipt.request_bytes) + (0 if receipt.response_bytes is None else len(receipt.response_bytes))
            require(total <= original.MAX_CAPTURE_BYTES, REFUSAL)
            descriptor = service.methods_by_name[name]
            request = GetMessageClass(descriptor.input_type).FromString(receipt.request_bytes)
            transport._closed(request)
            require(transport._wire(request) == receipt.request_bytes, REFUSAL)
            original._request_policy(api, name, request)
            if name == 'AppPublish':
                require(not request.HasField('commit_info'), REFUSAL)
            if receipt.response_bytes is not None:
                GetMessageClass(descriptor.output_type).FromString(receipt.response_bytes)
        # Do not require a successful prefix or a final unknown row: distinct
        # original SDK tasks can already be in flight when one call fails.
    if phase == 'generation':
        input_sha256, encoded = value['generation_input_sha256'], value['generation_capture_b64']
        if input_sha256 is not None:
            _hash(input_sha256)
        if encoded is not None:
            require(input_sha256 is not None, REFUSAL)
            capture = codec._bytes(encoded, codec.MAX_CAPTURE)
            request, receipts, _ = codec.restore_capture(capture)
            require(_sha(codec.freeze_request(request).raw) == input_sha256, REFUSAL)
            plan, _ = leaf._validate(request)
            require(plan['operation_id'] == operation_id, REFUSAL)
            from google.protobuf.message_factory import GetMessageClass
            service = _sdk().DESCRIPTOR.services_by_name['ModalClient']
            for index, receipt in enumerate(receipts):
                _failure_receipt(codec._encoded(receipt), leaf.GenerationReadReceipt, ordinal=index,
                    method=leaf.METHODS[index], request_limit=leaf.MAX_REQUEST_BYTES,
                    response_limit=leaf.MAX_RESPONSE_BYTES, success='bounded_response_matched',
                    reasons=codec._REASONS - {'bounded_response_matched'})
                if receipt.response_bytes is not None:
                    GetMessageClass(service.methods_by_name[receipt.method].output_type).FromString(receipt.response_bytes)
        # A bundle may be frozen before reader construction/consumption fails;
        # its SHA then exists while capture remains None. Both None is earlier.
    return value
