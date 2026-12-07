"""Pure, bounded historical witness byte consistency; never a custody grant.

All inputs, including contracts and source bytes, are untrusted. A successful
return proves only their internal consistency under this finite grammar. The
caller must separately authenticate actual original publications, all phases,
private artifact custody, source provenance, terminal capture and stopped-owner
evidence in its genuine writer. A constructed result or matching dictionary is
not historical proof. No Runtime, client, configuration, RPC, file or callback
is accepted. The lazy protobuf loader checks the original Modal 1.4.2 schema;
it does not import a Modal client or discover credentials.

Unknown/duplicate/noncanonical protobuf fields are refused. This is deliberately
stricter than the old live response parser, which retained unknown fields. A
refusal cannot erase old custody or imply safe retry. No source is executed by
the optional operator-return consistency check, and no terminal envelope or
exit-code semantics are invented here.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import re

from .contracts import ContractError, canonical_json
from . import modal_rpc as wire
from .modal_wire import decode_return_bytes
from . import runtime_witness_report as reports

SCHEMA = 'retained-witness-accepted-read-contract/1'
MAX_CONTRACT_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 4096
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REPORT_BYTES = 64 * 1024
MAX_TOTAL_BYTES = MAX_CONTRACT_BYTES + MAX_REQUEST_BYTES + MAX_RESPONSE_BYTES + 2 * MAX_REPORT_BYTES
MAX_SOURCE_BYTES = 64 * 1024
REFUSAL = 'Retained witness bytes refused; no historical authority or retry is granted'
OPERATOR_SHA256 = 'ecf2a68291f43531f9fcee5025a7e5c2af26c0135878b16f29dd43b1789b7922'
LAUNCHER_SHA256 = 'cf4b9c05206bfc215b97dd423712ba403c77ef919d84372e0e3c308db3041eca'
LOOP_SHA256 = '07b554d99aa3f7f4d5c13925a151523b6b2fadd0d445d777caa112cd8f547911'
WITNESS_SHA256 = '34bee33072ad67ede6b41a5c9fab085af3d86a22480a4402fde93c927857436d'
VERSIONS = {'modal': '1.4.2', 'torch': '2.10.0+cpu', 'numpy': '1.26.4'}
PACKAGE_ROOT = '/usr/local/lib/python3.12/site-packages/research_lab'


class RetainedWitnessRefusal(ContractError):
    """Constant, context-free diagnostic: never include private input values."""


@dataclass(frozen=True, slots=True)
class ByteConsistency:
    contract_sha256: str
    request_sha256: str
    response_sha256: str
    payload_sha256: str
    report_sha256: str
    runtime_sha256: str
    total_bytes: int
    accepted_read_consistent: bool = True
    origin_authenticated: bool = False
    accepted_outcome_authenticated: bool = False
    all_phases_authenticated: bool = False
    lifecycle_closed: bool = False
    workspace_authenticated: bool = False
    configured_generation_authenticated: bool = False
    target_reusable: bool = False
    dispatch_authorized: bool = False
    retry_authorized: bool = False
    image_qualified: bool = False
    scientific_result_accepted: bool = False
    billing_closed: bool = False
    reservation_released: bool = False


@dataclass(frozen=True, slots=True)
class OperatorReturnConsistency:
    binding_sha256: str
    return_sha256: str
    operator_sha256: str
    launcher_sha256: str
    loop_sha256: str
    completed_close_payload_consistent: bool = True
    origin_authenticated: bool = False
    source_execution_authenticated: bool = False
    launcher_binding_authenticated: bool = False
    accepted_outcome_authenticated: bool = False
    process_exit_authenticated: bool = False
    lifecycle_closed: bool = False
    quiescence_established: bool = False
    target_reusable: bool = False
    dispatch_authorized: bool = False
    retry_authorized: bool = False
    image_qualified: bool = False
    scientific_result_accepted: bool = False
    billing_closed: bool = False
    reservation_released: bool = False


def _check(value):
    if not value:
        raise ValueError


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _bytes(raw, maximum):
    _check(type(raw) is bytes and 0 < len(raw) <= maximum)


def _json(raw, maximum):
    _bytes(raw, maximum)
    value = json.loads(raw)
    _check(canonical_json(value) == raw)
    return value


def _fields(value, fields):
    _check(type(value) is dict and set(value) == set(fields))


def _digest(value):
    _check(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None)


def _id(value, prefix):
    _check(type(value) is str and re.fullmatch(prefix + r'-[A-Za-z0-9_-]{1,120}', value) is not None)


def _proto(cls, raw):
    value = cls.FromString(raw)
    known = cls()
    known.CopyFrom(value)
    known.DiscardUnknownFields()
    _check(value.SerializeToString(deterministic=True) == raw == known.SerializeToString(deterministic=True))
    return value


def _validate(contract_bytes, request_bytes, response_bytes, payload_bytes, report_bytes):
    blobs = dict(request=request_bytes, response=response_bytes, payload=payload_bytes, report=report_bytes)
    for name, maximum in (('request', MAX_REQUEST_BYTES), ('response', MAX_RESPONSE_BYTES),
                          ('payload', MAX_REPORT_BYTES), ('report', MAX_REPORT_BYTES)):
        _bytes(blobs[name], maximum)
    contract = _json(contract_bytes, MAX_CONTRACT_BYTES)
    total = len(contract_bytes) + sum(map(len, blobs.values()))
    _check(total <= MAX_TOTAL_BYTES)
    _fields(contract, ('schema', 'bindings', 'report_contract', 'receipt', 'artifacts'))
    _check(contract['schema'] == SCHEMA)
    bound = contract['bindings']
    _fields(bound, ('call_id', 'input_id', 'expected_task_id'))
    _id(bound['call_id'], 'fc'); _id(bound['input_id'], 'in')
    if bound['expected_task_id'] is not None:
        _id(bound['expected_task_id'], 'ta')
    refs = contract['artifacts']
    _fields(refs, blobs)
    for name, raw in blobs.items():
        ref = refs[name]
        _fields(ref, ('sha256', 'size_bytes'))
        _digest(ref['sha256'])
        _check(type(ref['size_bytes']) is int and ref['size_bytes'] == len(raw) and ref['sha256'] == _hash(raw))
    expected_report = contract['report_contract']
    _fields(expected_report, ('nonce', 'worker_sources', 'witness_sha256', 'versions', 'package_root'))
    _digest(expected_report['nonce'])
    _check(expected_report['witness_sha256'] == WITNESS_SHA256
           and expected_report['versions'] == VERSIONS and expected_report['package_root'] == PACKAGE_ROOT)

    api = wire._sdk()
    request = api.FunctionGetOutputsRequest(function_call_id=bound['call_id'], max_values=2, timeout=15,
        last_entry_id='0-0', clear_on_success=False, start_idx=0, end_idx=0)
    # Rebuilding the exact historical recovery request rejects extra routes,
    # JWTs, explicit-default duplicates and differently encoded wire values.
    _check(request.SerializeToString(deterministic=True) == request_bytes)
    response = _proto(api.FunctionGetOutputsResponse, response_bytes)
    _check(response.num_unfinished_inputs == 0 and list(response.idxs) in ([], [0])
           and len(response.outputs) == 1 and len(response.last_entry_id) <= 4096)
    item = response.outputs[0]
    _id(item.task_id, 'ta')
    _check(item.input_id == bound['input_id'] and item.idx == 0 and item.HasField('result')
           and item.retry_count == 0 and item.data_format == api.DATA_FORMAT_CBOR
           and (bound['expected_task_id'] is None or item.task_id == bound['expected_task_id']))
    _check(all(math.isfinite(x) and x >= 0 for x in (item.input_started_at, item.output_created_at))
           and len(item.fc_trace_tag) <= 4096)
    result = item.result
    _check(result.status == api.GenericResult.GENERIC_STATUS_SUCCESS and result.WhichOneof('data_oneof') == 'data'
           and not any((result.exception, result.traceback, result.serialized_tb, result.tb_line_cache,
                        result.propagation_reason, result.exitcode)))
    _check(decode_return_bytes(result.data) == payload_bytes == report_bytes)
    report = reports.validate_remote_report(payload_bytes, **expected_report)
    _check(canonical_json(report) == report_bytes)
    expected_receipt = dict(state='completed', call_id=bound['call_id'], input_id=bound['input_id'],
        request_sha256=_hash(request_bytes), reason='bound_cbor_bytes', task_id=item.task_id,
        provider_status=api.GenericResult.GENERIC_STATUS_SUCCESS, data_format=api.DATA_FORMAT_CBOR,
        num_unfinished_inputs=0, raw_response_size=len(response_bytes))
    # Canonical byte equality distinguishes bools from integers and rejects
    # unknown/missing receipt fields without exposing their contents.
    _check(canonical_json(contract['receipt']) == canonical_json(expected_receipt))
    return ByteConsistency(_hash(contract_bytes), _hash(request_bytes), _hash(response_bytes),
        _hash(payload_bytes), _hash(report_bytes), report['runtime_sha256'], total)


def validate_accepted_read(*, contract_bytes, request_bytes, response_bytes, payload_bytes, report_bytes):
    """Check exact private bytes; caller must authenticate all supplied origins.

    Each argument must be exact immutable bytes, not protobufs/dictionaries or
    subclassed buffers. Hash references prove consistency only. Result fields
    do not authenticate an accepted result, owner, target or reusable lifetime.
    """
    try:
        return _validate(contract_bytes, request_bytes, response_bytes, payload_bytes, report_bytes)
    except Exception:
        pass
    # Raise OUTSIDE the handler: no private JSON/protobuf exception is retained
    # in __context__, in addition to suppressing chained exception display.
    raise RetainedWitnessRefusal(REFUSAL) from None


def _operator(binding_bytes, return_bytes, operator_source_bytes, launcher_source_bytes, loop_source_bytes):
    for raw, expected in ((operator_source_bytes, OPERATOR_SHA256), (launcher_source_bytes, LAUNCHER_SHA256),
                          (loop_source_bytes, LOOP_SHA256)):
        _bytes(raw, MAX_SOURCE_BYTES)
        _check(_hash(raw) == expected)
    binding = _json(binding_bytes, 4096)
    _fields(binding, ('execution_id', 'original_attempt_id', 'attempt_id'))
    for name, value in binding.items():
        _check(type(value) is str and re.fullmatch(('exec_' if name == 'execution_id' else 'attempt_') + '[0-9a-f]{32}', value))
    _check(binding['original_attempt_id'] != binding['attempt_id'])
    value = _json(return_bytes, 4096)
    expected = dict(binding, stage='returned_completed', last_observed_status='completed',
        client_close_observed=True, operational_completion=True, dispatch_authorized=False,
        retry_authorized=False, image_qualified=False, scientific_result_accepted=False,
        billing_closed=False, reservation_released=False)
    _check(canonical_json(value) == canonical_json(expected))
    return OperatorReturnConsistency(_hash(binding_bytes), _hash(return_bytes), OPERATOR_SHA256,
                                     LAUNCHER_SHA256, LOOP_SHA256)


def validate_operator_return(*, binding_bytes, return_bytes, operator_source_bytes, launcher_source_bytes, loop_source_bytes):
    """Source-pinned inner return consistency, NOT a terminal/origin verifier.

    The pinned sources do not define the outer terminal envelope. The generic
    operator's return fields are checked; the launcher source digest alone does
    NOT validate its concrete release/identity selectors. The caller must bind
    a genuine captured process result to actual launch/release/source provenance
    and accepted custody. No source bytes are imported or executed.
    """
    try:
        return _operator(binding_bytes, return_bytes, operator_source_bytes, launcher_source_bytes, loop_source_bytes)
    except Exception:
        pass
    raise RetainedWitnessRefusal(REFUSAL) from None
