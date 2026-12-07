"""Bounded Modal 1.4.2 protobuf transport, not durable dispatch authority.

An already authenticated client is supplied by the coordinator. Importing this
module neither imports Modal nor discovers credentials. Each method makes at
most one RPC with retries disabled. The caller must durably own a send BEFORE
awaiting it, retain private receipts, and reconcile uncertainty; calling this
class twice can dispatch twice. No public spawn/get, blob download, generic
deserialization, FunctionPutInputs fallback, or application retry is used.

``raw_response`` is the unmodified returned protobuf's SerializeToString output
(including unknown fields), NOT a claim about original HTTP/2 wire ordering.
It can contain credentials/JWTs or serialized exceptions: keep it private.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
from importlib import metadata
import math
import os
import re
import time
from typing import Literal

from .contracts import ContractError
from .modal_wire import MAX_WIRE_PAYLOAD, decode_return_bytes, encode_arguments

SDK_VERSION = "1.4.2"
PROTO_SHA256 = "1b01ed5381f4d7bb510afb2299bce63f641af781a02ed220bc968a4b8a372e5a"
MAX_REQUEST_BYTES = MAX_WIRE_PAYLOAD + 1024
MAX_ACK_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 60.0


class ModalCompatibilityError(ContractError):
    """The explicitly qualified SDK/protobuf shape is unavailable."""


@dataclass(frozen=True, slots=True)
class SendReceipt:
    state: Literal["accepted", "unknown"]
    request_sha256: str
    reason: str
    call_id: str | None = None
    input_id: str | None = None
    raw_response: bytes | None = field(default=None, repr=False)
    raw_response_size: int | None = None


@dataclass(frozen=True, slots=True)
class OutputReceipt:
    state: Literal["pending", "completed", "failed", "unknown"]
    call_id: str
    input_id: str
    request_sha256: str
    reason: str
    task_id: str | None = None
    provider_status: int | None = None
    data_format: int | None = None
    num_unfinished_inputs: int | None = None
    raw_response: bytes | None = field(default=None, repr=False)
    raw_response_size: int | None = None
    payload: bytes | None = field(default=None, repr=False)


class ModalRpcCancelled(asyncio.CancelledError):
    """Cancellation remains cancellation, with an explicitly unknown outcome."""

    def __init__(self, receipt: SendReceipt | OutputReceipt):
        super().__init__("Modal RPC cancelled; external outcome unknown")
        self.receipt = receipt


def _sdk():
    # Lazy and exact; do not import Modal's client/config or try another SDK.
    try:
        if metadata.version("modal") != SDK_VERSION:
            raise ModalCompatibilityError("Modal SDK must be exactly 1.4.2")
        from modal_proto import api_pb2
    except (ImportError, metadata.PackageNotFoundError):
        raise ModalCompatibilityError("Qualified Modal SDK is unavailable") from None
    if hashlib.sha256(api_pb2.DESCRIPTOR.serialized_pb).hexdigest() != PROTO_SHA256:
        raise ModalCompatibilityError("Modal protobuf schema is not qualified")
    return api_pb2


def _id(value, prefix):
    if type(value) is not str or re.fullmatch(prefix + r"-[A-Za-z0-9_-]{1,120}", value) is None:
        raise ContractError("Invalid Modal " + prefix + " identifier")
    return value


def _maybe_id(value, prefix):
    try:
        return _id(value, prefix)
    except ContractError:
        return None


def _timeout(value):
    if type(value) not in (float, int) or not math.isfinite(value) or not 0 < value <= MAX_TIMEOUT_SECONDS:
        raise ContractError("RPC timeout must be finite and within (0, 60] seconds")
    return float(value)


def _message(api, function_id, request_bytes):
    return api.FunctionMapRequest(
        function_id=_id(function_id, "fu"),
        function_call_type=api.FUNCTION_CALL_TYPE_UNARY,
        function_call_invocation_type=api.FUNCTION_CALL_INVOCATION_TYPE_ASYNC,
        pipelined_inputs=[api.FunctionPutInputsItem(
            idx=0, input=api.FunctionInput(
                args=encode_arguments(request_bytes), data_format=api.DATA_FORMAT_CBOR,
            ),
        )],
    )


def prepare_send(function_id: str, request_bytes: bytes) -> bytes:
    """Prepare exact request identity before the caller commits send ownership."""
    return _message(_sdk(), function_id, request_bytes).SerializeToString(deterministic=True)


def _prepared(api, serialized_request):
    from google.protobuf.message import DecodeError

    if type(serialized_request) is not bytes or not 0 < len(serialized_request) <= MAX_REQUEST_BYTES:
        raise ContractError("Invalid or oversized prepared Modal request")
    request = api.FunctionMapRequest()
    try:
        request.ParseFromString(serialized_request)
        if len(request.pipelined_inputs) != 1:
            raise ValueError
        args = request.pipelined_inputs[0].input.args
        if args[:2] != b"\x82\x81" or args[-1:] != b"\xa0":
            raise ValueError
        payload = decode_return_bytes(args[2:-1])
        expected = _message(api, request.function_id, payload)
        # Rebuilding rejects extra known/unknown fields, duplicate wire fields,
        # different index/type/format, blob/method routes and noncanonical bytes.
        if expected.SerializeToString(deterministic=True) != serialized_request:
            raise ValueError
    except (ValueError, TypeError, IndexError, DecodeError):
        raise ContractError("Prepared request is not the fixed unary CBOR contract") from None
    return request


def _raw(response, expected_type, maximum):
    if type(response) is not expected_type:
        return None, None, "response_type_mismatch"
    size = response.ByteSize()
    if size > maximum:
        return None, size, "response_size_exceeded"
    raw = response.SerializeToString()
    if len(raw) != size:
        return None, size, "response_size_changed"
    return raw, size, None


class ModalRpc:
    """One-shot transport over an injected, already-open authenticated client.

    This class cannot prove authentication or deployment retry configuration.
    Those are coordinator/qualification responsibilities, not test-stub claims.
    Methods do not retain client credentials in a receipt or log exception text.
    """

    def __init__(self, client):
        self._client = client

    prepare_send = staticmethod(prepare_send)

    def _method(self, name):
        client = self._client
        # SDK UnaryUnaryWrapper.direct would rediscover credentials on snapshot.
        if getattr(client, "_snapshotted", False) is not False:
            raise ModalCompatibilityError("Snapshotted clients must be qualified anew")
        owner_pid = getattr(client, "_owner_pid", None)
        if owner_pid is not None and owner_pid != os.getpid():
            raise ModalCompatibilityError("Client belongs to another process")
        method = getattr(client.stub, name, None)
        if not callable(method):
            raise ModalCompatibilityError("Required raw Modal RPC is unavailable")
        owner = getattr(method, "client", client)
        if owner is not client:
            raise ModalCompatibilityError("RPC wrapper has a different client")
        return method

    async def send_once(self, function_id: str, request_bytes: bytes, timeout_seconds: float) -> SendReceipt:
        """Convenience only: caller still needs durable ownership before calling."""
        return await self.send_prepared(prepare_send(function_id, request_bytes), timeout_seconds)

    async def send_prepared(self, serialized_request: bytes, timeout_seconds: float, *,
                            deadline_monotonic_ns: int | None = None) -> SendReceipt:
        api = _sdk()
        request = _prepared(api, serialized_request)
        timeout = _timeout(timeout_seconds)
        method = self._method("FunctionMap")
        request_sha = hashlib.sha256(serialized_request).hexdigest()
        if deadline_monotonic_ns is not None:
            if type(deadline_monotonic_ns) is not int or deadline_monotonic_ns <= 0:
                raise ContractError("Invalid absolute Modal send deadline")
            remaining = (deadline_monotonic_ns - time.monotonic_ns()) / 1e9
            if remaining <= 0:
                return SendReceipt("unknown", request_sha, "lease_expired")
            timeout = min(timeout, remaining)
        try:
            response = await method(request, retry=None, timeout=timeout)
        except asyncio.CancelledError:
            raise ModalRpcCancelled(SendReceipt("unknown", request_sha, "rpc_cancelled")) from None
        except Exception:
            # Even an apparent rejection is not durable proof of non-execution.
            return SendReceipt("unknown", request_sha, "rpc_exception")
        raw, size, error = _raw(response, api.FunctionMapResponse, MAX_ACK_BYTES)
        if error:
            return SendReceipt("unknown", request_sha, error, raw_response_size=size)
        call_id = _maybe_id(response.function_call_id, "fc")
        item = response.pipelined_inputs[0] if len(response.pipelined_inputs) == 1 else None
        input_id = _maybe_id(item.input_id, "in") if item is not None else None
        common = dict(call_id=call_id, input_id=input_id, raw_response=raw, raw_response_size=size)
        if call_id is None or input_id is None or item.idx != 0:
            return SendReceipt("unknown", request_sha, "ack_binding_incomplete", **common)
        if response.retry_policy.retries != 0 or response.sync_client_retries_enabled:
            return SendReceipt("unknown", request_sha, "ack_retry_policy_unqualified", **common)
        return SendReceipt("accepted", request_sha, "single_input_acknowledged", **common)

    async def read_once(self, call_id: str, input_id: str, timeout_seconds: float, *,
                        expected_task_id: str | None = None) -> OutputReceipt:
        """Observe one retained output without clearing it or decoding failures.

        A failed result reports a bound provider failure, not verified scientific
        failure, accounting settlement, or proof of absence of external effects.
        A pending result means only that this read returned no terminal output;
        it does not prove a worker is running or safe to resend. The outer RPC
        deadline is at most 60s; server long-poll is at most half that deadline.
        """
        api = _sdk()
        _id(call_id, "fc")
        _id(input_id, "in")
        if expected_task_id is not None:
            _id(expected_task_id, "ta")
        timeout = _timeout(timeout_seconds)
        method = self._method("FunctionGetOutputs")
        request = api.FunctionGetOutputsRequest(
            function_call_id=call_id, max_values=2, timeout=min(25.0, timeout / 2),
            last_entry_id="0-0", clear_on_success=False, start_idx=0, end_idx=0,
        )
        request_sha = hashlib.sha256(request.SerializeToString(deterministic=True)).hexdigest()
        base = dict(call_id=call_id, input_id=input_id, request_sha256=request_sha)
        try:
            response = await method(request, retry=None, timeout=timeout)
        except asyncio.CancelledError:
            raise ModalRpcCancelled(OutputReceipt(state="unknown", reason="rpc_cancelled", **base)) from None
        except Exception:
            return OutputReceipt(state="unknown", reason="rpc_exception", **base)
        raw, size, error = _raw(response, api.FunctionGetOutputsResponse, MAX_RESPONSE_BYTES)
        base.update(raw_response=raw, raw_response_size=size)
        if error:
            return OutputReceipt(state="unknown", reason=error, **base)
        base["num_unfinished_inputs"] = response.num_unfinished_inputs
        if response.num_unfinished_inputs < 0 or list(response.idxs) not in ([], [0]):
            return OutputReceipt(state="unknown", reason="output_index_invalid", **base)
        if not response.outputs:
            return OutputReceipt(state="pending", reason="no_terminal_output", **base)
        if len(response.outputs) != 1:
            return OutputReceipt(state="unknown", reason="output_count_invalid", **base)
        item = response.outputs[0]
        task_id = _maybe_id(item.task_id, "ta")
        base.update(task_id=task_id, provider_status=item.result.status, data_format=item.data_format)
        if item.input_id != input_id or item.idx != 0 or not item.HasField("result"):
            return OutputReceipt(state="unknown", reason="output_binding_mismatch", **base)
        if expected_task_id is not None and task_id != expected_task_id:
            return OutputReceipt(state="unknown", reason="output_task_mismatch", **base)
        if item.retry_count != 0:
            return OutputReceipt(state="unknown", reason="output_retry_unqualified", **base)
        if task_id is None or response.num_unfinished_inputs != 0:
            return OutputReceipt(state="unknown", reason="terminal_binding_incomplete", **base)
        status = item.result.status
        if status in (2, 3, 4, 5, 6, 7):
            return OutputReceipt(state="failed", reason="opaque_provider_failure", **base)
        if status != api.GenericResult.GENERIC_STATUS_SUCCESS:
            return OutputReceipt(state="unknown", reason="output_status_unqualified", **base)
        if item.data_format != api.DATA_FORMAT_CBOR or item.result.WhichOneof("data_oneof") != "data":
            return OutputReceipt(state="unknown", reason="success_payload_unqualified", **base)
        # Failure metadata with SUCCESS is contradictory, never unpickle it.
        if (item.result.exception or item.result.traceback or item.result.serialized_tb
                or item.result.tb_line_cache or item.result.propagation_reason or item.result.exitcode):
            return OutputReceipt(state="unknown", reason="success_failure_metadata", **base)
        try:
            payload = decode_return_bytes(item.result.data)
        except ContractError:
            return OutputReceipt(state="unknown", reason="success_cbor_invalid", **base)
        return OutputReceipt(state="completed", reason="bound_cbor_bytes", payload=payload, **base)
