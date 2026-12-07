"""Finite sync observer bridge to an existing authenticated Modal client loop.

The coordinator supplies both client and owning, already-running event loop.
They are a trusted enrollment boundary, not credentials discovered or attested
here. This module creates neither. A synchronous service worker may call the
observer directly; an async caller must put acceptance.observe in a worker
thread while the client loop runs. Calling from ANY running-loop thread is
refused rather than attempting nested loops or risking a same-loop deadlock.

Only retained ACK/call/input custody and a bounded terminal transport response
become observations. Deployment/account/image fields come from the explicit
enrollment: FunctionGetOutputs does not echo or attest them. Successful worker
bytes must be the exact seven-field JSON return contract; this is still not
numerical verification or cost settlement. Pending/uncertain reads have no
invented task or terminal facts. No deployed worker or release is activated by
constructing this adapter, and its complete deployment closure needs review.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import CancelledError, TimeoutError as FutureTimeout
import json
import math
import re
import threading

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .modal_readback import BoundReadback, ModalReadback
from .modal_rpc import MAX_TIMEOUT_SECONDS, ModalRpc, OutputReceipt
from .remote_acceptance import (MAX_EVIDENCE_BYTES, RETURN_FIELDS, SUBMISSION,
                                ProviderObservation, RemoteAcceptance, SourcePinnedObserver)
from .runtime import Runtime

MAX_RETURN_BYTES = 4096
_READBACK_INIT = ModalReadback.__init__
_READBACK_READ = ModalReadback.read_submission_once
_RPC_READ = ModalRpc.read_once


class ModalObservationUnavailable(ContractError):
    """No acceptance facts; optional private custody is not a public payload.

Direct callers may retain ``readback`` privately. The existing source-pinned
acceptance facade normalizes exceptions, so it does not promise persistence of
unaccepted reads. A timeout/cancellation requests cancellation, not proof that
the read never ran or has already stopped. It never authorizes a resend.
    """

    def __init__(self, reason, readback=None):
        super().__init__("Modal observation unavailable: " + reason)
        self.reason = reason
        self.readback = readback
        self.dispatch_authorized = False
        self.reservation_released = False


def _return_binding(payload, intent):
    require(type(payload) is bytes and 0 < len(payload) <= MAX_RETURN_BYTES,
            "Bounded worker return bytes required")
    try:
        value = json.loads(payload.decode("utf-8"))
        require(type(value) is dict and set(value) == RETURN_FIELDS
                and canonical_json(value) == payload,
                "Exact canonical worker return required")
        require(type(value["schema_version"]) is int and value["schema_version"] == 1,
                "Worker return schema is unqualified")
        for key in RETURN_FIELDS - {"schema_version", "binding_id"}:
            require_digest(value[key])
        require(value["binding_id"] == intent["binding_id"]
                and value["request_sha256"] == intent["request"]["request_sha256"]
                and value["release_sha256"] == digest(intent["release"]),
                "Worker return does not bind the original intent")
    except (ValueError, TypeError, KeyError, RecursionError, UnicodeError):
        raise ContractError("Worker return is not the exact original seven-field contract") from None
    return value


class ModalObserver:
    """Closed composition over one client loop and one exact acceptance object.

SourcePinnedObserver inspects vars(implementation), so this class deliberately
has a dict; ordinary attribute assignment is blocked, not a Python sandbox.
The private one-time bind resolves the observer/acceptance constructor cycle.
    """

    def __setattr__(self, name, value):
        raise ContractError("Modal observer bindings are immutable")

    def __init__(self, runtime, rpc, loop, *, rpc_timeout_seconds, wait_timeout_seconds):
        require(type(self) is ModalObserver and type(runtime) is Runtime and type(rpc) is ModalRpc,
                "Exact Modal observer collaborators required")
        require(isinstance(loop, asyncio.AbstractEventLoop) and loop.is_running() and not loop.is_closed(),
                "An existing running Modal client loop is required")
        for value in (rpc_timeout_seconds, wait_timeout_seconds):
            require(type(value) in (int, float) and math.isfinite(value) and 0 < value <= MAX_TIMEOUT_SECONDS,
                    "Finite observer deadlines within (0, 60] seconds required")
        require(rpc_timeout_seconds <= wait_timeout_seconds, "Observer wait must cover the RPC deadline")
        for name, value in dict(_runtime=runtime, _rpc=rpc, _client=rpc._client, _loop=loop,
                _rpc_timeout=float(rpc_timeout_seconds), _wait_timeout=float(wait_timeout_seconds),
                _bind_lock=threading.Lock(), _acceptance=None, _readback=None).items():
            object.__setattr__(self, name, value)
        self._bindings(bound=False)

    def _bindings(self, *, bound=True):
        require(type(self._runtime) is Runtime and type(self._rpc) is ModalRpc
                and self._rpc._client is self._client
                and getattr(self._client, "_cancellation_context_event_loop", None) is self._loop
                and self._loop.is_running() and not self._loop.is_closed()
                and ModalReadback.__init__ is _READBACK_INIT
                and ModalReadback.read_submission_once is _READBACK_READ
                and ModalRpc.read_once is _RPC_READ and "read_once" not in vars(self._rpc),
                "Modal observer client/loop or collaborator changed")
        if bound:
            require(type(self._acceptance) is RemoteAcceptance
                    and self._acceptance.runtime is self._runtime
                    and type(self._acceptance.observer) is SourcePinnedObserver
                    and self._acceptance.observer._implementation is self
                    and type(self._readback) is ModalReadback
                    and self._readback._runtime is self._runtime
                    and self._readback._acceptance is self._acceptance
                    and self._readback._rpc is self._rpc,
                    "An exact one-time acceptance binding is required")

    def bind_acceptance_once(self, acceptance):
        """Bind without any runtime write, provider call, or release activation."""
        with self._bind_lock:
            self._bindings(bound=False)
            require(self._acceptance is None and self._readback is None,
                    "Modal observer acceptance is already bound")
            require(type(acceptance) is RemoteAcceptance and acceptance.runtime is self._runtime
                    and type(acceptance.observer) is SourcePinnedObserver
                    and acceptance.observer._implementation is self
                    and acceptance.observer.pins()["provider"] == "modal",
                    "Exact same-runtime Modal acceptance required")
            reader = ModalReadback(self._runtime, acceptance, self._rpc)
            object.__setattr__(self, "_acceptance", acceptance)
            object.__setattr__(self, "_readback", reader)

    def read_submission(self, intent):
        """One bounded read outside coordinator locks, never a send or retry."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise ContractError("Modal observer must run in a thread without a running event loop")
        self._bindings()
        require(type(intent) is dict and type(intent.get("submission_id")) is str
                and re.fullmatch(r"rsub_[0-9a-f]{64}", intent["submission_id"]),
                "An exact original submission intent is required")
        # Narrow equality preflight only: ModalReadback independently performs
        # all current source/claim/request/ACK checks before its sole RPC.
        supplied = canonical_json(intent)
        require(len(supplied) <= 1024 * 1024, "Submission intent is oversized")
        with self._runtime._read() as connection:
            stored = self._runtime._meta(connection, SUBMISSION + intent["submission_id"])
            require(stored is not None and canonical_json(stored) == supplied,
                    "Supplied intent differs from original retained submission")
        fixed_intent = json.loads(supplied)
        require(canonical_json(self._acceptance.observer.pins()) == canonical_json(fixed_intent["observer_pins"])
                and fixed_intent["observer_pins"]["provider"] == "modal",
                "Original observer enrollment changed")
        coroutine = self._readback.read_submission_once(fixed_intent["submission_id"], timeout_seconds=self._rpc_timeout)
        try:
            future = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
        except Exception:
            coroutine.close()
            raise ModalObservationUnavailable("loop_submission_unknown") from None
        try:
            bound = future.result(timeout=self._wait_timeout)
        except FutureTimeout:
            future.cancel()
            raise ModalObservationUnavailable("finite_wait_expired_external_outcome_unknown") from None
        except CancelledError:
            raise ModalObservationUnavailable("read_cancelled_external_outcome_unknown") from None
        self._bindings()
        require(type(bound) is BoundReadback and bound.submission_id == fixed_intent["submission_id"]
                and bound.intent_sha256 == digest(fixed_intent)
                and bound.dispatch_request_sha256 == fixed_intent["dispatch_request_sha256"]
                and type(bound.transport_receipt) is OutputReceipt,
                "Readback does not bind the supplied original intent")
        receipt = bound.transport_receipt
        if receipt.state not in {"completed", "failed"}:
            raise ModalObservationUnavailable("no_qualified_terminal_observation", bound)
        for blob in (bound.dispatch_response, receipt.raw_response):
            if type(blob) is not bytes or not 0 < len(blob) <= MAX_EVIDENCE_BYTES:
                raise ModalObservationUnavailable("acceptance_response_size_unqualified", bound)
        try:
            returned = _return_binding(receipt.payload, fixed_intent) if receipt.state == "completed" else None
        except ContractError:
            raise ModalObservationUnavailable("worker_return_unqualified", bound) from None
        # These deployment fields are trusted enrollment, NOT provider echoes.
        facts = dict(submission_id=bound.submission_id, intent_sha256=bound.intent_sha256,
            dispatch_request_sha256=bound.dispatch_request_sha256, provider="modal",
            **fixed_intent["observer_pins"]["deployment_identity"], call_id=receipt.call_id,
            input_id=receipt.input_id, task_id=receipt.task_id, remote_job_id=receipt.call_id,
            remote_invocation_id=receipt.input_id, terminal_state=receipt.state, return_binding=returned)
        return ProviderObservation(facts, bound.dispatch_response, receipt.raw_response)
