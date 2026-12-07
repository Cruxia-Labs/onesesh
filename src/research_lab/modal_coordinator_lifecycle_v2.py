"""Same-owned-client dispatch/read facades and explicit stop/drain custody.

Additive reuse of the pinned persistent v1 owner, original ModalDispatcher and
ModalReadback. No new SDK loop, credential discovery, enrollment or retry. A
client-user scope tracks a whole synchronous driver; actual asynchronous users
also retain LifecycleTickets independently of caller timeout/cancellation.
Fresh source-pinned observer enrollment is required; old releases are untouched.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time

from . import modal_coordinator_lifecycle_v1 as base
from . import modal_owned_loop as bridge
from .contracts import ContractError, canonical_json, digest, require
from .modal_dispatch import DispatchResult, ModalDispatcher
from .modal_observer import ModalObservationUnavailable, _return_binding
from .modal_readback import BoundReadback, ModalReadback
from .modal_rpc import ModalRpc, OutputReceipt
from .remote_acceptance import MAX_EVIDENCE_BYTES, SUBMISSION, ProviderObservation, RemoteAcceptance, SourcePinnedObserver

ExplicitModalCredentials = base.ExplicitModalCredentials
PINS = {
    "modal_coordinator_lifecycle_v1.py": "8d3008740203a5a889d8e4945e666f3ba653896de55fcf8902482ae34b1753cb",
    "modal_owned_loop.py": "07b554d99aa3f7f4d5c13925a151523b6b2fadd0d445d777caa112cd8f547911",
    "modal_dispatch.py": "c6843494de1a5e70ed6229360bc8d48daea4ec615af899827949a7bc29521d76",
    "modal_observer.py": "da9cd1098830a124d41c9073c6efbe488f38af116218fca0d262b2bdc0d6d2ff",
    "modal_readback.py": "dfe7bf5ce2c40a8099c992afcacaa80dc839347dd67674dfc88bfe3ea3d3c328",
}
_BASE_OPEN, _BASE_CLOSE = base.ModalCoordinatorLifecycle.open, base.ModalCoordinatorLifecycle.close
_SEND, _READ = ModalDispatcher.send_submission_once, ModalReadback.read_submission_once
_RETURN = _return_binding


class ModalClientUseError(base.ModalCoordinatorLifecycleError):
    def __init__(self, reason, lifecycle, ticket=None):
        super().__init__(reason, lifecycle)
        self.ticket = ticket  # PRIVATE actual-completion custody, never authority.


@dataclass(frozen=True, slots=True)
class ClientUsersDrained:
    """Process-local custody fact, not a scientific, billing or retry receipt."""
    stopped: bool = True
    synchronous_users: int = 0
    asynchronous_users: int = 0
    retry_authorized: bool = False
    durable_receipt: bool = False


@dataclass(slots=True)
class _Operation:
    ticket: object = field(repr=False)
    driver: object = field(default=None, repr=False)
    scheduled: object = field(default=None, repr=False)


def _sources():
    root = Path(__file__).resolve().parent
    for name, expected in PINS.items():
        require(hashlib.sha256((root / name).read_bytes()).hexdigest() == expected,
                "Reviewed lifecycle collaborator source changed")
    require(base.ModalCoordinatorLifecycle.open is _BASE_OPEN and base.ModalCoordinatorLifecycle.close is _BASE_CLOSE
            and ModalDispatcher.send_submission_once is _SEND and ModalReadback.read_submission_once is _READ
            and _return_binding is _RETURN, "Reviewed lifecycle collaborator method changed")


def _bounds(rpc, wait):
    rpc, wait = base._seconds(rpc, 60), base._seconds(wait, 60)
    require(rpc <= wait, "Caller wait must cover the bounded RPC deadline")
    return rpc, wait


class ModalCoordinatorLifecycleV2(base.ModalCoordinatorLifecycle):
    """Persistent v1 SDK owner plus supported, tracked client capabilities.

    Only this version's facades and client_user scopes participate in custody.
    Reaching into private attributes or manually calling a v1 method is not a
    supported consumer path or a Python security boundary. Do not close from
    inside your own client_user scope. No time limit is imposed on service uptime.
    """

    def __init__(self, runtime, *, credentials, startup_timeout_seconds=20, cleanup_seconds=10,
                 user_drain_timeout_seconds=30):
        require(type(self) is ModalCoordinatorLifecycleV2, "Exact lifecycle-v2 owner required")
        self._user_drain_seconds = base._seconds(user_drain_timeout_seconds, 300)
        self._users = threading.Condition()
        self._leases, self._operations = set(), {}
        super().__init__(runtime, credentials=credentials, startup_timeout_seconds=startup_timeout_seconds,
                         cleanup_seconds=cleanup_seconds)

    def open(self):
        _sources()
        return super().open()

    def snapshot(self):
        state = super().snapshot()
        with self._users:
            return {**state, "synchronous_users": len(self._leases), "asynchronous_users": len(self._operations),
                    "client_users_drained": self.stop_event.is_set() and not self._leases and not self._operations,
                    "same_client_dispatch_facade_available": True}

    def _context(self):
        with self._lock:
            require(self._flags["scope_active"] and not self.stop_event.is_set(), "Client admission is stopped or unauthenticated")
            rpc, loop = self._rpc, self._loop
            require(type(rpc) is ModalRpc and loop.is_running() and not loop.is_closed()
                    and not rpc._client.is_closed() and rpc._client._owner_pid == os.getpid()
                    and rpc._client._cancellation_context_event_loop is loop, "Owned client/loop/process changed")
            return rpc, loop

    @contextmanager
    def client_user(self):
        """Track one actual synchronous driver/handler lifetime, including finally."""
        base._synchronous_caller()
        token = object()
        with self._users:
            self._context()
            require(len(self._leases) < 128, "Bounded client-user admission required")
            self._leases.add(token)
        try: yield
        finally:
            with self._users:
                self._leases.remove(token); self._users.notify_all()

    def request_stop(self):
        """Close new user/RPC admissions; never cancel, resend or close clients."""
        with self._users:
            self.stop_event.set(); self._users.notify_all()

    def drain(self, *, timeout_seconds):
        """Wait actual users; caller timeout does not release client resources."""
        base._synchronous_caller(); timeout = base._seconds(timeout_seconds, 300)
        self.request_stop()
        deadline = time.monotonic() + timeout
        with self._users:
            while self._leases or self._operations:
                remaining = deadline - time.monotonic()
                if remaining <= 0: raise ModalClientUseError("client_users_not_drained", self)
                self._users.wait(remaining)
        return ClientUsersDrained()

    def close(self):
        # v1 release is forbidden until actual users have left. An unresolved
        # scheduler/ticket intentionally keeps this scope and process slot live.
        if not self.snapshot()["open_requested"]:
            raise ModalClientUseError("lifecycle_not_opened", self)
        self.drain(timeout_seconds=self._user_drain_seconds)
        return super().close()

    def new_observer(self, *, rpc_timeout_seconds, wait_timeout_seconds):
        """New implementation identity: requires a fresh explicit source pin."""
        rpc, wait = _bounds(rpc_timeout_seconds, wait_timeout_seconds)
        with self._users:
            self._context()
            return TrackedModalObserver(self, rpc, wait)

    def new_dispatcher(self, acceptance, *, rpc_timeout_seconds, wait_timeout_seconds):
        """No send: bind an exact own-observer/same-Runtime dispatcher facade."""
        rpc, wait = _bounds(rpc_timeout_seconds, wait_timeout_seconds)
        with self._users:
            client_rpc, _ = self._context()
            require(type(acceptance) is RemoteAcceptance and acceptance.runtime is self._runtime
                    and type(acceptance.observer) is SourcePinnedObserver, "Exact same-runtime acceptance required")
            implementation = acceptance.observer._implementation
            require(type(implementation) is TrackedModalObserver and implementation._owner is self
                    and implementation._acceptance is acceptance, "Own explicitly bound observer acceptance required")
            implementation._bindings()
            return OwnedModalDispatcher(self, ModalDispatcher(self._runtime, acceptance, client_rpc), rpc, wait)

    def _invoke(self, facade, collaborator, submission_id, expected_head=None):
        """Closed dispatch/read routes only; no public callable scheduling API."""
        with self.client_user():
            _sources()
            with self._users:
                rpc, loop = self._context()
                require(facade._owner is self and collaborator._runtime is self._runtime and collaborator._rpc is rpc,
                        "Operation does not belong to this exact owned client")
                if type(facade) is OwnedModalDispatcher:
                    require(collaborator is facade._dispatcher, "Original dispatcher binding changed")
                else:
                    require(type(facade) is TrackedModalObserver and collaborator is facade._readback,
                            "Original readback binding changed")
                require(len(self._operations) < 64, "Bounded asynchronous client users required")
                operation = _Operation(bridge.LifecycleTicket(loop)); key = object()
                self._operations[key] = operation
                object.__setattr__(facade, "_ticket", operation.ticket)
            async def use():
                if type(facade) is OwnedModalDispatcher and type(collaborator) is ModalDispatcher:
                    return await collaborator.send_submission_once(submission_id, expected_head=expected_head,
                                                                    timeout_seconds=facade._rpc_timeout)
                require(type(facade) is TrackedModalObserver and type(collaborator) is ModalReadback,
                        "Closed owned-client operation required")
                return await collaborator.read_submission_once(submission_id, timeout_seconds=facade._rpc_timeout)
            def completed(_future):
                with self._users:
                    self._operations.pop(key, None); self._users.notify_all()
            try:
                operation.ticket._completion.add_done_callback(completed)
                operation.driver = operation.ticket._drive(use)
                operation.scheduled = asyncio.run_coroutine_threadsafe(operation.driver, loop)
            except BaseException as exc:
                # Setup/registration may be partial and scheduling may already
                # have enqueued work. Stop admissions; never close a possible
                # coroutine, erase custody, infer unsent, or retry this path.
                self.request_stop(); operation.ticket._cancel_once()
                if not isinstance(exc, Exception):
                    exc.loop_ticket = operation.ticket; raise
                raise ModalClientUseError("operation_scheduling_unknown", self, operation.ticket) from None
            try:
                outcome = operation.ticket._completion.result(timeout=facade._wait_timeout)
            except FutureTimeout:
                self.request_stop(); operation.ticket._cancel_once()
                raise ModalClientUseError("operation_wait_unknown", self, operation.ticket) from None
            except BaseException as exc:
                self.request_stop(); operation.ticket._cancel_once()
                exc.loop_ticket = operation.ticket; raise
            if outcome.error is not None:
                if isinstance(outcome.error, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    self.request_stop(); outcome.error.loop_ticket = operation.ticket
                    raise outcome.error
                # Local contract failures remain exact; private transport errors
                # are normalized by the existing dispatcher/readback contracts.
                raise outcome.error
            return outcome.value


class OwnedModalDispatcher:
    """Synchronous fixed send facade; durable original journal remains authority."""
    __slots__ = ("_owner", "_dispatcher", "_rpc_timeout", "_wait_timeout", "_ticket")

    def __setattr__(self, name, value): raise ContractError("Owned dispatcher bindings are immutable")

    def __init__(self, owner, dispatcher, rpc, wait):
        require(type(self) is OwnedModalDispatcher and type(owner) is ModalCoordinatorLifecycleV2
                and type(dispatcher) is ModalDispatcher, "Exact owned dispatcher required")
        rpc, wait = _bounds(rpc, wait)
        owned_rpc, _ = owner._context()
        require(dispatcher._runtime is owner._runtime and dispatcher._rpc is owned_rpc
                and type(dispatcher._acceptance.observer._implementation) is TrackedModalObserver
                and dispatcher._acceptance.observer._implementation._owner is owner
                and dispatcher._acceptance.observer._implementation._acceptance is dispatcher._acceptance,
                "Dispatcher must use this owner's explicitly bound acceptance and client")
        for key, value in dict(_owner=owner, _dispatcher=dispatcher, _rpc_timeout=rpc, _wait_timeout=wait, _ticket=None).items():
            object.__setattr__(self, key, value)

    @property
    def ticket(self):
        """PRIVATE most recently admitted operation; errors carry their exact ticket."""
        return self._ticket

    def snapshot(self):
        return {"operation": None if self._ticket is None else self._ticket.snapshot(),
                "dispatch_authorized": False, "retry_authorized": False, "durable_receipt": False}

    def send_submission_once(self, submission_id, *, expected_head):
        result = self._owner._invoke(self, self._dispatcher, submission_id, expected_head)
        require(type(result) is DispatchResult, "Exact original dispatch result required")
        return result


class TrackedModalObserver:
    """SourcePinnedObserver-compatible implementation with actual read custody.

    The original ModalReadback validates journal/ACK joins, and the original
    _return_binding validates the seven-field worker return. No old observer is
    rebound or monkeypatched, and deployment fields remain explicit enrollment.
    """
    def __setattr__(self, name, value): raise ContractError("Tracked observer bindings are immutable")

    def __init__(self, owner, rpc, wait):
        require(type(self) is TrackedModalObserver and type(owner) is ModalCoordinatorLifecycleV2, "Exact tracked observer required")
        rpc, wait = _bounds(rpc, wait)
        for key, value in dict(_owner=owner, _rpc_timeout=rpc, _wait_timeout=wait, _ticket=None,
                               _acceptance=None, _readback=None, _bind_lock=threading.Lock()).items():
            object.__setattr__(self, key, value)

    @property
    def ticket(self): return self._ticket  # PRIVATE, including errors hidden by SourcePinnedObserver.

    def bind_acceptance_once(self, acceptance):
        with self._bind_lock:
            rpc, _ = self._owner._context()
            require(self._acceptance is None and type(acceptance) is RemoteAcceptance
                    and acceptance.runtime is self._owner._runtime and type(acceptance.observer) is SourcePinnedObserver
                    and acceptance.observer._implementation is self and acceptance.observer.pins()["provider"] == "modal",
                    "One explicit same-owner Modal acceptance binding required")
            reader = ModalReadback(self._owner._runtime, acceptance, rpc)
            object.__setattr__(self, "_acceptance", acceptance); object.__setattr__(self, "_readback", reader)

    def _bindings(self):
        rpc, _ = self._owner._context()
        require(type(self._acceptance) is RemoteAcceptance and self._acceptance.runtime is self._owner._runtime
                and type(self._acceptance.observer) is SourcePinnedObserver and self._acceptance.observer._implementation is self
                and type(self._readback) is ModalReadback and self._readback._runtime is self._owner._runtime
                and self._readback._acceptance is self._acceptance and self._readback._rpc is rpc,
                "Original tracked observer binding changed")

    def read_submission(self, intent):
        with self._owner.client_user():
            self._bindings()
            require(type(intent) is dict and type(intent.get("submission_id")) is str
                    and re.fullmatch(r"rsub_[0-9a-f]{64}", intent["submission_id"]), "Exact original submission required")
            supplied = canonical_json(intent)
            require(len(supplied) <= 1024 * 1024, "Bounded original intent required")
            with self._owner._runtime._read() as connection:
                stored = self._owner._runtime._meta(connection, SUBMISSION + intent["submission_id"])
                require(stored is not None and canonical_json(stored) == supplied, "Original retained intent changed")
            fixed = json.loads(supplied)
            require(canonical_json(self._acceptance.observer.pins()) == canonical_json(fixed["observer_pins"])
                    and fixed["observer_pins"]["provider"] == "modal", "Original observer enrollment changed")
            bound = self._owner._invoke(self, self._readback, fixed["submission_id"])
            require(type(bound) is BoundReadback and bound.submission_id == fixed["submission_id"]
                    and bound.intent_sha256 == digest(fixed) and bound.dispatch_request_sha256 == fixed["dispatch_request_sha256"]
                    and type(bound.transport_receipt) is OutputReceipt, "Readback does not bind original intent")
            receipt = bound.transport_receipt
            if receipt.state not in {"completed", "failed"}:
                raise ModalObservationUnavailable("no_qualified_terminal_observation", bound)
            for blob in (bound.dispatch_response, receipt.raw_response):
                require(type(blob) is bytes and 0 < len(blob) <= MAX_EVIDENCE_BYTES, "Bounded original response required")
            returned = _return_binding(receipt.payload, fixed) if receipt.state == "completed" else None
            facts = dict(submission_id=bound.submission_id, intent_sha256=bound.intent_sha256,
                dispatch_request_sha256=bound.dispatch_request_sha256, provider="modal", **fixed["observer_pins"]["deployment_identity"],
                call_id=receipt.call_id, input_id=receipt.input_id, task_id=receipt.task_id, remote_job_id=receipt.call_id,
                remote_invocation_id=receipt.input_id, terminal_state=receipt.state, return_binding=returned)
            return ProviderObservation(facts, bound.dispatch_response, receipt.raw_response)
