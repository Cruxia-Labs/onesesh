"""Explicit, persistent Modal client ownership for a synchronous coordinator.

Construction is inert. ``open`` is the explicit network/authentication boundary.
Use in a dedicated, sterile process; no credential discovery or dispatch occurs
here. The calling thread remains available for signal-owning service lifecycles.
Bound only startup/close waits, not service uptime. No automatic reconnect.
Drain all observer users before close. An unresolved scope keeps its client open.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
import importlib
from importlib import metadata
import math
import os
from pathlib import Path
import threading
import time

from . import modal_owned_loop as bridge
from .modal_observer import ModalObserver
from .modal_rpc import ModalRpc, _sdk
from .runtime import Runtime

SERVER_URL = "https://api.modal.com"
OWNED_LOOP_SOURCE_SHA256 = "07b554d99aa3f7f4d5c13925a151523b6b2fadd0d445d777caa112cd8f547911"
SDK_SOURCE_PINS = {
    "modal.client": "8e34f878b14719cbc817a5f0e243e9b48c7e566131b6985137c5c9d4903b7d62",
    "modal.config": "459fa1e084fab939e52da9dab12b602251054186e8bf65444f6e3703d5c0274f",
    "modal._utils.grpc_utils": "351e3981d79e8642d2e3f78bb2b85b6defa4344bcc06a441f110392469c0182d",
    "modal._grpc_client": "1bc8164170a1b6cb918325caf6470f88f3585ce61b97f9bd073d8054125bfb3b",
    "modal_proto.modal_api_grpc": "6c13e14de86f0ab88600d307c5737129ae7c7b0ff641b4af3bcf3384a0abe021",
}
_EXCLUSIVE = threading.Lock()


class ModalCoordinatorLifecycleError(RuntimeError):
    """Generic safe message; lifecycle/ticket/private SDK errors stay private."""

    def __init__(self, reason, lifecycle=None):
        super().__init__("Modal coordinator lifecycle: " + reason)
        self.reason = reason
        self.lifecycle = lifecycle


@dataclass(frozen=True, slots=True)
class ExplicitModalCredentials:
    token_id: str = field(repr=False)
    token_secret: str = field(repr=False)

    def __post_init__(self):
        for value in (self.token_id, self.token_secret):
            if (type(value) is not str or not 1 <= len(value) <= 4096
                    or any(not 33 <= ord(char) <= 126 for char in value)):
                raise ModalCoordinatorLifecycleError("invalid_explicit_credentials")


def _seconds(value, maximum):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= maximum:
        raise ModalCoordinatorLifecycleError("invalid_wait_bound")
    return float(value)


def _synchronous_caller():
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    raise ModalCoordinatorLifecycleError("synchronous_caller_required")


def _sterile_environment():
    # Inspect names, never ambient token values. Do not mutate the environment.
    if (os.environ.get("MODAL_CONFIG_PATH") != "/dev/null"
            or any(name.startswith("MODAL_") and name != "MODAL_CONFIG_PATH" for name in os.environ)):
        raise ModalCoordinatorLifecycleError("sterile_sdk_configuration_required")


def _qualify_sources():
    _sterile_environment()
    try:
        if hashlib.sha256(Path(bridge.__file__).read_bytes()).hexdigest() != OWNED_LOOP_SOURCE_SHA256:
            raise ValueError()
        distribution = metadata.distribution("modal")
        if distribution.version != "1.4.2":
            raise ValueError()
        for name, expected in SDK_SOURCE_PINS.items():
            path = Path(distribution.locate_file(name.replace(".", "/") + ".py"))
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError()
    except (OSError, ValueError, metadata.PackageNotFoundError):
        raise ModalCoordinatorLifecycleError("qualified_sdk_source_required") from None


def _client_type():
    _qualify_sources()
    api = _sdk()
    modules = {name: importlib.import_module(name) for name in SDK_SOURCE_PINS}
    for name, module in modules.items():
        if hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() != SDK_SOURCE_PINS[name]:
            raise ModalCoordinatorLifecycleError("qualified_sdk_source_required")
    config = modules["modal.config"]
    client_type = modules["modal.client"]._Client
    if config.user_config_path != "/dev/null" or config._user_config:
        raise ModalCoordinatorLifecycleError("sdk_was_not_imported_sterile")
    if client_type._client_from_env is not None:
        raise ModalCoordinatorLifecycleError("dedicated_sdk_client_context_required")
    return client_type, api


async def _settle_without_interrupting(task, request_stop):
    """Await actual completion, not a cancelled proxy's done flag."""
    cancellation = None
    while True:
        try:
            return await asyncio.shield(task), cancellation
        except asyncio.CancelledError as exc:
            cancellation = exc
            request_stop()
            if task.done():
                return task.result(), cancellation


class ModalCoordinatorLifecycle:
    """One persistent authenticated scope; not a launcher or repeat permission.

    ``with owner as session`` leaves the calling thread synchronous. Its caller
    owns service signals/drain and MUST stop all users before exiting the scope.
    Cancellation/failure sets ``stop_event``; it does not send process signals
    or forcibly stop Python service handlers. See ``snapshot`` and the private
    ``ticket`` after uncertain waits. No SDK loop is stopped by us.
    """

    def __init__(self, runtime, *, credentials, startup_timeout_seconds=20, cleanup_seconds=10):
        if type(runtime) is not Runtime or type(credentials) is not ExplicitModalCredentials:
            raise ModalCoordinatorLifecycleError("exact_collaborators_required")
        self._startup = _seconds(startup_timeout_seconds, 60)
        self._cleanup = _seconds(cleanup_seconds, bridge.MAX_CLEANUP_SECONDS)
        self._runtime, self._credentials = runtime, credentials
        self._lock = threading.Lock()
        self._ready, self._done, self._released = (threading.Event() for _ in range(3))
        self._lifecycle_done = threading.Event()
        self.stop_event = threading.Event()
        self._loop = self._release_future = self._rpc = self._ticket = None
        self._scheduled = self._driver = None
        self._failure = None
        self._flags = dict(open_requested=False, lifecycle_started=False, authenticated=False,
            scope_active=False, release_requested=False, client_close_started=False,
            client_closed=False, lifecycle_finished=False, process_reuse_refused=False)

    def _mark(self, **values):
        with self._lock:
            self._flags.update(values)

    def snapshot(self):
        """Safe process-local status, never a durable/provider/science receipt."""
        with self._lock:
            return {**self._flags, "stop_requested": self.stop_event.is_set(),
                "owner_finished": self._done.is_set(), "failure_reason": self._failure,
                "dispatch_authorized": False, "retry_authorized": False,
                "durable_receipt": False}

    @property
    def ticket(self):
        """PRIVATE bridge custody, possibly not yet available during startup."""
        with self._lock:
            return self._ticket

    def _request_stop(self):
        self.stop_event.set()

    def _release(self):
        self._request_stop()
        self._released.set()
        self._mark(release_requested=True, scope_active=False)
        with self._lock:
            loop, future = self._loop, self._release_future
        if loop is not None and future is not None:
            def finish():
                if not future.done():
                    future.set_result(None)
            try:
                loop.call_soon_threadsafe(finish)
            except RuntimeError:
                pass  # A stopped loop is uncertainty, never a close receipt.

    async def _lifecycle(self):
        if not _EXCLUSIVE.acquire(blocking=False):
            raise ModalCoordinatorLifecycleError("another_owned_client_is_active")
        client = None
        self._mark(lifecycle_started=True)
        try:
            client_type, api = _client_type()
            client = client_type(SERVER_URL, api.CLIENT_TYPE_CLIENT,
                credentials=(self._credentials.token_id, self._credentials.token_secret))
            # Partial _open already owns resources; always close in finally.
            async with asyncio.timeout(self._startup):
                await client._open()
                from google.protobuf.empty_pb2 import Empty
                reply = await client.stub.ClientHello(Empty(), retry=None, timeout=self._startup)
                if type(reply) is not api.ClientHelloResponse:
                    raise ModalCoordinatorLifecycleError("unqualified_authentication_reply")
            loop = asyncio.get_running_loop()
            future = loop.create_future()
            with self._lock:
                self._loop, self._release_future, self._rpc = loop, future, ModalRpc(client)
                self._flags.update(authenticated=True, scope_active=not self._released.is_set())
            if self._released.is_set():
                future.set_result(None)
            self._ready.set()
            _, cancellation = await _settle_without_interrupting(future, self._request_stop)
            if cancellation is not None:
                raise cancellation
        finally:
            self._request_stop()
            self._mark(scope_active=False)
            try:
                if client is not None:
                    self._mark(client_close_started=True)
                    _, cancellation = await _settle_without_interrupting(
                        asyncio.create_task(client._close()), self._request_stop)
                    self._mark(client_closed=True)
                    if cancellation is not None:
                        raise cancellation
            finally:
                reuse_refused = client is not None and not self.snapshot()["client_closed"]
                self._mark(lifecycle_finished=True, process_reuse_refused=reuse_refused)
                self._lifecycle_done.set()
                if not reuse_refused:
                    _EXCLUSIVE.release()
                # An unproven close poisons this process's slot. Do not open a
                # replacement over possibly live resources or retry _close.
                self._ready.set()

    def _owner_done(self, scheduled):
        # A cancelled scheduling proxy is NOT proof that the actual lifecycle
        # or its finalizer exited. Only the retained ticket may establish that.
        try:
            scheduled.result()
        except BaseException:
            with self._lock:
                self._failure = "owner_scheduling_outcome_unknown"
            self._request_stop()
            self._ready.set()

    def _ticket_done(self, _completion):
        outcome = self._ticket.private_outcome()
        if outcome.error is not None:
            with self._lock:
                self._failure = ("owned_lifecycle_cancelled"
                    if isinstance(outcome.error, asyncio.CancelledError) else "owned_lifecycle_failed")
            self._request_stop()
        self._done.set()
        self._ready.set()
        self._driver = None

    def open(self):
        """Explicit network boundary: transport open plus one bounded ClientHello."""
        _synchronous_caller()
        with self._lock:
            if self._flags["open_requested"]:
                raise ModalCoordinatorLifecycleError("one_shot_lifecycle_required", self)
            self._flags["open_requested"] = True
        _qualify_sources()
        # Reuse the qualified SDK loop and actual-finally completion custody,
        # NOT run_owned_lifecycle's 900s whole-lifetime caller-wait policy. This
        # versioned synchronous primitive creates no second asyncio loop.
        loop = bridge._owner_loop()
        self._ticket = bridge.LifecycleTicket(loop)
        self._ticket._completion.add_done_callback(self._ticket_done)
        self._driver = self._ticket._drive(self._lifecycle)
        try:
            self._scheduled = asyncio.run_coroutine_threadsafe(self._driver, loop)
            self._scheduled.add_done_callback(self._owner_done)
            ready = self._ready.wait(self._startup + self._cleanup)
            status = self.snapshot()
            if not ready or not status["authenticated"] or status["stop_requested"]:
                raise ModalCoordinatorLifecycleError("authenticated_open_failed_or_unknown", self)
        except BaseException as exc:
            # __enter__ does not call __exit__ when interrupted; explicitly
            # cover every post-scheduling instruction, not only the wait. An
            # interrupted scheduler may already have enqueued/started driver;
            # retain it privately rather than closing a possibly live coroutine.
            self._release()
            self._done.wait(self._cleanup)
            if isinstance(exc, Exception) and not isinstance(exc, ModalCoordinatorLifecycleError):
                raise ModalCoordinatorLifecycleError("scheduling_or_open_outcome_unknown", self) from None
            raise
        return self

    def new_observer(self, *, rpc_timeout_seconds, wait_timeout_seconds):
        """Create a collaborator for one same-Runtime SourcePinnedObserver binding."""
        with self._lock:
            if not self._flags["scope_active"] or self.stop_event.is_set():
                raise ModalCoordinatorLifecycleError("authenticated_scope_not_active", self)
            rpc, loop = self._rpc, self._loop
            if rpc._client.is_closed() or rpc._client._owner_pid != os.getpid():
                raise ModalCoordinatorLifecycleError("client_process_or_lifetime_changed", self)
            return ModalObserver(self._runtime, rpc, loop,
                rpc_timeout_seconds=rpc_timeout_seconds, wait_timeout_seconds=wait_timeout_seconds)

    def close(self):
        """Caller asserts all service/observer users drained; bound cleanup wait."""
        _synchronous_caller()
        if not self.snapshot()["open_requested"]:
            raise ModalCoordinatorLifecycleError("lifecycle_not_opened", self)
        self._release()
        deadline = time.monotonic() + self._cleanup
        closed = self._lifecycle_done.wait(self._cleanup)
        finished = self._done.wait(max(0, deadline - time.monotonic()))
        status = self.snapshot()
        if not closed or not finished or not status["client_closed"] or status["failure_reason"]:
            raise ModalCoordinatorLifecycleError("close_failed_or_outcome_unknown", self)
        return status

    def __enter__(self):
        return self.open()

    def __exit__(self, exc_type, exc, traceback):
        try:
            self.close()
        except ModalCoordinatorLifecycleError:
            if exc is None:
                raise
            # Preserve an original service exception; private status still
            # records incomplete cleanup. Never manufacture a drained receipt.
        return False
