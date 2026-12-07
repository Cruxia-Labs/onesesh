"""Prospective fixed-lifecycle Modal loop bridge, NOT external authority.

The trusted caller supplies a zero-argument async lifecycle that constructs,
opens, uses and closes its own client. Do not supply hydrated SDK objects or a
previously opened client through that closure. The existing operator129.run_once
can be the complete lifecycle; its durable/finally logic is not duplicated here.

Only SDK loop scheduling occurs here. No credential discovery, RPC, Runtime,
retry, ledger, client or new event loop is created. Timeout bounds caller wait,
not arbitrary uncooperative Python execution; the ticket retains its actual
completion separately. Keep ticket private, and never infer resend authority.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
from dataclasses import dataclass, field
import hashlib
import importlib
import inspect
import math
import os
from pathlib import Path
import threading

MAX_LIFECYCLE_SECONDS = 900.0
MAX_CLEANUP_SECONDS = 30.0
PINS = {
    "modal._utils.async_utils": "cbe9934a2da8c5738c92be8f771c311033b14bafff9e76e3420dc7b628a8bc3a",
    "synchronicity.synchronizer": "ee0f929b4b5f8c17a7b07d13dd3978b5f4f5109b97b4f44be5904187b58f3a9d",
}


class ModalLoopLifecycleError(RuntimeError):
    def __init__(self, reason, ticket=None):
        super().__init__("Modal owned lifecycle: " + reason)
        self.ticket = ticket


class ModalLoopLifecycleCancelled(asyncio.CancelledError):
    def __init__(self, ticket):
        super().__init__("Modal owned lifecycle cancelled; consult private ticket and durable receipts")
        self.ticket = ticket


@dataclass(frozen=True, slots=True)
class _Outcome:
    value: object = field(default=None, repr=False)
    error: BaseException | None = field(default=None, repr=False)


class LifecycleTicket:
    """Private in-memory completion custody, never durable send permission.

    The completion future is resolved only AFTER the supplied lifecycle exits,
    including its finally. A cancellation request alone does not resolve it.
    """
    __slots__ = ("_loop", "_completion", "_task", "_lock", "_cancel_requested", "_started")

    def __init__(self, loop):
        self._loop = loop
        self._completion = concurrent.futures.Future()
        self._task = None
        self._lock = threading.Lock()
        self._cancel_requested = False
        self._started = False

    def snapshot(self):
        with self._lock:
            return {"started":self._started, "cancel_requested":self._cancel_requested,
                    "lifecycle_finished":self._completion.done(), "dispatch_authorized":False,
                    "retry_authorized":False, "durable_receipt":False}

    def private_outcome(self):
        """Return the original value/error privately only after actual exit."""
        if not self._completion.done():
            raise ModalLoopLifecycleError("lifecycle_still_unresolved", self)
        return self._completion.result()

    def _cancel_once(self):
        with self._lock:
            if self._cancel_requested:
                return
            self._cancel_requested = True
        def cancel():
            with self._lock:
                task = self._task
            if task is not None and not task.done():
                task.cancel()
        # If the owner loop stops, uncertainty remains in the ticket; that does
        # not erase the original timeout/cancellation or authorize another call.
        try:
            self._loop.call_soon_threadsafe(cancel)
        except RuntimeError:
            pass

    async def _drive(self, lifecycle):
        with self._lock:
            self._task = asyncio.current_task()
            self._started = True
            cancelled = self._cancel_requested
        try:
            if cancelled:
                raise asyncio.CancelledError()
            value = await lifecycle()
        except BaseException as exc:
            result = _Outcome(error=exc)
        else:
            result = _Outcome(value=value)
        self._completion.set_result(result)


def _seconds(value, maximum):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= maximum:
        raise ModalLoopLifecycleError("invalid_wait_bound")
    return float(value)


def _owner_loop():
    # Require an explicit sterile SDK configuration before importing Modal.
    # This is not a credential loader; explicit credentials belong to lifecycle.
    if os.environ.get("MODAL_CONFIG_PATH") != "/dev/null":
        raise ModalLoopLifecycleError("explicit_sdk_config_required")
    from research_lab.modal_rpc import _sdk
    _sdk()
    modules = {}
    for name, expected in PINS.items():
        module = importlib.import_module(name)
        if hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() != expected:
            raise ModalLoopLifecycleError("sdk_loop_source_changed")
        modules[name] = module
    owner = modules["modal._utils.async_utils"].synchronizer
    # Existing pinned SDK loop, not a new independent loop or credentials route.
    return owner._get_loop(start=True)


async def _finish_after_request(ticket, waitable, cleanup_seconds):
    ticket._cancel_once()
    try:
        await asyncio.wait({waitable}, timeout=cleanup_seconds)
    except asyncio.CancelledError:
        # Repeated cancellation must not turn into success or issue repeated
        # cancellation into the lifecycle's custody/close finally.
        pass


async def run_owned_lifecycle(lifecycle, *, timeout_seconds, cleanup_seconds=10):
    """Run one trusted complete async lifecycle on the pinned SDK owner loop.

    This utility does not know whether the closure is scientifically authorized.
    That remains the existing operator/Runtime's responsibility. A fresh helper
    call is not permission to repeat an uncertain operation.
    """
    timeout_seconds = _seconds(timeout_seconds, MAX_LIFECYCLE_SECONDS)
    cleanup_seconds = _seconds(cleanup_seconds, MAX_CLEANUP_SECONDS)
    if not inspect.iscoroutinefunction(lifecycle):
        raise ModalLoopLifecycleError("async_lifecycle_required")
    caller = asyncio.current_task()
    if caller is None or caller.cancelling():
        raise ModalLoopLifecycleError("caller_already_cancelling")
    loop = _owner_loop()
    if asyncio.get_running_loop() is loop:
        raise ModalLoopLifecycleError("nested_owned_lifecycle_excluded")
    ticket = LifecycleTicket(loop)
    driver = ticket._drive(lifecycle)
    try:
        scheduled = asyncio.run_coroutine_threadsafe(driver, loop)
    except BaseException:
        driver.close()
        raise ModalLoopLifecycleError("owner_loop_scheduling_failed", ticket) from None
    # Consume any unexpected driver failure privately; ordinary lifecycle errors
    # are captured by _drive, not by the scheduling future's cancellation flag.
    def driver_done(future):
        try:
            future.result()
        except BaseException as exc:
            if not ticket._completion.done():
                ticket._completion.set_result(_Outcome(error=exc))
    scheduled.add_done_callback(driver_done)
    waitable = asyncio.wrap_future(ticket._completion)
    try:
        done, _ = await asyncio.wait({waitable}, timeout=timeout_seconds)
    except asyncio.CancelledError:
        await _finish_after_request(ticket, waitable, cleanup_seconds)
        raise ModalLoopLifecycleCancelled(ticket) from None
    if caller.cancelling():
        await _finish_after_request(ticket, waitable, cleanup_seconds)
        raise ModalLoopLifecycleCancelled(ticket) from None
    if not done:
        await _finish_after_request(ticket, waitable, cleanup_seconds)
        if caller.cancelling():
            raise ModalLoopLifecycleCancelled(ticket) from None
        raise ModalLoopLifecycleError("wait_deadline_unknown", ticket)
    outcome = ticket.private_outcome()
    if outcome.error is not None:
        if isinstance(outcome.error, asyncio.CancelledError):
            outcome.error.loop_ticket = ticket
            raise outcome.error from None
        if isinstance(outcome.error, (KeyboardInterrupt, SystemExit)):
            outcome.error.loop_ticket = ticket
            raise outcome.error from None
        raise ModalLoopLifecycleError("lifecycle_failed", ticket) from None
    return outcome.value
