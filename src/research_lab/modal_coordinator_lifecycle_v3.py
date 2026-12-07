"""Same v2-owned client with closed serial-renewal custody and role fences.

This version explicitly joins pinned v2 internals; consumers may not bypass this
version through the private inner owner. No second SDK lifecycle/loop or ambient
credentials. Deployment/readback uses the exact original effects/transport.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import threading
import time

from . import modal_coordinator_lifecycle_v2 as v2
from . import modal_owned_loop as bridge
from .contracts import ContractError, digest, require
from .modal_deployment_transport import ModalDeploymentTransport
from .modal_dispatch import ModalDispatcher, DispatchResult
from .modal_observer import ModalObservationUnavailable, _return_binding
from .modal_readback import ModalReadback, BoundReadback
from .modal_rpc import OutputReceipt
from .remote_acceptance import RemoteAcceptance, SourcePinnedObserver, ProviderObservation, MAX_EVIDENCE_BYTES
from .modal_serial_renewal_v1 import ModalSerialRenewal, TARGET, READY, CONSUMED

ExplicitModalCredentials = v2.ExplicitModalCredentials
PINS = {
    "modal_coordinator_lifecycle_v2.py": "0f50bbfd600d00dc34a2d16f36218278ada1c5e17e3678f00f40435ea950c9a9",
    "modal_deployment_effects.py": "cc16f534abe6655e12bf519d425ae2b2d017f68853f6c82f224eebd086be180f",
    "modal_deployment_transport.py": "55378ae4e80cc2cf43863be5155f989fddd9f88f71f6baf94e4709a46e2cea07",
    "modal_worker_deployment.py": "66a8390503d1588c58d5036f9b0ede2f1fe75d28f283c9204badf2a3f636086b",
}


def _sources():
    v2._sources()
    for name, sha in PINS.items():
        require(hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest() == sha, "Pinned v3 collaborator source changed")


class RoleFence:
    """Opaque process-local exclusive custody, not durable authority."""
    __slots__ = ("_owner", "role", "_epoch")
    def __setattr__(self, name, value): raise AttributeError("Role fence is immutable")
    def __init__(self, owner, role, epoch):
        for key, value in dict(_owner=owner, role=role, _epoch=epoch).items(): object.__setattr__(self, key, value)


class ModalCoordinatorLifecycleV3:
    """Persistent exact v2 owner, plus two closed role capability families.

Create observers, construct the same-runtime graph, then bind its renewal
journal once. No dispatch can precede that binding. All supported users must use
these capabilities; this is a trusted-process interface, not a Python sandbox.
    """
    def __init__(self, runtime, *, credentials, startup_timeout_seconds=20, cleanup_seconds=10, user_drain_timeout_seconds=30):
        require(type(self) is ModalCoordinatorLifecycleV3, "Exact lifecycle-v3 owner required")
        self._runtime = runtime
        self._owner = v2.ModalCoordinatorLifecycleV2(runtime, credentials=credentials, startup_timeout_seconds=startup_timeout_seconds,
            cleanup_seconds=cleanup_seconds, user_drain_timeout_seconds=user_drain_timeout_seconds)
        self._condition = threading.Condition(); self._journal = None
        self._roles = {role: dict(fenced=False, epoch=None, users=0, operations={}, renewal=None) for role in ("model", "evaluation")}
        self._observers = {}; self._drain_seconds = v2.base._seconds(user_drain_timeout_seconds, 300)

    @property
    def stop_event(self): return self._owner.stop_event

    def open(self): _sources(); self._owner.open(); return self
    def __enter__(self): return self.open()
    def __exit__(self, kind, value, traceback):
        try: self.close()
        except BaseException as cleanup:
            if value is None or isinstance(value, Exception) and not isinstance(cleanup, Exception): raise
            value.modal_lifecycle_cleanup_failed = True
        return False

    def request_stop(self): self._owner.request_stop()
    def client_user(self): return self._owner.client_user()

    def snapshot(self):
        with self._condition:
            return {**self._owner.snapshot(), "roles": {role: dict(fenced=s["fenced"], synchronous_users=s["users"],
                    asynchronous_users=len(s["operations"]), renewal_bound=s["renewal"] is not None) for role, s in self._roles.items()},
                    "renewal_journal_bound": self._journal is not None, "retry_authorized": False}

    def drain(self, *, timeout_seconds):
        return self._owner.drain(timeout_seconds=timeout_seconds)

    def close(self):
        # Every v3 asynchronous ticket retains a real v2 client-user lease until
        # actual finally completion, even when its synchronous caller has left.
        return self._owner.close()

    @contextmanager
    def role_user(self, role):
        """Optional whole-driver role lease. Do not fence while holding your own."""
        require(role in self._roles, "Closed role required")
        with self.client_user():
            with self._condition:
                state = self._roles[role]; require(not state["fenced"], "Role is fenced")
                state["users"] += 1
            try: yield
            finally:
                with self._condition: state["users"] -= 1; self._condition.notify_all()

    def new_observer(self, role, *, rpc_timeout_seconds, wait_timeout_seconds):
        rpc, wait = v2._bounds(rpc_timeout_seconds, wait_timeout_seconds)
        with self._condition:
            self._owner._context(); require(role in self._roles and role not in self._observers, "One observer per exact role required")
            value = RenewalModalObserver(self, role, rpc, wait); self._observers[role] = value
            return value

    def bind_renewal_once(self, journal):
        """Same graph, no effects; restore unresolved durable role fences."""
        require(type(journal) is ModalSerialRenewal and journal.runtime is self._runtime, "Exact same-runtime renewal journal required")
        with self._condition:
            self._owner._context(); require(self._journal is None and set(self._observers) == set(self._roles), "Bind once after both role observers")
            for role, observer in self._observers.items():
                require(observer._acceptance is journal.acceptance(role), "Journal must use this owner's exact role acceptance")
            targets = [journal.acceptance(role).observer.pins()["deployment_identity"] for role in self._roles]
            require(len({(p["account_scope_sha256"], p["deployment_id"]) for p in targets}) == len(targets),
                    "Independently fenced roles require distinct deployment apps")
            with self._runtime._read() as c:
                for role, state in self._roles.items():
                    pins = journal.acceptance(role).observer.pins()
                    identifier = self._runtime._meta(c, TARGET + digest(pins["deployment_identity"]))
                    if identifier and self._runtime._meta(c, READY + identifier) is None:
                        state.update(fenced=True, epoch=object(), renewal=identifier)
            self._journal = journal

    def _bound(self, role):
        require(self._journal is not None and self._observers[role]._acceptance is self._journal.acceptance(role), "Explicit original renewal graph required")

    def new_dispatcher(self, acceptance, *, rpc_timeout_seconds, wait_timeout_seconds):
        rpc, wait = v2._bounds(rpc_timeout_seconds, wait_timeout_seconds)
        with self._condition:
            client_rpc, _ = self._owner._context()
            require(type(acceptance) is RemoteAcceptance and acceptance.runtime is self._runtime, "Exact same-runtime acceptance required")
            impl = acceptance.observer._implementation
            require(type(impl) is RenewalModalObserver and impl._owner is self and impl._acceptance is acceptance, "Exact own role observer required")
            self._bound(impl.role)
            return RenewalModalDispatcher(self, impl.role, ModalDispatcher(self._runtime, acceptance, client_rpc), rpc, wait)

    def new_deployer(self, *, rpc_timeout_seconds, wait_timeout_seconds):
        rpc = v2.base._seconds(rpc_timeout_seconds, 60); wait = v2.base._seconds(wait_timeout_seconds, 360)
        require(rpc <= wait, "Deployment wait must cover one bounded RPC")
        require(self._journal is not None, "Explicit renewal graph required")
        return OwnedRenewalDeployer(self, rpc, wait)

    def fence_role(self, role, *, timeout_seconds):
        """Close this role's admissions before waiting for all actual users.

Timeout retains the fence; a later explicit wait can obtain custody but never
regrant a consumed deployment. Other role operations remain independently usable.
        """
        timeout = v2.base._seconds(timeout_seconds, 300)
        with self.client_user():
            with self._condition:
                self._bound(role); state = self._roles[role]
                if not state["fenced"]: state.update(fenced=True, epoch=object(), renewal=None)
                deadline = time.monotonic() + timeout
                while state["users"] or state["operations"]:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, "Role users have not actually drained; fence retained")
                    self._condition.wait(remaining)
                return RoleFence(self, role, state["epoch"])

    def _fence(self, fence, *, idle):
        require(type(fence) is RoleFence and fence._owner is self and fence.role in self._roles, "Original role fence required")
        state = self._roles[fence.role]
        require(state["fenced"] and state["epoch"] is fence._epoch, "Role fence is stale")
        require(not idle or not state["users"] and not state["operations"], "Actual fenced users are still live")
        return state

    def cancel_unconsumed_fence(self, fence):
        with self._condition:
            self._owner._context(); state = self._fence(fence, idle=True)
            require(state["renewal"] is None, "A bound renewal fence requires explicit qualification, not cancellation")
            state.update(fenced=False, epoch=None); self._condition.notify_all()
        return dict(role=fence.role, fence_released=True, dispatch_authorized=False)

    def release_qualified_role(self, fence, renewal_id):
        with self._condition:
            self._owner._context(); state = self._fence(fence, idle=True)
            require(state["renewal"] == renewal_id, "This fence owns a different renewal")
            with self._runtime._read() as c:
                value = self._journal._ready(c, renewal_id)
                require(value["material"]["role"] == fence.role, "Qualified renewal is another role")
            state.update(fenced=False, epoch=None, renewal=None); self._condition.notify_all()
        return dict(role=fence.role, fence_released=True, dispatch_authorized=False, retry_authorized=False)

    def _failure_cleanup(self, primary, ticket):
        """Two independent bounded attempts; never replace an existing control.

This retains custody, not a guarantee of successful stop/cancellation. Cleanup
errors stay private on the raised exception. Neither attempt marks completion.
        """
        chosen = primary; failures = []
        for action in (self.request_stop, ticket._cancel_once):
            try: action()
            except BaseException as cleanup:
                failures.append(cleanup)
                if isinstance(chosen, Exception) and not isinstance(cleanup, Exception): chosen = cleanup
        chosen.loop_ticket = ticket
        if failures: chosen.renewal_cleanup_failures = tuple(failures)
        return chosen

    def _invoke(self, facade, route, identifier, *, expected_head=None, fence=None):
        """Fixed four routes only. A real v2 lease follows actual async lifetime."""
        v2.base._synchronous_caller(); _sources(); lease = self.client_user(); lease.__enter__()
        registered = False
        try:
            with self._condition:
                self._bound(facade.role if hasattr(facade, "role") else fence.role)
                role = facade.role if hasattr(facade, "role") else fence.role
                state = self._roles[role]; rpc, loop = self._owner._context()
                require(facade._owner is self, "Facade belongs to another owned client")
                if route in {"send", "read"}:
                    require(not state["fenced"], "Role is fenced")
                    require((route == "send" and type(facade) is RenewalModalDispatcher)
                            or (route == "read" and type(facade) is RenewalModalObserver), "Closed role route required")
                    collaborator = facade._dispatcher if route == "send" else facade._readback
                    require(collaborator._runtime is self._runtime and collaborator._rpc is rpc
                            and collaborator._acceptance is self._journal.acceptance(role), "Original role/client binding changed")
                    if route == "send":
                        with self._runtime._read() as c: self._journal._send_gate(c, role, identifier)
                else:
                    require(type(facade) is OwnedRenewalDeployer and route in {"deploy", "deployment_readback"}, "Closed deployment route required")
                    self._fence(fence, idle=True)
                    with self._runtime._read() as c:
                        value, _ = self._journal._intent(c, identifier)
                        require(value["material"]["role"] == role, "Renewal belongs to another role")
                    require(state["renewal"] in {None, identifier}, "Fence already owns another renewal")
                    state["renewal"] = identifier
                require(sum(len(item["operations"]) for item in self._roles.values()) < 64, "Bounded async custody required")
                operation = v2._Operation(bridge.LifecycleTicket(loop)); key = object()
                state["operations"][key] = operation; registered = True
                object.__setattr__(facade, "_ticket", operation.ticket)
            async def use():
                if route == "send":
                    return await facade._dispatcher.send_submission_once(identifier, expected_head=expected_head, timeout_seconds=facade._rpc_timeout)
                if route == "read": return await facade._readback.read_submission_once(identifier, timeout_seconds=facade._rpc_timeout)
                transport = ModalDeploymentTransport(rpc._client, timeout_seconds=facade._rpc_timeout)
                object.__setattr__(facade, "_transport", transport)
                if route == "deploy": return await self._journal._deploy(identifier, transport=transport, expected_head=expected_head)
                return await self._journal._observe(identifier, transport=transport)
            def completed(_future):
                try: lease.__exit__(None, None, None)
                finally:
                    with self._condition: state["operations"].pop(key, None); self._condition.notify_all()
            try:
                operation.ticket._completion.add_done_callback(completed)
                operation.driver = operation.ticket._drive(use)
                operation.scheduled = asyncio.run_coroutine_threadsafe(operation.driver, loop)
            except BaseException as exc:
                if not isinstance(exc, Exception): raise
                raise v2.ModalClientUseError("renewal_scheduling_unknown", self, operation.ticket) from None
            try: outcome = operation.ticket._completion.result(timeout=facade._wait_timeout)
            except FutureTimeout:
                raise v2.ModalClientUseError("renewal_wait_unknown", self, operation.ticket) from None
            if outcome.error is not None:
                raise outcome.error
            return outcome.value
        except BaseException as exc:
            # Include interruption anywhere after registration, not just the
            # scheduler call/readiness wait. An unscheduled ticket is still
            # unresolved custody; never assume that an interrupted handoff lost.
            if registered:
                exc.loop_ticket = operation.ticket
                if not operation.ticket.snapshot()["lifecycle_finished"] or not isinstance(exc, Exception):
                    chosen = self._failure_cleanup(exc, operation.ticket)
                    if chosen is not exc: raise chosen from None
            raise
        finally:
            # A scheduled or ambiguously scheduled ticket owns the lease. Only
            # its actual completion callback releases it; never caller timeout.
            if not registered: lease.__exit__(None, None, None)


class RenewalModalDispatcher:
    __slots__ = ("_owner", "role", "_dispatcher", "_rpc_timeout", "_wait_timeout", "_ticket")
    def __setattr__(self, key, value): raise AttributeError("Owned dispatcher is immutable")
    def __init__(self, owner, role, dispatcher, rpc, wait):
        require(type(owner) is ModalCoordinatorLifecycleV3 and type(dispatcher) is ModalDispatcher and role in owner._roles,
                "Exact owned dispatcher collaborators required")
        owned_rpc, _ = owner._owner._context()
        require(dispatcher._runtime is owner._runtime and dispatcher._rpc is owned_rpc
                and dispatcher._acceptance is owner._journal.acceptance(role), "Dispatcher belongs to another role/client")
        for key, value in dict(_owner=owner, role=role, _dispatcher=dispatcher, _rpc_timeout=rpc, _wait_timeout=wait, _ticket=None).items(): object.__setattr__(self, key, value)
    @property
    def ticket(self): return self._ticket
    def send_submission_once(self, submission_id, *, expected_head):
        result = self._owner._invoke(self, "send", submission_id, expected_head=expected_head)
        require(type(result) is DispatchResult, "Original dispatch result required"); return result


class OwnedRenewalDeployer:
    __slots__ = ("_owner", "_rpc_timeout", "_wait_timeout", "_ticket", "_transport")
    def __setattr__(self, key, value): raise AttributeError("Owned deployer is immutable")
    def __init__(self, owner, rpc, wait):
        require(type(owner) is ModalCoordinatorLifecycleV3 and owner._journal is not None, "Exact bound renewal owner required")
        for key, value in dict(_owner=owner, _rpc_timeout=rpc, _wait_timeout=wait, _ticket=None, _transport=None).items(): object.__setattr__(self, key, value)
    @property
    def ticket(self): return self._ticket
    @property
    def private_receipts(self): return () if self._transport is None else self._transport.receipts
    def deploy_once(self, renewal_id, *, fence, expected_head):
        return self._owner._invoke(self, "deploy", renewal_id, expected_head=expected_head, fence=fence)
    def readback_once(self, renewal_id, *, fence):
        return self._owner._invoke(self, "deployment_readback", renewal_id, fence=fence)


class RenewalModalObserver:
    """New explicit source-pinned identity; no existing acceptance is rebound."""
    def __setattr__(self, key, value): raise AttributeError("Owned observer is immutable")
    def __init__(self, owner, role, rpc, wait):
        require(type(owner) is ModalCoordinatorLifecycleV3 and role in owner._roles, "Exact role owner required")
        for key, value in dict(_owner=owner, role=role, _rpc_timeout=rpc, _wait_timeout=wait, _ticket=None,
                               _acceptance=None, _readback=None, _bind_lock=threading.Lock()).items(): object.__setattr__(self, key, value)
    @property
    def ticket(self): return self._ticket
    def bind_acceptance_once(self, acceptance):
        with self._bind_lock:
            rpc, _ = self._owner._owner._context()
            require(self._acceptance is None and type(acceptance) is RemoteAcceptance and acceptance.runtime is self._owner._runtime
                    and type(acceptance.observer) is SourcePinnedObserver and acceptance.observer._implementation is self
                    and acceptance.observer.pins()["provider"] == "modal", "One explicit own Modal acceptance required")
            object.__setattr__(self, "_acceptance", acceptance)
            object.__setattr__(self, "_readback", ModalReadback(self._owner._runtime, acceptance, rpc))
    def read_submission(self, intent):
        require(type(intent) is dict and type(intent.get("submission_id")) is str, "Exact original intent required")
        fixed = self._acceptance.submission(intent["submission_id"])
        require(fixed == intent, "Original intent changed")
        bound = self._owner._invoke(self, "read", fixed["submission_id"])
        require(type(bound) is BoundReadback and bound.submission_id == fixed["submission_id"] and bound.intent_sha256 == digest(fixed)
                and bound.dispatch_request_sha256 == fixed["dispatch_request_sha256"] and type(bound.transport_receipt) is OutputReceipt,
                "Original readback binding differs")
        receipt = bound.transport_receipt
        if receipt.state not in {"completed", "failed"}: raise ModalObservationUnavailable("no_qualified_terminal_observation", bound)
        for blob in (bound.dispatch_response, receipt.raw_response): require(type(blob) is bytes and 0 < len(blob) <= MAX_EVIDENCE_BYTES, "Bounded private provider response required")
        returned = _return_binding(receipt.payload, fixed) if receipt.state == "completed" else None
        facts = dict(submission_id=bound.submission_id, intent_sha256=bound.intent_sha256, dispatch_request_sha256=bound.dispatch_request_sha256,
            provider="modal", **fixed["observer_pins"]["deployment_identity"], call_id=receipt.call_id, input_id=receipt.input_id, task_id=receipt.task_id,
            remote_job_id=receipt.call_id, remote_invocation_id=receipt.input_id, terminal_state=receipt.state, return_binding=returned)
        return ProviderObservation(facts, bound.dispatch_response, receipt.raw_response)
