"""694 closed, tracked coordinator composition; no client or credential factory.

The caller supplies the already-open exact lifecycle V2 and independently
installed fence/producer. Their durable writers, not this process-local owner,
consume each operation. A caller timeout is not completion: the real ticket and
client lease survive through private evidence retention. No arbitrary method,
coroutine, transport, retry, deployment override, or recovered permit is accepted.

This is trusted coordinator code, not an isolation boundary against Python code
with the same authority. Synthetic clients can satisfy object checks; tests of
those seams do not establish provider authentication or deployment qualification.
"""
from __future__ import annotations

import asyncio
import base64
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from types import ModuleType

from deploy import fixed_role_generation_evidence_v2 as codec
from deploy import fixed_role_generation_read_v2 as generation
from deploy import fixed_role_modal_deployment_v2 as deployment
from deploy.fixed_role_modal_transport_v3 import FixedRoleDeploymentTransport
from . import fixed_role_effect_ownership_v2 as effects
from . import fixed_role_target_fence_v2 as fences
from . import modal_coordinator_lifecycle_v2 as lifecycle
from . import modal_owned_loop as bridge
from .contracts import ContractError, canonical_json, digest, require
from .modal_observer import ModalObservationUnavailable, _return_binding
from .modal_rpc import ModalRpc, ModalRpcCancelled, OutputReceipt, SendReceipt, _sdk, _timeout
from .remote_acceptance import MAX_EVIDENCE_BYTES, ProviderObservation, RemoteAcceptance, SourcePinnedObserver
from .runtime import Runtime
from .source_phase import NOFOLLOW, source_map

REFUSAL = 'Fixed-role execution owner refused; retain private custody, never retry'
MAX_FAILURE_CAPTURE = 24 * 1024 * 1024
ROUTES = frozenset({'identity', 'retain_identity', 'deploy', 'retain_deployment',
    'generation', 'retain_generation', 'generation_failure', 'send', 'retain_send', 'read', 'retain_read'})
RETENTION = frozenset({'retain_identity', 'retain_deployment', 'retain_generation',
                      'generation_failure', 'retain_send', 'retain_read'})
_ACTIVE = ContextVar('fixed_role_execution_owner_active_v1', default=None)
_FENCE_NAMES = ('bind_owner_once', 'begin_generation_once', 'record_identity_once',
    'record_deployment_once', 'consume_generation_read_once', 'retain_generation_once',
    'retain_generation_failure_once')
_EFFECT_NAMES = ('bind_owner_once', 'commit_send_once', 'record_send_receipt_once',
                 'begin_read_once', 'retain_read_once')
_FENCE_METHODS = {name: getattr(fences.FixedRoleTargetFenceV2, name) for name in _FENCE_NAMES}
_EFFECT_METHODS = {name: getattr(effects.FixedRoleEffectOwnershipV2, name) for name in _EFFECT_NAMES}
_COLLABORATORS = (ModalRpc._method, ModalRpc.send_prepared, ModalRpc.read_once,
    lifecycle.ModalCoordinatorLifecycleV2.client_user, lifecycle.ModalCoordinatorLifecycleV2._context,
    lifecycle.ModalCoordinatorLifecycleV2.request_stop, lifecycle.ModalCoordinatorLifecycleV2.drain,
    bridge.LifecycleTicket._drive, bridge.LifecycleTicket._cancel_once, deployment.deploy_configured_role,
    generation.FixedRoleGenerationRead.read_once, codec.freeze_request, codec.capture, _return_binding)


def sources():
    """Flat repo-relative local closure; collaborators also verify their releases."""
    paths = ('src/research_lab/fixed_role_execution_owner_v1.py',
        'src/research_lab/fixed_role_effect_ownership_v2.py', 'src/research_lab/fixed_role_target_fence_v2.py',
        'src/research_lab/modal_coordinator_lifecycle_v2.py', 'src/research_lab/modal_coordinator_lifecycle_v1.py',
        'src/research_lab/modal_owned_loop.py', 'src/research_lab/modal_rpc.py', 'src/research_lab/modal_wire.py',
        'src/research_lab/modal_observer.py', 'src/research_lab/modal_readback.py',
        'src/research_lab/remote_acceptance.py', 'src/research_lab/contracts.py', 'src/research_lab/source_phase.py',
        'src/research_lab/modal_deployment_transport.py', 'deploy/fixed_role_modal_transport_v3.py',
        'deploy/fixed_role_modal_deployment_v2.py', 'deploy/fixed_role_generation_read_v2.py',
        'deploy/fixed_role_generation_evidence_v2.py')
    return source_map(Path(__file__).absolute().parents[2], paths, policy=NOFOLLOW)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


class FixedRoleOwnerError(ContractError):
    def __init__(self, reason, operation=None):
        super().__init__(REFUSAL + ': ' + reason)
        self.reason = reason
        self.operation = operation  # PRIVATE actual ticket/evidence, never a permission.
        self.ticket = None if operation is None else operation.ticket


@dataclass(slots=True)
class _Operation:
    ticket: object = field(repr=False)
    lease: object = field(repr=False)
    route: str
    subject: str
    lease_token: object = field(repr=False)
    key: object = field(default_factory=object, repr=False)
    driver: object = field(default=None, repr=False)
    scheduled: object = field(default=None, repr=False)
    private_evidence: object = field(default=None, repr=False)
    retention_error: BaseException | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class _PrivateReadback:
    """Only the new producer's exact custody; never fabricated old journal IDs."""
    submission_id: str
    intent_sha256: str
    dispatch_request_sha256: str
    dispatch_response: bytes = field(repr=False)
    transport_receipt: OutputReceipt = field(repr=False)


def _failure_capture(permit, phase, *, identity=None, receipts=(), bundle=None, capture=None):
    require(phase in {'identity', 'deploy', 'generation'}, REFUSAL)
    value = dict(schema='fixed-role-generation-owner-failure/1', operation_id=permit.operation_id,
        phase=phase, configured_request_sha256=_sha(permit.configured_request_bytes),
        generation_input_sha256=bundle.sha256 if phase == 'generation' and bundle is not None else None,
        identity=codec._encoded(identity) if phase == 'identity' and identity is not None else None,
        deployment_receipts=[codec._encoded(r) for r in receipts] if phase == 'deploy' else [],
        generation_capture_b64=base64.b64encode(capture).decode('ascii')
            if phase == 'generation' and capture is not None else None)
    raw = canonical_json(value)
    require(len(raw) <= MAX_FAILURE_CAPTURE, REFUSAL)
    return raw


class FixedRoleExecutionOwner:
    """One exact existing lifecycle; finite configure/send/observer-read routes."""
    def __init_subclass__(cls, **kwargs):
        raise TypeError('Closed fixed-role owner')

    def __setattr__(self, name, value):
        raise ContractError('Fixed-role execution owner bindings are immutable')

    def __init__(self, runtime, *, lifecycle: lifecycle.ModalCoordinatorLifecycleV2,
                 fence, rpc_timeout_seconds=30, wait_timeout_seconds=60):
        require(type(self) is FixedRoleExecutionOwner and type(runtime) is Runtime
            and type(lifecycle) is globals()['lifecycle'].ModalCoordinatorLifecycleV2
            and lifecycle._runtime is runtime and type(fence) is fences.FixedRoleTargetFenceV2
            and fence.runtime is runtime, REFUSAL)
        rpc_seconds = _timeout(rpc_timeout_seconds)
        wait_seconds = bridge._seconds(wait_timeout_seconds, 900)
        require(wait_seconds >= rpc_seconds, REFUSAL)
        rpc, loop = lifecycle._context()
        module = sys.modules.get('modal._grpc_client')
        require(type(module) is ModuleType and module.__file__ == str(metadata.distribution('modal').locate_file('modal/_grpc_client.py')), REFUSAL)
        wrapper = module.UnaryUnaryWrapper
        # The complete fixed set is pinned once. No method-name API is exposed.
        names = tuple(dict.fromkeys((*generation.METHODS, 'FunctionMap', 'FunctionGetOutputs')))
        methods = {name: rpc._method(name) for name in names}
        values = dict(_runtime=runtime, _lifecycle=lifecycle, _fence=fence, _producer=None,
            _rpc=rpc, _client=rpc._client, _stub=rpc._client.stub, _loop=loop, _pid=os.getpid(),
            _wrapper=wrapper, _wrapper_call=wrapper.__call__, _wrapper_direct=wrapper.direct,
            _methods=methods, _routes={k: v.wrapped_method for k, v in methods.items()},
            _rpc_timeout=rpc_seconds, _wait_timeout=wait_seconds, _source_sha256=sources(),
            _operations={}, _observers={}, _lock=threading.RLock(), _condition=threading.Condition(),
            _last_operation=None, _send_operations={})
        for name, value in values.items():
            object.__setattr__(self, name, value)
        self._bindings()
        fence.bind_owner_once(self)

    @property
    def runtime(self):
        return self._runtime

    @property
    def ticket(self):
        return None if self._last_operation is None else self._last_operation.ticket

    def stop_requested(self):
        return bool(self._lifecycle.stop_event.is_set())

    def request_stop(self):
        self._lifecycle.request_stop()

    def drain(self, *, timeout_seconds):
        return self._lifecycle.drain(timeout_seconds=timeout_seconds)

    def snapshot(self):
        with self._lock:
            return dict(stop_requested=self.stop_requested(), active_operations=len(self._operations),
                operation=None if self.ticket is None else self.ticket.snapshot(),
                dispatch_authorized=False, retry_authorized=False, durable_receipt=False)

    def _bindings(self):
        require(sources() == self._source_sha256 and _COLLABORATORS == (
            ModalRpc._method, ModalRpc.send_prepared, ModalRpc.read_once,
            lifecycle.ModalCoordinatorLifecycleV2.client_user, lifecycle.ModalCoordinatorLifecycleV2._context,
            lifecycle.ModalCoordinatorLifecycleV2.request_stop, lifecycle.ModalCoordinatorLifecycleV2.drain,
            bridge.LifecycleTicket._drive, bridge.LifecycleTicket._cancel_once, deployment.deploy_configured_role,
            generation.FixedRoleGenerationRead.read_once, codec.freeze_request, codec.capture, _return_binding), REFUSAL)
        for name, method in _OWNER_METHODS.items():
            require(getattr(FixedRoleExecutionOwner, name) is method and name not in vars(self), REFUSAL)
        for cls, obj, pins in ((fences.FixedRoleTargetFenceV2, self._fence, _FENCE_METHODS),
                (effects.FixedRoleEffectOwnershipV2, self._producer, _EFFECT_METHODS)):
            for name, method in pins.items():
                require(getattr(cls, name) is method and (obj is None or name not in getattr(obj, '__dict__', {})), REFUSAL)
        require(self._lifecycle._rpc is self._rpc and self._rpc._client is self._client
            and self._client.stub is self._stub and self._client._owner_pid == self._pid == os.getpid()
            and self._client._snapshotted is False and self._client._closed is False
            and self._client.server_url == generation.ENDPOINT
            and self._client._cancellation_context_event_loop is self._loop
            and self._lifecycle._loop is self._loop and self._loop.is_running() and not self._loop.is_closed()
            and self._lifecycle._flags['scope_active'] is True
            and self._wrapper.__call__ is self._wrapper_call and self._wrapper.direct is self._wrapper_direct
            and not {'_method', 'send_prepared', 'read_once'} & vars(self._rpc).keys()
            and not {'_context', 'client_user', 'request_stop', 'drain'} & vars(self._lifecycle).keys(), REFUSAL)
        for name, method in self._methods.items():
            require(type(method) is self._wrapper and self._rpc._method(name) is method
                and getattr(self._stub, name) is method and method.client is self._client
                and method.server_url == generation.ENDPOINT and method.wrapped_method is self._routes[name]
                and method.name == '/modal.client.ModalClient/' + name, REFUSAL)

    def _assert_active(self, route):
        """Writer-side check of the live ticket/task/client, not a permit string."""
        self._bindings()
        active = _ACTIVE.get()
        require(route in ROUTES and type(active) is tuple and len(active) == 3
            and active[0] is self and active[2] == route, REFUSAL)
        operation = active[1]
        with self._lock, self._lifecycle._users:
            require(type(operation) is _Operation and self._operations.get(operation.key) is operation
                and self._lifecycle._operations.get(operation.key) is operation
                and operation.lease_token in self._lifecycle._leases
                and operation.ticket._task is asyncio.current_task()
                and asyncio.get_running_loop() is self._loop and not operation.ticket._completion.done(), REFUSAL)
        if route not in RETENTION:
            require(not self.stop_requested(), REFUSAL)
            if asyncio.current_task().cancelling():
                raise asyncio.CancelledError('Fixed-role operation cancelled before effect')

    @contextmanager
    def _phase(self, operation, route):
        require(route in ROUTES, REFUSAL)
        token = _ACTIVE.set((self, operation, route))
        try:
            self._assert_active(route)
            yield
        finally:
            _ACTIVE.reset(token)

    def new_observer(self, role):
        require(role in {'training', 'evaluation'}, REFUSAL)
        with self._lock:
            self._lifecycle._context(); self._bindings()
            require(role not in self._observers, REFUSAL)
            result = FixedRoleObserver(self, role)
            self._observers[role] = result
            return result

    def bind_producer_once(self, producer):
        with self._lock:
            self._bindings()
            require(self._producer is None and type(producer) is effects.FixedRoleEffectOwnershipV2
                    and producer.runtime is self._runtime, REFUSAL)
            for role, acceptance in producer._acceptances:
                implementation = self._observers.get(role)
                require(type(implementation) is FixedRoleObserver and implementation._acceptance is acceptance
                    and type(acceptance.observer) is SourcePinnedObserver
                    and acceptance.observer._implementation is implementation, REFUSAL)
            require({role for role, _ in producer._acceptances} == set(self._observers), REFUSAL)
            producer.bind_owner_once(self)
            object.__setattr__(self, '_producer', producer)

    def configure_once(self, operation_id, *, expected_head, command_id):
        return self._invoke('configure', operation_id, expected_head, command_id)

    def send_once(self, submission_id, *, expected_head, command_id):
        require(self._producer is not None, REFUSAL)
        return self._invoke('send', submission_id, expected_head, command_id)

    def wait_for_ack(self, submission_id, *, timeout_seconds):
        """Bounded START-side wait outside writers; never polls or repeats an RPC."""
        lifecycle.base._synchronous_caller()
        timeout = bridge._seconds(timeout_seconds, 60)
        with self._lock:
            operation = self._send_operations.get(submission_id)
        require(operation is not None, 'No locally tracked send to await')
        try:
            outcome = operation.ticket._completion.result(timeout=timeout)
        except FutureTimeout:
            raise FixedRoleOwnerError('ack_wait_unknown', operation) from None
        if outcome.error is not None:
            raise FixedRoleOwnerError('ack_not_qualified', operation) from None
        # The caller must re-enter the original START writer and revalidate the
        # durable ACK/generation. Completion alone conveys no START permission.
        return dict(operation_finished=True, start_authorized=False, retry_authorized=False)

    def _invoke(self, route, subject, expected_head=None, command_id=None, intent=None, observer=None):
        lifecycle.base._synchronous_caller()
        require(route in {'configure', 'send', 'read'} and type(subject) is str, REFUSAL)
        lease = self._lifecycle.client_user()
        with self._lifecycle._users:
            before = set(self._lifecycle._leases)
            lease.__enter__()
            added = self._lifecycle._leases - before
            require(len(added) == 1, REFUSAL)
            lease_token = next(iter(added))
        registered = False
        try:
            self._bindings()
            with self._lock, self._lifecycle._users:
                self._lifecycle._context()
                require(len(self._lifecycle._operations) < 64, REFUSAL)
                if route == 'send':
                    require(subject not in self._send_operations and len(self._send_operations) < 64, REFUSAL)
                operation = _Operation(bridge.LifecycleTicket(self._loop), lease, route, subject, lease_token)
                self._operations[operation.key] = self._lifecycle._operations[operation.key] = operation
                object.__setattr__(self, '_last_operation', operation)
                if route == 'send':
                    self._send_operations[subject] = operation
                if observer is not None:
                    object.__setattr__(observer, '_ticket', operation.ticket)
                registered = True
        finally:
            if not registered:
                lease.__exit__(None, None, None)

        async def use():
            if route == 'configure':
                return await self._configure(operation, subject, expected_head, command_id)
            if route == 'send':
                return await self._send(operation, subject, expected_head, command_id)
            return await self._read(operation, subject, intent, observer)

        def completed(_future):
            # The ticket is complete only after all coroutine/finally custody.
            # Both v2 registries and the actual client-user lease stay live until
            # this callback; cancelling the scheduling proxy does not release it.
            with self._lock, self._lifecycle._users:
                self._operations.pop(operation.key, None)
                self._lifecycle._operations.pop(operation.key, None)
                lease.__exit__(None, None, None)
                self._lifecycle._users.notify_all()
        try:
            operation.ticket._completion.add_done_callback(completed)
            operation.driver = operation.ticket._drive(use)
            operation.scheduled = asyncio.run_coroutine_threadsafe(operation.driver, self._loop)
        except BaseException as error:
            self.request_stop(); operation.ticket._cancel_once()
            if not isinstance(error, Exception):
                error.loop_ticket = operation.ticket
                raise
            raise FixedRoleOwnerError('operation_scheduling_unknown', operation) from None
        try:
            outcome = operation.ticket._completion.result(timeout=self._wait_timeout)
        except FutureTimeout:
            self.request_stop(); operation.ticket._cancel_once()
            raise FixedRoleOwnerError('operation_wait_unknown', operation) from None
        except BaseException as error:
            self.request_stop(); operation.ticket._cancel_once()
            error.loop_ticket = operation.ticket
            raise
        if outcome.error is not None:
            if not isinstance(outcome.error, Exception):
                self.request_stop(); outcome.error.loop_ticket = operation.ticket
                raise outcome.error
            raise FixedRoleOwnerError('operation_unqualified', operation) from None
        return outcome.value

    async def _identity(self, permit):
        """Finite predeployment empty TokenInfoGet with 663 private receipt type."""
        generation.source_fingerprints()  # Exact SDK source and descriptor closure.
        api = _sdk(); started = time.monotonic(); raw = size = None
        task = asyncio.current_task()
        receipt = generation.GenerationReadReceipt(0, 'TokenInfoGet', 'unknown', 'in_flight', _sha(b''), b'')
        scope = asyncio.timeout(self._rpc_timeout)
        def finish(reason):
            value = replace(receipt, state='response_received' if reason == 'bounded_response_matched' else 'unknown',
                reason=reason, response_bytes=raw, response_size=size, elapsed_seconds=time.monotonic() - started)
            # KeyboardInterrupt/SystemExit retain their category, so they need
            # not be custom receipt-bearing exceptions. Keep actual bytes in
            # the still-live operation as well as on ordinary read errors.
            active = _ACTIVE.get()
            if type(active) is tuple and active[0] is self:
                active[1].private_evidence = value
            return value
        try:
            self._assert_active('identity')
            async with scope:
                response = await self._methods['TokenInfoGet'](api.TokenInfoGetRequest(), retry=None, timeout=self._rpc_timeout)
            if type(response) is api.TokenInfoGetResponse:
                size = response.ByteSize()
                if size <= generation.MAX_RESPONSE_BYTES:
                    captured = response.SerializeToString(); size = len(captured)
                    if size <= generation.MAX_RESPONSE_BYTES:
                        raw = captured
            if task.cancelling():
                raise generation.GenerationReadCancelled(finish('rpc_cancelled'))
            require(not scope.expired() and time.monotonic() - started < self._rpc_timeout, REFUSAL)
            require(raw is not None, REFUSAL)
            parsed = api.TokenInfoGetResponse.FromString(raw)
            require(parsed.workspace_id == permit.expected_workspace_id
                and 0 < len(parsed.workspace_name.encode('utf-8')) <= 512
                and all(char.isprintable() for char in parsed.workspace_name), REFUSAL)
            self._assert_active('identity')
            require(time.monotonic() - started < self._rpc_timeout, REFUSAL)
            return finish('bounded_response_matched')
        except asyncio.CancelledError:
            raise generation.GenerationReadCancelled(finish('rpc_cancelled')) from None
        except Exception:
            reason = 'deadline_expired' if scope.expired() or time.monotonic() - started >= self._rpc_timeout else 'read_unqualified'
            raise generation.GenerationReadError(reason, finish(reason)) from None
        except BaseException as error:
            raise generation._safe_control(error, finish('control_interrupted')) from None

    async def _configure(self, operation, operation_id, expected_head, command_id):
        permit = identity = transport = bundle = reader = capture = read_permit = None
        phase = 'identity'
        try:
            with self._phase(operation, 'identity'):
                permit = self._fence.begin_generation_once(operation_id, expected_head=expected_head, command_id=command_id)
                require(type(permit) is fences.GenerationPermit, REFUSAL)
                identity = await self._identity(permit)
            with self._phase(operation, 'retain_identity'):
                dep_permit = self._fence.record_identity_once(permit, identity)
                require(type(dep_permit) is fences.DeploymentPermit, REFUSAL)
            phase = 'deploy'
            with self._phase(operation, 'deploy'):
                transport = FixedRoleDeploymentTransport(self._client, timeout_seconds=self._rpc_timeout)
                await deployment.deploy_configured_role(permit.configured_request_bytes, transport=transport)
            with self._phase(operation, 'retain_deployment'):
                self._fence.record_deployment_once(dep_permit, transport.receipts)
            phase = 'generation'
            binding = deployment.validate_request(permit.configured_request_bytes)
            creates = [r for r in transport.receipts if r.method == 'FunctionCreate']
            publishes = [r for r in transport.receipts if r.method == 'AppPublish']
            require(len(creates) == len(publishes) == 1, REFUSAL)
            value = generation.request(operation_id=permit.operation_id, expected_workspace_id=permit.expected_workspace_id,
                app_name=binding['app_name'], environment_name=binding['environment_name'], create=creates[0], publish=publishes[0],
                expected_sources=generation.source_fingerprints())
            bundle = codec.freeze_request(value)
            observation = None
            with self._phase(operation, 'generation'):
                read_permit = self._fence.consume_generation_read_once(dep_permit, bundle.raw)
                require(type(read_permit) is fences.GenerationReadPermit, REFUSAL)
                reader = generation.FixedRoleGenerationRead(self._rpc, value, timeout_seconds=self._rpc_timeout)
                generation_error = None
                try:
                    observation = await reader.read_once()
                except BaseException as caught:
                    generation_error = caught
                    raise
                finally:
                    # Preserve full actual leaf bytes even if its final check
                    # cancelled after all four ACKs; the owner still holds lease.
                    if reader.consumed:
                        operation.private_evidence = reader.receipts
                        try:
                            capture = codec.capture(reader, bundle).raw
                            operation.private_evidence = capture
                        except BaseException as capture_error:
                            operation.retention_error = capture_error
                            self.request_stop()
                            if generation_error is None:
                                raise
            with self._phase(operation, 'retain_generation'):
                return self._fence.retain_generation_once(read_permit, capture, observation,
                    self.stop_requested() or bool(asyncio.current_task().cancelling()))
        except BaseException as error:
            if phase == 'identity' and identity is None:
                candidate = getattr(error, 'receipt', None)
                if type(candidate) is not generation.GenerationReadReceipt:
                    candidate = operation.private_evidence
                identity = candidate if type(candidate) is generation.GenerationReadReceipt else None
            if permit is not None:
                try:
                    raw = _failure_capture(permit, phase, identity=identity,
                        receipts=() if transport is None else transport.receipts, bundle=bundle, capture=capture)
                    # Do not discard an unencoded original receipt tuple if
                    # codec capture itself failed. Both remain private custody.
                    operation.private_evidence = (raw, operation.private_evidence)
                    reason = 'phase_cancelled' if isinstance(error, asyncio.CancelledError) else (
                        'phase_unqualified' if isinstance(error, Exception) else 'control_interrupted')
                    with self._phase(operation, 'generation_failure'):
                        self._fence.retain_generation_failure_once(permit, phase, raw, reason)
                except BaseException as retention_error:
                    operation.retention_error = retention_error
                    self.request_stop()
            raise

    async def _send(self, operation, submission_id, expected_head, command_id):
        permit = receipt = None
        error = None
        try:
            with self._phase(operation, 'send'):
                permit = self._producer.commit_send_once(submission_id, expected_head=expected_head, command_id=command_id)
                require(type(permit) is effects.SendPermit, REFUSAL)
                self._assert_active('send')
                receipt = await self._rpc.send_prepared(permit.prepared_request, self._rpc_timeout)
                require(type(receipt) is SendReceipt, REFUSAL)
                if asyncio.current_task().cancelling():
                    receipt = replace(receipt, state='unknown', reason='rpc_cancelled')
                    raise ModalRpcCancelled(receipt)
        except BaseException as caught:
            error = caught
            if permit is not None:
                candidate = getattr(caught, 'receipt', None)
                receipt = candidate if type(candidate) is SendReceipt else SendReceipt('unknown', _sha(permit.prepared_request), 'owner_send_unknown')
            raise
        finally:
            if permit is not None and receipt is not None:
                operation.private_evidence = receipt
                try:
                    with self._phase(operation, 'retain_send'):
                        retained = self._producer.record_send_receipt_once(permit, receipt)
                except BaseException as retention_error:
                    operation.retention_error = retention_error
                    self.request_stop()
                    if error is None:
                        raise
        return retained

    async def _read(self, operation, submission_id, intent, observer):
        permit = receipt = None
        error = None
        try:
            with self._phase(operation, 'read'):
                require(type(observer) is FixedRoleObserver and observer._owner is self
                    and self._observers.get(observer._role) is observer, REFUSAL)
                observer._bindings()
                permit = self._producer.begin_read_once(submission_id)
                require(type(permit) is effects.ReadPermit and permit.intent_bytes == canonical_json(intent)
                    and type(permit.send_receipt) is SendReceipt and permit.send_receipt.state == 'accepted', REFUSAL)
                self._assert_active('read')
                receipt = await self._rpc.read_once(permit.call_id, permit.input_id, self._rpc_timeout)
                require(type(receipt) is OutputReceipt, REFUSAL)
                if asyncio.current_task().cancelling():
                    receipt = replace(receipt, state='unknown', reason='rpc_cancelled')
                    raise ModalRpcCancelled(receipt)
        except BaseException as caught:
            error = caught
            if permit is not None:
                candidate = getattr(caught, 'receipt', None)
                if type(candidate) is OutputReceipt:
                    receipt = candidate
                else:
                    try:
                        request = _sdk().FunctionGetOutputsRequest(function_call_id=permit.call_id, max_values=2,
                            timeout=min(25.0, self._rpc_timeout / 2), last_entry_id='0-0', clear_on_success=False, start_idx=0, end_idx=0)
                        receipt = OutputReceipt('unknown', permit.call_id, permit.input_id,
                            _sha(request.SerializeToString(deterministic=True)), 'owner_read_unknown')
                    except BaseException as capture_error:
                        # A source/descriptor failure cannot erase the original
                        # cancellation. The consumed read remains held unknown.
                        operation.retention_error = capture_error
                        self.request_stop()
            raise
        finally:
            if permit is not None and receipt is not None:
                operation.private_evidence = receipt
                try:
                    with self._phase(operation, 'retain_read'):
                        self._producer.retain_read_once(permit, receipt)
                except BaseException as retention_error:
                    operation.retention_error = retention_error
                    self.request_stop()
                    if error is None:
                        raise
        bound = _PrivateReadback(submission_id, digest(intent), intent['dispatch_request_sha256'],
            permit.send_receipt.raw_response, receipt)
        if receipt.state not in {'completed', 'failed'}:
            raise ModalObservationUnavailable('no_qualified_terminal_observation', bound)
        for blob in (permit.send_receipt.raw_response, receipt.raw_response):
            require(type(blob) is bytes and 0 < len(blob) <= MAX_EVIDENCE_BYTES, REFUSAL)
        returned = _return_binding(receipt.payload, intent) if receipt.state == 'completed' else None
        facts = dict(submission_id=submission_id, intent_sha256=digest(intent),
            dispatch_request_sha256=intent['dispatch_request_sha256'], provider='modal',
            **intent['observer_pins']['deployment_identity'], call_id=receipt.call_id, input_id=receipt.input_id,
            task_id=receipt.task_id, remote_job_id=receipt.call_id, remote_invocation_id=receipt.input_id,
            terminal_state=receipt.state, return_binding=returned)
        return ProviderObservation(facts, permit.send_receipt.raw_response, receipt.raw_response)


class FixedRoleObserver:
    """Concrete SourcePinnedObserver implementation, freshly enrolled per role."""
    def __init_subclass__(cls, **kwargs):
        raise TypeError('Closed fixed-role observer')

    def __setattr__(self, name, value):
        raise ContractError('Fixed-role observer bindings are immutable')

    def __init__(self, owner, role):
        require(type(owner) is FixedRoleExecutionOwner and role in {'training', 'evaluation'}, REFUSAL)
        for key, value in dict(_owner=owner, _role=role, _acceptance=None, _ticket=None, _lock=threading.Lock()).items():
            object.__setattr__(self, key, value)

    @property
    def ticket(self):
        return self._ticket

    def bind_acceptance_once(self, acceptance):
        with self._lock:
            require(self._acceptance is None and type(acceptance) is RemoteAcceptance
                and acceptance.runtime is self._owner.runtime and type(acceptance.observer) is SourcePinnedObserver
                and acceptance.observer._implementation is self, REFUSAL)
            object.__setattr__(self, '_acceptance', acceptance)
            self._bindings()

    def _bindings(self):
        require(type(self._acceptance) is RemoteAcceptance and self._acceptance.runtime is self._owner.runtime
            and type(self._acceptance.observer) is SourcePinnedObserver
            and self._acceptance.observer._implementation is self
            and self._acceptance.observer.pins()['provider'] == 'modal'
            and FixedRoleObserver.read_submission is _OBSERVER_READ
            and 'read_submission' not in vars(self), REFUSAL)

    def read_submission(self, intent):
        self._bindings()
        require(self._owner._producer is not None and type(intent) is dict
            and type(intent.get('submission_id')) is str
            and re.fullmatch(r'rsub_[0-9a-f]{64}', intent['submission_id']), REFUSAL)
        raw = canonical_json(intent)
        require(len(raw) <= 1024 * 1024, REFUSAL)
        fixed = json.loads(raw)
        require(canonical_json(fixed['observer_pins']) == canonical_json(self._acceptance.observer.pins()), REFUSAL)
        return self._owner._invoke('read', fixed['submission_id'], intent=fixed, observer=self)


_OWNER_METHODS = {name: getattr(FixedRoleExecutionOwner, name) for name in (
    '_bindings', '_assert_active', '_phase', '_invoke', '_identity', '_configure', '_send', '_read',
    'configure_once', 'send_once', 'new_observer', 'bind_producer_once', 'stop_requested')}
_OBSERVER_READ = FixedRoleObserver.read_submission
