"""Fixed witness graph and nonce RPCs with a current Runtime gate per send.

No client discovery, monkeypatching, arbitrary target, or execution authority.
The owning adapter supplies the exact durable claim; genuine SDK methods remain
owned by the caller's exclusively held, already authenticated client.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path

from . import modal_runtime_witness_deployment_v1 as v1
from . import modal_deployment_transport as base
from . import modal_rpc as rpc
from .contracts import require

V1_SHA256 = "f156485a986a5192beab99410ce5283793e73c264e27c755bec3f8a4f1828472"


def _owner(owner):
    from .modal_runtime_witness_effects_v1 import ModalRuntimeWitnessEffects
    require(type(owner) is ModalRuntimeWitnessEffects, "Exact witness Runtime owner required")
    require(hashlib.sha256(Path(v1.__file__).read_bytes()).hexdigest() == V1_SHA256,
            "Frozen witness profile changed")
    v1._base_source()


class GatedWitnessDeploymentTransport(base.ModalDeploymentTransport):
    __slots__ = ("_witness", "_client_mount", "_definition", "_schema", "_client_dependencies",
                 "_owner", "_binding", "_claim")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed gated witness transport")

    def __init__(self, client, *, owner, binding, claim):
        _owner(owner)
        self._owner, self._binding, self._claim = owner, binding, claim
        self._witness = self._client_mount = self._definition = self._schema = self._client_dependencies = None
        super().__init__(client, timeout_seconds=30)

    _check_client = v1.RuntimeWitnessDeploymentTransport._check_client
    claim_worker_graph = v1.RuntimeWitnessDeploymentTransport.claim_worker_graph
    claim_runtime_witness_graph = v1.RuntimeWitnessDeploymentTransport.claim_runtime_witness_graph
    _formats = v1.RuntimeWitnessDeploymentTransport._formats
    _function = v1.RuntimeWitnessDeploymentTransport._function
    _graph_ack = v1.RuntimeWitnessDeploymentTransport._graph_ack

    def _graph_request(self, name, request):
        try:
            v1.RuntimeWitnessDeploymentTransport._graph_request(self, name, request)
            self._owner._wire_gate(self._binding, self._claim, name,
                                   request.SerializeToString(deterministic=True))
        except BaseException:
            self._unknown = True
            raise


async def deploy_fresh_runtime_witness(config, *, transport):
    """Explicit successor: the same fixed graph, now with per-RPC Runtime gates."""
    v1._validate(config)
    require(type(transport) is GatedWitnessDeploymentTransport, "Exact gated witness transport required")
    _owner(transport._owner)
    transport.claim_runtime_witness_graph(config)
    from .modal_runtime_witness import modal_runtime_witness
    import modal
    image = modal.Image.from_id(config.candidate_modal_image_id)
    app = modal.App(config.app_name, include_source=False)
    function = app.function(
        image=image, secrets=[], cpu=(2, 2), memory=(2048, 2048), timeout=120, startup_timeout=120,
        gpu=None, min_containers=0, buffer_containers=0, max_containers=1, retries=0, serialized=False,
        include_source=False, enable_memory_snapshot=False, single_use_containers=True,
        block_network=True, restrict_modal_access=True, is_generator=False, i6pn=False,
        _experimental_restrict_output=True,
    )(modal_runtime_witness)
    await app.deploy.aio(client=transport.client, environment_name=config.environment_name, strategy="rolling")
    return v1._result(config, app.app_id, function.object_id, transport)


class GatedWitnessRpc(rpc.ModalRpc):
    """One genuine unary wrapper, finite deadline, retained late original ACK.

    The base codec/parser is unchanged. Sidecar bytes preserve ACKs which arrive
    after cancellation/expiry and therefore must not authorize the next phase.
    This is cooperative cancellation, not a hard stop for malicious Python.
    """
    def __init__(self, client, *, owner, binding, claim):
        _owner(owner)
        super().__init__(client)
        from modal._grpc_client import UnaryUnaryWrapper
        self.owner, self.binding, self.claim = owner, binding, claim
        self.wrapper_type, self.wrapper_call, self.wrapper_direct = (
            UnaryUnaryWrapper, UnaryUnaryWrapper.__call__, UnaryUnaryWrapper.direct)
        self.stub, self.pid, self.used = client.stub, os.getpid(), False
        self.methods = {n: getattr(self.stub, n) for n in ("FunctionMap", "FunctionGetOutputs")}
        self.routes = {n: (m.server_url, m.wrapped_method) for n, m in self.methods.items()}
        self.request_bytes = self.raw_response = None
        self.reason = "not_attempted"
        self._check()

    def _check(self):
        require(self.pid == os.getpid() and self._client.stub is self.stub
            and getattr(self._client, "_snapshotted", None) is False
            and getattr(self._client, "_owner_pid", self.pid) in (None, self.pid)
            and not getattr(self._client, "_closed", False)
            and self.wrapper_type.__call__ is self.wrapper_call and self.wrapper_type.direct is self.wrapper_direct,
            "Witness RPC client changed")
        for n, m in self.methods.items():
            require(type(m) is self.wrapper_type and getattr(self.stub, n) is m and m.client is self._client
                and m.server_url == self.routes[n][0] and m.wrapped_method is self.routes[n][1]
                and m.name == "/modal.client.ModalClient/" + n, "Witness RPC wrapper changed")

    def _method(self, name):
        require(name in self.methods, "Only nonce send/output read allowed")
        self._check()
        async def bounded(request, *, retry, timeout):
            require(retry is None and not self.used, "Single witness RPC required")
            api, loop, task = rpc._sdk(), asyncio.get_running_loop(), asyncio.current_task()
            require(task is not None and not task.cancelling(), "Caller already cancelling")
            raw = request.SerializeToString(deterministic=True)
            self._check()
            self.owner._wire_gate(self.binding, self.claim, name, raw)
            self.used, self.request_bytes, self.reason = True, raw, "in_flight"
            deadline = loop.time() + rpc._timeout(timeout)
            scope = asyncio.timeout_at(deadline)
            try:
                async with scope:
                    response = await self.methods[name](type(request).FromString(raw), retry=None, timeout=timeout)
            except BaseException as exc:
                self.reason = "rpc_failed_or_cancelled"
                if task.cancelling() and not isinstance(exc, (asyncio.CancelledError, GeneratorExit, KeyboardInterrupt, SystemExit)):
                    raise asyncio.CancelledError() from None
                raise
            maximum = rpc.MAX_ACK_BYTES if name == "FunctionMap" else rpc.MAX_RESPONSE_BYTES
            self.raw_response, _, error = rpc._raw(response, getattr(api, name + "Response"), maximum)
            self.reason = error or "bounded_response_received"
            if task.cancelling():
                self.reason = "cancelled_after_response"
                raise asyncio.CancelledError()
            if scope.expired() or loop.time() >= deadline:
                self.reason = "late_response"
                raise TimeoutError()
            self._check()
            self.owner._wire_gate(self.binding, self.claim, name, raw)
            require(error is None, "Bounded witness response required")
            return response
        return bounded
