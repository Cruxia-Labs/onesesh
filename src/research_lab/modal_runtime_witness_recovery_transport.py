"""Read-only-prefix recovery owner; unchanged fixed graph and per-send gates.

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
from . import modal_runtime_witness_transport_v2 as prior
from .contracts import require

V1_SHA256 = "f156485a986a5192beab99410ce5283793e73c264e27c755bec3f8a4f1828472"


def _owner(owner):
    from .modal_runtime_witness_recovery import ModalRuntimeWitnessRecovery
    require(type(owner) is ModalRuntimeWitnessRecovery, "Exact witness Runtime owner required")
    require(hashlib.sha256(Path(v1.__file__).read_bytes()).hexdigest() == V1_SHA256,
            "Frozen witness profile changed")
    v1._base_source()


def _loop_client(client):
    """Genuine opened clients must own every cached channel on this loop."""
    from modal.client import _Client
    if isinstance(client, _Client):
        loop = asyncio.get_running_loop()
        require(client._cancellation_context_event_loop is loop, "Client loop ownership mismatch")
        manager = client._connection_manager
        require(manager is not None and all(channel._loop is loop for channel in manager._channels.values()),
                "Channel loop ownership mismatch")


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

    def _check_client(self):
        v1.RuntimeWitnessDeploymentTransport._check_client(self)
        _loop_client(self._client)
    claim_worker_graph = v1.RuntimeWitnessDeploymentTransport.claim_worker_graph
    claim_runtime_witness_graph = v1.RuntimeWitnessDeploymentTransport.claim_runtime_witness_graph
    _formats = v1.RuntimeWitnessDeploymentTransport._formats
    _function = v1.RuntimeWitnessDeploymentTransport._function
    _graph_ack = v1.RuntimeWitnessDeploymentTransport._graph_ack

    _graph_request = prior.GatedWitnessDeploymentTransport._graph_request


async def deploy_fresh_runtime_witness(config, *, transport):
    """Same fixed graph with the explicit attempt-aware recovery owner."""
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

    # These frozen routines use only the instance's explicit owner and RPC
    # codec, not the old exact-owner constructor or import provenance.
    def _check(self):
        prior.GatedWitnessRpc._check(self)
        _loop_client(self._client)
    _method = prior.GatedWitnessRpc._method

