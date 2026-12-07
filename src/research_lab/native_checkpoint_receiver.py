"""Private native-checkpoint phase receiver for a pinned coordinator peer."""

import asyncio
import json
import os
import time

from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody
from .contracts import canonical_json, digest, require
from .native_checkpoint_frames import NativePhaseExchange, check_deployment
from .native_checkpoint_worker import specification

REQUEST_PROFILE = "native-checkpoint-sidecar-request/1"
MAX_WRITES = 1024
MAX_READS = 4096


class NativePhaseReceiver:
    """Serve private frames from one held daemon identity and fixed inputs.

    The installer supplies the selected config, specification, deployment, SDK
    factory and observed daemon peer. The request cannot override them.
    A process restart never supplies a Rust consumption permit.
    """

    def __init__(self, config, factory, *, spec, deployment, daemon_peer, check_lifetime=None):
        specification(spec)
        check_deployment(config, deployment)
        require(deployment["specification_sha256"] == digest(spec), "Native installed scope differs")
        require(type(daemon_peer) is tuple and len(daemon_peer) == 3
                and all(type(v) is int for v in daemon_peer)
                and daemon_peer[0] > 0 and min(daemon_peer[1:]) >= 0, "Pinned daemon peer required")
        self._config, self._factory = config, factory
        self._spec = bytes(canonical_json(spec))
        self._deployment = bytes(canonical_json(deployment))
        self._peer, self._pid, self._loop = daemon_peer, os.getpid(), asyncio.get_running_loop()
        self._check_lifetime = check_lifetime
        self._writes, self._reads = set(), 0
        self._handlers = set()
        self._closed = False

    def _check_peer(self, peer):
        require(peer == self._peer and not self._closed and os.getpid() == self._pid
                and asyncio.get_running_loop() is self._loop, "Native sidecar peer or lifetime differs")
        if self._check_lifetime is not None:
            self._check_lifetime()

    async def exchange(self, raw, peer):
        self._check_peer(peer)
        body = rpc.decode(raw)
        require(raw == rpc.record(body)
                and set(body) == {"schema", "frame_base64", "ticket", "consumption", "create", "task"}
                and body["schema"] == REQUEST_PROFILE, "Native sidecar request fields differ")
        inner = rpc.unbase64(body["frame_base64"], rpc.MAX_FRAME)
        frame, _ = rpc.request(inner)
        require(0 < frame["deadline_monotonic_ns"] - time.monotonic_ns() <= rpc.MAX_LEASE_NS,
                "Native phase lease expired or exceeds bound")
        adapter = NativePhaseExchange(
            self._config, self._factory, inner, spec=json.loads(self._spec),
            deployment=rpc.decode(self._deployment), ticket=body["ticket"],
            consumption=body["consumption"], create=body["create"], task=body["task"],
        )
        if frame["phase"] in ("create", "bootstrap"):
            key = (frame["authority_generation"], frame["attempt_id"], frame["phase"])
            require(len(self._writes) < MAX_WRITES and key not in self._writes,
                    "Native sidecar capacity or duplicate consumption")
            self._writes.add(key)
        else:
            require(self._reads < MAX_READS, "Native sidecar read capacity")
            self._reads += 1
        return await adapter.invoke()

    async def handle(self, reader, writer):
        handler = asyncio.current_task()
        try:
            peer = custody.peer_credentials(writer.get_extra_info("socket"))
            self._check_peer(peer)
            require(len(self._handlers) < 2, "Native sidecar connection capacity")
            self._handlers.add(handler)
            async with asyncio.timeout(2):
                size = int.from_bytes(await reader.readexactly(4), "big")
                require(0 < size <= rpc.MAX_FRAME, "Native sidecar frame size")
                raw = await reader.readexactly(size)
            response = rpc.record(await self.exchange(raw, peer))
            writer.write(len(response).to_bytes(4, "big") + response)
            async with asyncio.timeout(2):
                await writer.drain()
        except (Exception, asyncio.CancelledError):
            # Disconnect leaves the coordinator to reconcile the consumed effect.
            pass
        finally:
            try:
                await custody._close_writer(writer)
            finally:
                self._handlers.discard(handler)

    def close(self):
        self._closed = True

    async def shutdown(self):
        self.close()
        handlers = tuple(self._handlers)
        for handler in handlers:
            handler.cancel()
        if handlers:
            async with asyncio.timeout(2):
                await asyncio.gather(*handlers, return_exceptions=True)
