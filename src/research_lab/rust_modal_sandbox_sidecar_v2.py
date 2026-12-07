"""Systemd V2 launch/first-peer composition around unchanged Sandbox RPC V1.

The ordinary owner/wire cannot select a factory, PID, unit, credential or path.
Rust still owns durable phase consumption and actual production promotion.
This module is imported only after the standalone bootstrap's source checks.
"""
import asyncio
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import os
from pathlib import Path
import signal
import socket
import stat
import threading
import time

from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody
from . import rust_systemd_identity_v2 as identity

MAX_EXCHANGES, MAX_READS = 1024, 4096


class ExchangeServer:
    """In-process limits supplement, never reconstruct, Rust's consumed ticket.

    The first actual peer selects one attempted manager acquisition. HTTP/IPC
    cancellation cannot turn that into another manager attempt or new identity.
    SDK operation/schema/original semantics remain in the reviewed RPC engine.
    """
    def __init__(self, prepared, selected_rpc, factory, manager, own, cancelled=None):
        self.prepared, self.rpc, self.factory, self.manager, self.own = prepared, selected_rpc, factory, manager, own
        self.config_sha256 = hashlib.sha256(prepared.config_raw).hexdigest()
        self.pid, self.loop = os.getpid(), asyncio.get_running_loop()
        self.seen, self.reads, self.handlers, self.closing = set(), 0, {}, False
        self.active_connections, self.peer, self.peer_task, self.daemon = 0, None, None, None
        self.cancelled = threading.Event() if cancelled is None else cancelled
        self._ready = False

    def check(self):
        rpc.need(self._ready and not self.closing and not self.cancelled.is_set()
            and os.getpid() == self.pid and asyncio.get_running_loop() is self.loop)
        self.prepared.check(); self.own.check_lifetime()
        if self.daemon is not None: self.daemon.check_lifetime()

    encode_reply = staticmethod(rpc.record)

    async def _acquire_peer(self, peer):
        # The server owns this task, independently of any connection future.
        # The only worker-thread wait is the fixed read-only manager acquisition.
        observed = await asyncio.to_thread(self.manager.observe_daemon_peer, peer, self.cancelled)
        if self.closing:
            observed.close(); raise identity.IdentityError()
        self.daemon = observed
        self.check()

    async def require_peer(self, peer):
        self.check()
        selected = self.prepared.selected["systemd"]["daemon"]
        rpc.need(type(peer) is tuple and len(peer) == 3 and type(peer[0]) is int and peer[0] > 0
            and peer[1:] == (selected["uid"], selected["gid"]))
        if self.peer_task is None:
            self.peer = peer
            self.peer_task = asyncio.create_task(self._acquire_peer(peer))
        rpc.need(peer == self.peer)
        await asyncio.shield(self.peer_task)
        self.check(); rpc.need(self.daemon is not None and self.daemon.main_pid == peer[0])

    async def begin_frame(self, reader, peer):
        await self.require_peer(peer)
        return b""

    def _unknown(self, value, raw, reason):
        result = rpc.initial_result(value, raw, rpc.source_hashes(), self.rpc, self.config_sha256)
        result["reason"] = result["private_original"]["outcome"] = reason
        result["private_original"]["completed_monotonic_ns"] = time.monotonic_ns()
        return result

    async def exchange(self, raw):
        self.check(); rpc.need(self.daemon is not None)
        value, _ = rpc.request(raw)
        left = value["deadline_monotonic_ns"] - time.monotonic_ns()
        if left <= 0: return self._unknown(value, raw, "expired")
        rpc.need(left <= rpc.MAX_LEASE_NS)
        if value["phase"] in {"create", "bootstrap"}:
            key = tuple(value[name] for name in ("authority_generation", "attempt_id", "phase"))
            if key in self.seen: return self._unknown(value, raw, "duplicate_consumption")
            if len(self.seen) >= MAX_EXCHANGES: return self._unknown(value, raw, "capacity")
            self.seen.add(key)  # Irreversible before SDK client preparation.
        else:
            if self.reads >= MAX_READS: return self._unknown(value, raw, "capacity")
            self.reads += 1
        self.check()
        return await rpc.exchange(self.rpc, raw, self.factory, sidecar_config_sha256=self.config_sha256)

    async def handle(self, reader, writer):
        task, admitted = asyncio.current_task(), False
        try:
            self.check(); rpc.need(self.active_connections < 2)
            self.active_connections += 1; admitted = True; self.handlers[task] = writer
            peer = custody.peer_credentials(writer.get_extra_info("socket"))
            prefix = await self.begin_frame(reader, peer)
            if prefix is None:
                return
            async with asyncio.timeout(2):
                size = int.from_bytes(prefix + await reader.readexactly(4 - len(prefix)), "big")
                rpc.need(0 < size <= rpc.MAX_FRAME)
                raw = await reader.readexactly(size)
            result = self.encode_reply(await self.exchange(raw))
            writer.write(len(result).to_bytes(4, "big") + result)
            async with asyncio.timeout(2): await writer.drain()
        except (Exception, asyncio.CancelledError):
            pass  # Close only. No private tracebacks or nonexecution inference.
        finally:
            try: await custody._close_writer(writer)
            finally:
                if admitted:
                    self.active_connections -= 1; self.handlers.pop(task, None)

    async def close(self):
        self.closing = True; self.cancelled.set()
        owned = list(self.handlers.items())
        for task, writer in owned:
            writer.transport.abort(); task.cancel()
        if owned:
            _, pending = await asyncio.wait([task for task, _ in owned], timeout=2)
            rpc.need(not pending)
        if self.peer_task is not None:
            try:
                async with asyncio.timeout(2): await asyncio.shield(self.peer_task)
            except (identity.IdentityError, rpc.SandboxRefusal): pass
        if self.daemon is not None: self.daemon.close()


async def _activate_listener(server, exchange, endpoint, prepared, own):
    # start_serving=False defers listen in asyncio. The actual kernel listener
    # must exist before PID1 receives READY, while application admission remains
    # closed until that one notification succeeds.
    await server.start_serving()
    listeners = server.sockets
    rpc.need(listeners is not None and len(listeners) == 1
        and listeners[0].family == socket.AF_UNIX
        and listeners[0].getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
        and listeners[0].getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1)
    prepared.check(); own.check_lifetime(); rpc.need(not exchange.cancelled.is_set())
    endpoint.ready(own)
    exchange._ready = True


async def run(prepared):
    """Called by the actual held standalone startup, never by owner JSON."""
    prepared.check()
    selected = prepared.selected
    selected_rpc = rpc.config(rpc.record(selected["rpc"]))
    rpc.need(rpc.source_hashes() == selected_rpc.source_sha256, "source_mismatch")
    for name, digest in selected_rpc.source_sha256.items():
        held = prepared.sources[str(Path(selected["source_directory"]) / name)]
        rpc.need(held.sha256 == digest)
    await serve_selected(prepared, selected_rpc, ExchangeServer)


async def serve_selected(prepared, selected_rpc, receiver_type):
    """Bind the local listener for an already verified, release-selected receiver."""
    selected = prepared.selected
    manager = own = endpoint = exchange = server = lock = raw_socket = owned = None
    parent_fd = None
    parent, leaf = Path(selected["socket_path"]).parent, Path(selected["socket_path"]).name
    stopping, loop = asyncio.Event(), asyncio.get_running_loop()
    cancelled, installed_signals = threading.Event(), []
    def request_stop(*_):
        cancelled.set(); loop.call_soon_threadsafe(stopping.set)
    try:
        # A synchronous handler also cancels the bounded pre-READY manager
        # acquisition while the main thread is performing that startup work.
        for signum in (signal.SIGTERM, signal.SIGINT):
            installed_signals.append((signum, signal.getsignal(signum)))
            signal.signal(signum, request_stop)
        # No daemon dependency exists before READY. The actual selected self
        # must first be Type=notify, activating/start, exact MainPID/invocation.
        manager = identity.FixedSystemdReader(selected["systemd"])
        own = manager.observe_sidecar_self(cancelled)
        identity.notify_recipe(own._files[:-1])  # Fragment and exact drop-ins.
        endpoint = identity.NotifyEndpoint(prepared.notify)
        prepared.check(); own.check_lifetime(); rpc.need(not cancelled.is_set())
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        before = os.fstat(parent_fd)
        daemon = selected["systemd"]["daemon"]
        sidecar = selected["systemd"]["sidecar"]
        rpc.need(before.st_uid == sidecar["uid"] and before.st_gid == daemon["gid"]
            and sidecar["gid"] == daemon["gid"] and stat.S_IMODE(before.st_mode) == 0o750
            and os.readlink("/proc/self/fd/" + str(parent_fd)) == str(parent))
        lock = custody._instance_lock(parent_fd, leaf)
        try: os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError: pass
        else: raise identity.IdentityError()
        # Only now imports the pinned SDK; no client/provider RPC is opened here.
        credentials = prepared.private_credentials()
        try:
            rpc.need(not cancelled.is_set()); factory = rpc.ProductionFactory(credentials)
        finally: credentials.clear()
        rpc.need(rpc.client_reference(factory.token_id) == selected_rpc.expected_client_reference_sha256)
        prepared.check(); own.check_lifetime(); endpoint.check()
        exchange = receiver_type(prepared, selected_rpc, factory, manager, own, cancelled)
        rpc.need(os.stat(parent, follow_symlinks=False) == os.fstat(parent_fd))
        raw_socket, owned = custody._bind_socket(parent_fd, leaf)
        rpc.need(stat.S_ISSOCK(owned.st_mode) and owned.st_uid == sidecar["uid"]
            and owned.st_gid == daemon["gid"] and owned.st_nlink == 1)
        server = await asyncio.start_unix_server(exchange.handle, sock=raw_socket,
            limit=64 * 1024, backlog=2, start_serving=False)
        raw_socket = None
        await _activate_listener(server, exchange, endpoint, prepared, own)
        async with server: await stopping.wait()
    finally:
        failed = False
        try:
            if parent_fd is not None:
                await custody._cleanup_resources(server, None, parent_fd, owned, leaf, exchange)
            elif exchange is not None: await exchange.close()
        except BaseException: failed = True
        finally:
            for resource in (raw_socket, own, manager):
                if resource is not None:
                    try: resource.close()
                    except BaseException: failed = True
            if lock is not None:
                try: os.close(lock)
                except BaseException: failed = True
            for signum, previous in installed_signals:
                try: signal.signal(signum, previous)
                except BaseException: failed = True
        if failed: raise identity.IdentityError("systemd_sidecar_cleanup_unknown")


def main_prepared(prepared):
    """No CLI/config fallback; the standalone bootstrap owns the private FDs."""
    with redirect_stdout(custody._Quiet()), redirect_stderr(custody._Quiet()):
        asyncio.run(run(prepared))
    return 0
