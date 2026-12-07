"""Fixed-peer, private Sandbox IPC; not phase-ticket or financial authority.

Only the qualified Rust process may connect. Rust consumes each durable create
and bootstrap ticket before IPC. The additional in-process duplicate guard is
not restart authority. No fallback, resolver, credential discovery, retry,
provider object creation on startup, or public/private-result stdout is used.
The existing Function sidecar and its wire protocol remain independent.
"""
from __future__ import annotations

import asyncio
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import sys
import time

from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody

CONFIG_PROFILE = "rust_modal_sandbox_sidecar_config_v1"
MAX_EXCHANGES = 1024
MAX_READS = 4096


@dataclass(frozen=True, slots=True)
class Config:
    socket_path: str
    daemon_pid: int
    daemon_uid: int
    daemon_gid: int
    rpc: rpc.Config

    def validate(self):
        rpc.need(type(self.socket_path) is str)
        p = Path(self.socket_path)
        rpc.need(p.is_absolute() and str(p) == self.socket_path and ".." not in p.parts
                 and 0 < len(os.fsencode(p)) < 100)
        rpc.need(type(self.daemon_pid) is int and 0 < self.daemon_pid < 2**31
                 and all(type(v) is int and 0 <= v < 2**31 for v in (self.daemon_uid, self.daemon_gid)))
        rpc.need(type(self.rpc) is rpc.Config)
        self.rpc.validate()
        return self


def config(raw):
    v = rpc.decode(raw, rpc.MAX_CONFIG)
    rpc.need(set(v) == {"schema_version", "profile", "socket_path", "daemon_pid",
                       "daemon_uid", "daemon_gid", "rpc"}
             and type(v["schema_version"]) is int and v["schema_version"] == 1
             and v["profile"] == CONFIG_PROFILE and raw == rpc.record(v))
    return Config(v["socket_path"], v["daemon_pid"], v["daemon_uid"], v["daemon_gid"],
                  rpc.config(rpc.record(v["rpc"]))).validate()


class ExchangeServer:
    """Injected factories are inert test fixtures, never a production origin.

    The CLI constructs ProductionFactory itself from inherited private FDs.
    A wire frame cannot select a client, source path, endpoint or credentials.
    Each exchange obtains a fresh client and same-client account observation.
    """
    def __init__(self, selected, factory, sidecar_config_sha256):
        selected.validate()
        rpc.need(rpc.digest(sidecar_config_sha256))
        self.config, self.factory = selected, factory
        self.sidecar_config_sha256 = sidecar_config_sha256
        self.pid, self.loop = os.getpid(), asyncio.get_running_loop()
        self.seen, self.reads = set(), 0
        self.active_connections, self.handlers, self.closing = 0, {}, False

    def _unknown(self, value, raw, reason):
        result = rpc.initial_result(value, raw, rpc.source_hashes(), self.config.rpc,
                                    self.sidecar_config_sha256)
        result["reason"] = result["private_original"]["outcome"] = reason
        result["private_original"]["completed_monotonic_ns"] = time.monotonic_ns()
        return result

    async def exchange(self, raw):
        rpc.need(not self.closing and os.getpid() == self.pid
                 and asyncio.get_running_loop() is self.loop)
        v, _ = rpc.request(raw)
        left = v["deadline_monotonic_ns"] - time.monotonic_ns()
        if left <= 0:
            return self._unknown(v, raw, "expired")
        rpc.need(left <= rpc.MAX_LEASE_NS)
        if v["phase"] in {"create", "bootstrap"}:
            key = tuple(v[k] for k in ("authority_generation", "attempt_id", "phase"))
            if key in self.seen:
                return self._unknown(v, raw, "duplicate_consumption")
            if len(self.seen) >= MAX_EXCHANGES:
                return self._unknown(v, raw, "capacity")
            self.seen.add(key)  # Irreversible before any await, including client open.
        else:
            if self.reads >= MAX_READS:
                return self._unknown(v, raw, "capacity")
            self.reads += 1
        return await rpc.exchange(self.config.rpc, raw, self.factory,
                                  sidecar_config_sha256=self.sidecar_config_sha256)

    async def handle(self, reader, writer):
        admitted = False
        task = asyncio.current_task()
        try:
            rpc.need(not self.closing and self.active_connections < 2)
            self.active_connections += 1
            admitted = True
            self.handlers[task] = writer
            rpc.need(custody.peer_credentials(writer.get_extra_info("socket")) ==
                     (self.config.daemon_pid, self.config.daemon_uid, self.config.daemon_gid))
            async with asyncio.timeout(2):
                size = int.from_bytes(await reader.readexactly(4), "big")
                rpc.need(0 < size <= rpc.MAX_FRAME)
                raw = await reader.readexactly(size)
            output = rpc.record(await self.exchange(raw))
            writer.write(len(output).to_bytes(4, "big") + output)
            async with asyncio.timeout(2):
                await writer.drain()
        except (Exception, asyncio.CancelledError):
            pass  # Close only: no tracebacks, private exceptions or inferred nonexecution.
        finally:
            try:
                await custody._close_writer(writer)
            finally:
                if admitted:
                    self.active_connections -= 1
                    self.handlers.pop(task, None)

    async def close(self):
        self.closing = True
        owned = list(self.handlers.items())
        for task, writer in owned:
            writer.transport.abort()
            task.cancel()
        if owned:
            _, pending = await asyncio.wait([task for task, _ in owned], timeout=1)
            rpc.need(not pending)


def _root_descriptor(fd, maximum):
    """The installed launcher passes root-owned, read-only, private regular FDs.

    This checks bytes/custody, not their scientific or spending authority. Rust
    independently joins the exact installed config and this live peer/process.
    """
    try:
        info = os.fstat(fd)
        rpc.need(info.st_uid == 0)
    except BaseException:
        # Ownership failure must close the inherited descriptor too.
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return custody._descriptor(fd, maximum)


async def _run(selected, credentials, config_sha256):
    selected.validate()
    rpc.need(sys.platform == "linux" and os.getuid() == os.geteuid() != 0
             and selected.daemon_uid != os.geteuid())
    rpc.need(rpc.source_hashes() == selected.rpc.source_sha256, "source_mismatch")
    parent, leaf = Path(selected.socket_path).parent, Path(selected.socket_path).name
    held = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    server = exchange = lock = raw_socket = owned = None
    try:
        info = os.fstat(held)
        rpc.need(info.st_uid == os.geteuid() and info.st_gid == selected.daemon_gid
                 and stat.S_IMODE(info.st_mode) == 0o750 and os.getegid() == selected.daemon_gid
                 and os.readlink(f"/proc/self/fd/{held}") == str(parent))
        lock = custody._instance_lock(held, leaf)
        try:
            os.stat(leaf, dir_fd=held, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise rpc.SandboxRefusal("request_refused")
        # Imports the pinned SDK but does not open a client or call a provider.
        factory = rpc.ProductionFactory(credentials)
        rpc.need(rpc.client_reference(factory.token_id) == selected.rpc.expected_client_reference_sha256)
        exchange = ExchangeServer(selected, factory, config_sha256)
        rpc.need(os.readlink(f"/proc/self/fd/{held}") == str(parent)
                 and os.stat(parent, follow_symlinks=False) == os.fstat(held))
        raw_socket, owned = custody._bind_socket(held, leaf)
        rpc.need(stat.S_ISSOCK(owned.st_mode) and owned.st_uid == os.geteuid()
                 and owned.st_gid == selected.daemon_gid and owned.st_nlink == 1)
        server = await asyncio.start_unix_server(exchange.handle, sock=raw_socket,
                                                limit=64 * 1024, backlog=2, start_serving=False)
        raw_socket = None
        await server.start_serving()
        os.write(1, b"modal_sandbox_sidecar_ready\n")
        async with server:
            await server.serve_forever()
    finally:
        try:
            await custody._cleanup_resources(server, None, held, owned, leaf, exchange)
        finally:
            if raw_socket is not None:
                raw_socket.close()
            if lock is not None:
                os.close(lock)


def main():
    unread = []
    try:
        rpc.need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
                 and not sys.flags.optimize and len(sys.argv) == 3)
        unread = [int(sys.argv[1]), int(sys.argv[2])]
        rpc.need(len(set(unread)) == 2 and all(v >= 3 for v in unread))
        cfg_raw = _root_descriptor(unread.pop(0), rpc.MAX_CONFIG)
        credentials_raw = _root_descriptor(unread.pop(0), 4096)
        selected = config(cfg_raw)
        credentials = rpc.decode(credentials_raw, 4096)
        # Remove ambient credential discovery, SDK settings and proxy selectors.
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8", PYTHONDONTWRITEBYTECODE="1")
        with redirect_stdout(custody._Quiet()), redirect_stderr(custody._Quiet()):
            asyncio.run(_run(selected, credentials, rpc.sha(cfg_raw)))
        return 0
    except BaseException:
        os.write(2, b"modal_sandbox_sidecar_unavailable\n")
        return 2
    finally:
        for fd in unread:
            if type(fd) is int and fd >= 3:
                try:
                    os.close(fd)
                except OSError:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
