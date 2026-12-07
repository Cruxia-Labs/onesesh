"""Qualified-role provisioning IPC; JSON and sealed byte custody are not permits.

Only the actual selected Rust peer may invoke a prepared operation. Native Rust
owns fresh consumption/read probes and promotion of complete private originals.
No standalone owner JSON, SDK token, path or callback selects authority here.
"""
import array
import asyncio
import base64
import binascii
from contextlib import redirect_stderr, redirect_stdout
import fcntl
import os
from pathlib import Path
import signal
import socket
import stat
import threading
import time

from . import rust_modal_provisioning_rpc_v1 as rpc
from . import rust_modal_sandbox_sidecar_v2 as launch
from . import rust_modal_sidecar_v1 as custody
from . import rust_systemd_identity_v2 as identity
from .rust_modal_provisioning_bootstrap_v1 import SOURCE_FILES

FRAME_PROFILE = "rust_modal_provisioning_ipc_v1"
RESULT_PROFILE = "rust_modal_provisioning_result_ipc_v1"
MAX_CONTROL, MAX_INPUT, MAX_PRIVATE = 65536, 1024 * 1024, 16 * 1024 * 1024
SEALS = 0x0f  # Linux F_SEAL_SEAL/SHRINK/GROW/WRITE; import stays inert elsewhere.


def canonical(raw, maximum):
    value = identity.decode(raw, maximum)
    rpc.need(rpc.record(value) == raw)
    return value


def reference(raw): return {"sha256": rpc.sha(raw), "size_bytes": len(raw)}


def raw_object(value, maximum):
    rpc.need(type(value) is dict and set(value) == {"raw_base64", "sha256", "size_bytes"}
        and rpc.digest(value["sha256"]) and type(value["size_bytes"]) is int
        and 0 <= value["size_bytes"] <= maximum and type(value["raw_base64"]) is str
        and len(value["raw_base64"]) <= 4 * ((maximum + 2) // 3))
    raw = None
    try: raw = base64.b64decode(value["raw_base64"], validate=True)
    except (ValueError, UnicodeError, binascii.Error): pass
    rpc.need(raw is not None and len(raw) == value["size_bytes"] and rpc.sha(raw) == value["sha256"]
        and base64.b64encode(raw).decode("ascii") == value["raw_base64"])
    return raw


def _stamp(m): return (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode, m.st_nlink,
    m.st_size, m.st_mtime_ns, m.st_ctime_ns)


class SealedPayload:
    """Owned immutable bytes only, never a source, read or mutation authority."""
    __slots__ = ("fd", "raw", "stamp", "closed")
    def __repr__(self): return "<SealedPayload private bytes>"
    def __copy__(self): raise TypeError("owned payload cannot be copied")
    def __deepcopy__(self, _): raise TypeError("owned payload cannot be copied")
    def __reduce_ex__(self, _): raise TypeError("owned payload cannot be serialized")
    def __init__(self, fd, expected, maximum, uid, gid):
        self.fd, self.closed = fd, False
        try:
            os.set_inheritable(fd, False)
            rpc.need(type(expected) is dict and set(expected) == {"sha256", "size_bytes"}
                and rpc.digest(expected["sha256"]) and type(expected["size_bytes"]) is int
                and 0 < expected["size_bytes"] <= maximum)
            m, flags = os.fstat(fd), fcntl.fcntl(fd, fcntl.F_GETFL)
            rpc.need(stat.S_ISREG(m.st_mode) and m.st_nlink == 0 and (m.st_uid, m.st_gid) == (uid, gid)
                and m.st_size == expected["size_bytes"] and flags & os.O_ACCMODE == os.O_RDONLY
                and not flags & (os.O_APPEND | getattr(os, "O_PATH", 0))
                and fcntl.fcntl(fd, fcntl.F_GET_SEALS) & SEALS == SEALS
                and os.readlink("/proc/self/fd/" + str(fd)).startswith("/memfd:"))
            self.stamp = _stamp(m); raw = bytearray()
            while len(raw) <= m.st_size:
                part = os.pread(fd, min(65536, m.st_size + 1 - len(raw)), len(raw))
                if not part: break
                raw.extend(part)
            rpc.need(len(raw) == m.st_size and rpc.sha(raw) == expected["sha256"])
            self.raw = bytes(raw); self.check()
        except BaseException:
            self.close(); raise
    def check(self):
        rpc.need(not self.closed and _stamp(os.fstat(self.fd)) == self.stamp
            and fcntl.fcntl(self.fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
            and fcntl.fcntl(self.fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
            and fcntl.fcntl(self.fd, fcntl.F_GET_SEALS) & SEALS == SEALS)
    def close(self):
        if not self.closed: self.closed = True; os.close(self.fd)


def sealed_output(raw, maximum):
    rpc.need(type(raw) is bytes and 0 < len(raw) <= maximum)
    writer, reader = None, None
    try:
        writer = os.memfd_create("provisioning-private-reply", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        offset = 0
        while offset < len(raw):
            count = os.write(writer, raw[offset:]); rpc.need(count > 0); offset += count
        os.fchmod(writer, 0o400); fcntl.fcntl(writer, fcntl.F_ADD_SEALS, SEALS)
        reader = os.open("/proc/self/fd/" + str(writer), os.O_RDONLY | os.O_CLOEXEC)
        owned_reader, reader = reader, None
        return SealedPayload(owned_reader, reference(raw), maximum, os.geteuid(), os.getegid())
    finally:
        for fd in (reader, writer):
            if fd is not None: os.close(fd)


async def _ready_socket(sock, write=False):
    loop, future = asyncio.get_running_loop(), asyncio.get_running_loop().create_future()
    fd = sock.fileno()
    def ready():
        if not future.done(): future.set_result(None)
    add, remove = (loop.add_writer, loop.remove_writer) if write else (loop.add_reader, loop.remove_reader)
    add(fd, ready)
    try: await future
    finally: remove(fd)


async def receive_frame(sock, deadline):
    """Own every received FD, including rejection/truncation/partial failures."""
    fds, raw, transferred = [], bytearray(), False
    try:
        async with asyncio.timeout_at(deadline / 1e9):
            wanted = 4
            while len(raw) < wanted:
                try:
                    part, ancillary, flags, _ = sock.recvmsg(wanted - len(raw), socket.CMSG_SPACE(16 * array.array("i").itemsize),
                        socket.MSG_CMSG_CLOEXEC)
                except BlockingIOError:
                    await _ready_socket(sock); continue
                valid = True
                for level, kind, data in ancillary:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        values = array.array("i")
                        values.frombytes(data[:len(data) - len(data) % values.itemsize]); fds.extend(values)
                        valid &= len(data) % values.itemsize == 0
                    else: valid = False
                rpc.need(valid and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and len(fds) <= 1 and part)
                raw.extend(part)
                if len(raw) == 4 and wanted == 4:
                    size = int.from_bytes(raw, "big"); rpc.need(0 < size <= MAX_CONTROL); wanted += size
            value = canonical(bytes(raw[4:]), MAX_CONTROL)
            transferred = True; return value, fds
    finally:
        if not transferred:
            for fd in fds: os.close(fd)


async def send_frame(sock, value, deadline, payload=None):
    raw = rpc.record(value); rpc.need(len(raw) <= MAX_CONTROL)
    message, offset = len(raw).to_bytes(4, "big") + raw, 0
    async with asyncio.timeout_at(deadline / 1e9):
        while offset < len(message):
            if payload is not None: payload.check()
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [payload.fd]))] if payload is not None and offset == 0 else []
            try: count = sock.sendmsg([message[offset:]], ancillary, socket.MSG_NOSIGNAL)
            except BlockingIOError:
                await _ready_socket(sock, True); continue
            rpc.need(count > 0); offset += count


def request(value, expected_phase, nonce, config_sha256):
    rpc.need(set(value) == {"schema_version", "profile", "phase", "exchange_nonce", "deadline_monotonic_ns",
        "config_sha256", "input_package", "preparation_sha256", "context"}
        and type(value["schema_version"]) is int and value["schema_version"] == 1 and value["profile"] == FRAME_PROFILE
        and value["phase"] == expected_phase and rpc.digest(value["exchange_nonce"])
        and (nonce is None or value["exchange_nonce"] == nonce) and value["config_sha256"] == config_sha256
        and type(value["deadline_monotonic_ns"]) is int
        and 0 < value["deadline_monotonic_ns"] - time.monotonic_ns() <= rpc.MAX_LEASE_NS)
    if expected_phase == "prepare": rpc.need(value["input_package"] is not None and value["preparation_sha256"] is None and value["context"] is None)
    elif expected_phase == "identity": rpc.need(value["input_package"] is value["preparation_sha256"] is value["context"] is None)
    else: rpc.need(value["input_package"] is None and rpc.digest(value["preparation_sha256"]) and type(value["context"]) is dict)
    return value


def prepare_package(c, raw, *, api=None):
    value = canonical(raw, MAX_PRIVATE)
    rpc.need(set(value) == {"schema_version", "profile", "instrument_base64", "request_base64", "context_files",
        "registry_secret", "credential", "original_result", "last_entry_id"}
        and type(value["schema_version"]) is int and value["schema_version"] == 1
        and value["profile"] == "rust_modal_provisioning_inputs_v1" and type(value["last_entry_id"]) is str
        and len(value["last_entry_id"]) <= 256)
    from .rust_modal_sandbox_rpc_v1 import unbase64
    instrument = unbase64(value["instrument_base64"], rpc.MAX_REQUEST)
    owned_request = unbase64(value["request_base64"], rpc.MAX_REQUEST)
    if value["original_result"] is not None:
        rpc.need(value["context_files"] is value["registry_secret"] is value["credential"] is None)
        return rpc.restore_image_observation(c, instrument, owned_request,
            raw_object(value["original_result"], MAX_PRIVATE), last_entry_id=value["last_entry_id"], api=api)
    rpc.need(len(raw) <= MAX_INPUT and value["last_entry_id"] == "")
    files, credential = value["context_files"], value["credential"]
    if files is not None:
        rpc.need(type(files) is dict and set(files) == rpc.CONTEXT_NAMES)
        files = {name: raw_object(item, rpc.MAX_REQUEST) for name, item in files.items()}
    if credential is not None:
        rpc.need(type(credential) is dict and set(credential) == {"selected", "password"})
        credential = (credential["selected"], credential["password"])
    return rpc.prepare(c, instrument, owned_request, context_files=files,
        registry_secret=value["registry_secret"], credential=credential, api=api)


class ExchangeServer(launch.ExchangeServer):
    """Reuse actual first-peer manager/pidfd latch; never accept frame origin flags."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs); self.pending_sockets = {}
    def sources(self):
        self.check(); root = Path(self.prepared.selected["source_directory"])
        return {name: self.prepared.sources[str(root / name)].sha256 for name in rpc.SOURCE_FILES}
    def response(self, value, state, package=None, preparation=None, prepared=None, result=None):
        return {"schema_version": 1, "profile": RESULT_PROFILE, "phase": value["phase"],
            "exchange_nonce": value["exchange_nonce"], "config_sha256": self.config_sha256,
            "input_package_sha256": package, "preparation_sha256": preparation,
            "prepared_proto_sha256": prepared.prepared_proto_sha256 if prepared else None,
            "state": state, "process": {"pid": os.getpid(), "uid": os.geteuid(), "gid": os.getegid()},
            "source_sha256": self.sources(), "private_result": reference(result) if result is not None else None}
    async def handle_socket(self, sock):
        task, payload, output, admitted = asyncio.current_task(), None, None, False
        try:
            self.check(); rpc.need(self.active_connections < 2)
            self.active_connections += 1; admitted = True; self.handlers[task] = sock
            peer = custody.peer_credentials(sock)
            await self.require_peer(peer)  # Kernel peer and manager before any frame.
            value, fds = await receive_frame(sock, time.monotonic_ns() + 2_000_000_000)
            try:
                request(value, "identity", None, self.config_sha256); rpc.need(not fds)
            finally:
                for fd in fds: os.close(fd)
            nonce, deadline = value["exchange_nonce"], value["deadline_monotonic_ns"]
            self.check(); rpc.need(custody.peer_credentials(sock) == peer)
            await send_frame(sock, self.response(value, "identity_observed"), deadline)
            value, fds = await receive_frame(sock, deadline)
            try:
                request(value, "prepare", nonce, self.config_sha256)
                rpc.need(value["deadline_monotonic_ns"] <= deadline and len(fds) == 1)
                deadline = value["deadline_monotonic_ns"]
                fd = fds.pop()
                payload = SealedPayload(fd, value["input_package"], MAX_PRIVATE, peer[1], peer[2])
            finally:
                for fd in fds: os.close(fd)
            self.check(); rpc.need(custody.peer_credentials(sock) == peer)
            prepared = prepare_package(self.rpc, payload.raw, api=self.factory.api)
            package_sha = rpc.sha(payload.raw)
            original = rpc.record({"schema_version": 1, "profile": "rust_modal_provisioning_prepared_v1",
                "config_sha256": self.config_sha256, "input_package_sha256": package_sha,
                "instrument_sha256": rpc.sha(rpc.record(prepared._instrument)), "request_sha256": prepared.request_sha256,
                "prepared_proto": rpc.raw_object(prepared._proto)})
            output = sealed_output(original, MAX_INPUT); preparation_sha = rpc.sha(original)
            await send_frame(sock, self.response(value, "prepared", package_sha, preparation_sha, prepared, original), deadline, output)
            output.close(); output = None; payload.close(); payload = None
            value, fds = await receive_frame(sock, deadline)
            try:
                phase = "observe" if prepared._phase == "image_observe" else "invoke"
                request(value, phase, nonce, self.config_sha256)
                rpc.need(not fds and value["preparation_sha256"] == preparation_sha and value["deadline_monotonic_ns"] <= deadline
                    and value["context"]["exchange_nonce"] == nonce
                    and value["context"]["deadline_monotonic_ns"] == value["deadline_monotonic_ns"])
            finally:
                for fd in fds: os.close(fd)
            deadline = value["deadline_monotonic_ns"]
            self.check(); rpc.need(custody.peer_credentials(sock) == peer)
            # A qualified compiled caller supplies the fresh native permit/read
            # probe; this context is comparison data, never its replacement.
            result = await rpc.exchange(prepared, value["context"], self.factory)
            self.check(); rpc.need(custody.peer_credentials(sock) == peer)
            original = rpc.record(result); output = sealed_output(original, MAX_PRIVATE)
            await send_frame(sock, self.response(value, "result", package_sha, preparation_sha, prepared, original), deadline, output)
            sock.shutdown(socket.SHUT_WR)  # Complete final frame/FD then EOF only.
        except (Exception, asyncio.CancelledError):
            pass  # EOF/loss is unknown. No error bodies, repair or resend.
        finally:
            try:
                for owned in (output, payload):
                    if owned is not None:
                        try: owned.close()
                        except OSError: pass
            finally:
                sock.close()
                if admitted: self.active_connections -= 1; self.handlers.pop(task, None)
    async def close(self):
        self.closing = True; self.cancelled.set()
        owned = list((self.pending_sockets | self.handlers).items())
        for task, _ in owned: task.cancel()
        if owned:
            _, pending = await asyncio.wait([task for task, _ in owned], timeout=3)
            for task, sock in owned:
                if task in pending: sock.close()
            rpc.need(not pending)
        if self.peer_task is not None:
            try:
                async with asyncio.timeout(2): await asyncio.shield(self.peer_task)
            except identity.IdentityError: pass
        if self.daemon is not None: self.daemon.close()


def activate_listener(sock, exchange, endpoint, prepared, own):
    sock.listen(2); sock.setblocking(False)
    rpc.need(sock.family == socket.AF_UNIX and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
        and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1)
    prepared.check(); own.check_lifetime(); rpc.need(not exchange.cancelled.is_set())
    endpoint.ready(own); exchange._ready = True


async def run(prepared):
    prepared.check(); selected = prepared.selected
    c = rpc.config(rpc.record(selected["rpc"]))
    rpc.need(rpc.source_hashes() == c.source_sha256)
    for name, digest in c.source_sha256.items():
        rpc.need(prepared.sources[str(Path(selected["source_directory"]) / name)].sha256 == digest)
    manager = own = endpoint = exchange = raw_socket = lock = owned = None
    parent_fd, accept_task, stopping = None, None, asyncio.Event()
    loop, cancelled, signals = asyncio.get_running_loop(), threading.Event(), []
    parent, leaf = Path(selected["socket_path"]).parent, Path(selected["socket_path"]).name
    def stop(*_): cancelled.set(); loop.call_soon_threadsafe(stopping.set)
    try:
        for signum in (signal.SIGTERM, signal.SIGINT):
            signals.append((signum, signal.getsignal(signum))); signal.signal(signum, stop)
        manager = identity.FixedSystemdReader(selected["systemd"])
        own = manager.observe_sidecar_self(cancelled)
        identity.notify_recipe(own._files[:-1]); endpoint = identity.NotifyEndpoint(prepared.notify)
        prepared.check(); own.check_lifetime(); rpc.need(not cancelled.is_set())
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        m = os.fstat(parent_fd)
        rpc.need((m.st_uid, m.st_gid, stat.S_IMODE(m.st_mode)) == (11002, 11001, 0o750)
            and os.readlink("/proc/self/fd/" + str(parent_fd)) == str(parent))
        lock = custody._instance_lock(parent_fd, leaf)
        try: os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError: pass
        else: rpc.need(False)
        credentials = prepared.private_credentials()
        try: factory = rpc.ProductionFactory(credentials)  # Imports only; no client/RPC.
        finally: credentials.clear()
        rpc.need(rpc.client_reference(factory.token_id) == c.expected_client_reference_sha256)
        prepared.check(); own.check_lifetime(); endpoint.check()
        rpc.need(_stamp(os.stat(parent, follow_symlinks=False)) == _stamp(os.fstat(parent_fd)))
        raw_socket, owned = custody._bind_socket(parent_fd, leaf)
        rpc.need(stat.S_ISSOCK(owned.st_mode) and (owned.st_uid, owned.st_gid, owned.st_nlink) == (11002, 11001, 1))
        exchange = ExchangeServer(prepared, c, factory, manager, own, cancelled)
        activate_listener(raw_socket, exchange, endpoint, prepared, own)
        async def accept():
            while True:
                sock, _ = await loop.sock_accept(raw_socket); sock.setblocking(False)
                if exchange.closing or len(exchange.pending_sockets) >= 2: sock.close(); continue
                task = asyncio.create_task(exchange.handle_socket(sock))
                exchange.pending_sockets[task] = sock  # Reserve before yielding.
                def finished(done):
                    held = exchange.pending_sockets.pop(done)
                    held.close()  # Also covers cancellation before first poll.
                    if not done.cancelled(): done.exception()
                task.add_done_callback(finished)
        accept_task = asyncio.create_task(accept())
        accept_task.add_done_callback(lambda _: stopping.set())
        await stopping.wait()
        if accept_task.done():
            await accept_task
            rpc.need(False)  # A stopped accept loop is never a healthy READY role.
    finally:
        failed = False
        if accept_task is not None:
            accept_task.cancel()
            try: await accept_task
            except asyncio.CancelledError: pass
            except BaseException: failed = True
        if exchange is not None:
            try: await exchange.close()
            except BaseException: failed = True
        if raw_socket is not None: raw_socket.close()
        if parent_fd is not None:
            try: await custody._cleanup_resources(None, None, parent_fd, owned, leaf, None)
            except BaseException: failed = True
        for resource in (own, manager):
            if resource is not None:
                try: resource.close()
                except BaseException: failed = True
        if lock is not None:
            try: os.close(lock)
            except BaseException: failed = True
        for signum, previous in signals:
            try: signal.signal(signum, previous)
            except BaseException: failed = True
        rpc.need(not failed)


def main_prepared(prepared):
    with redirect_stdout(custody._Quiet()), redirect_stderr(custody._Quiet()): asyncio.run(run(prepared))
    return 0
