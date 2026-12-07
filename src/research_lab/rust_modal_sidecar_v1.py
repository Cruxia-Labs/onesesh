"""Credential-scoped one-shot Modal IPC; not dispatch or compute authority.

The production entry point constructs its own pinned, prewarmed SDK client.
The coordinator must consume a durable permit before sending an IPC request.
The server cannot establish that consumption from uploaded JSON. Its in-memory
duplicate guard is additional protection, never durable recovery authority.
Raw acknowledgements are private, and receipt metadata is not an issuer signature.
No database, coordinator bearer, worker permission, pickle or retry is used here.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
from contextlib import redirect_stderr, redirect_stdout
from contextvars import ContextVar
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import time

PROFILE = "rust_modal_send_ipc_v1"
RESULT_PROFILE = "rust_modal_send_result_ipc_v1"
ENDPOINT = "https://api.modal.com"
MAX_FRAME = 3 * 1024 * 1024
MAX_INVOCATION = 1024 * 1024
MAX_PREPARED = MAX_INVOCATION + 1024
MAX_ACK = 64 * 1024
MAX_EXCHANGES = 1024
MAX_LEASE_NS = 30_000_000_000
_RPC_DEADLINE = ContextVar("rust_modal_original_send_deadline", default=None)
_FUNCTION_MAP = "/modal.client.ModalClient/FunctionMap"
REASONS = frozenset({"single_input_acknowledged", "rpc_exception", "rpc_cancelled",
    "response_type_mismatch", "response_size_exceeded", "response_size_changed",
    "ack_binding_incomplete", "ack_retry_policy_unqualified", "lease_expired",
    "duplicate_consumption", "sidecar_capacity", "sidecar_rpc_failure"})


class SidecarError(ValueError):
    """Fixed diagnostic only; never emit exception text or private context."""


def need(value):
    if not value:
        raise SidecarError("sidecar_refused")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identifier(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) is not None


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result)
        result[key] = value
    return result


def forbidden_number(_):
    raise SidecarError("sidecar_refused")


def decode(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME)
    result = None
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                            parse_float=forbidden_number, parse_constant=forbidden_number)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        pass
    need(type(result) is dict)
    return result


def unbase64(value, maximum):
    result = None
    try:
        need(type(value) is str and len(value) <= 4 * ((maximum + 2) // 3))
        decoded = base64.b64decode(value, validate=True)
        need(0 < len(decoded) <= maximum and base64.b64encode(decoded).decode("ascii") == value)
        result = decoded
    except (ValueError, TypeError, binascii.Error):
        pass
    need(result is not None)
    return result


def record(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True, allow_nan=False).encode("ascii")
    need(0 < len(raw) <= MAX_FRAME)
    return raw


def peer_credentials(sock):
    need(sys.platform == "linux" and hasattr(socket, "SO_PEERCRED"))
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)  # pid, uid, gid; kernel-provided


@dataclass(frozen=True, slots=True)
class Config:
    socket_path: str
    function_id: str
    daemon_pid: int
    daemon_uid: int
    daemon_gid: int

    def validate(self):
        p = Path(self.socket_path)
        need(p.is_absolute() and str(p) == self.socket_path and ".." not in p.parts
             and 0 < len(os.fsencode(p)) < 100)
        need(type(self.function_id) is str
             and re.fullmatch(r"fu-[A-Za-z0-9_-]{1,120}", self.function_id) is not None)
        need(type(self.daemon_pid) is int and self.daemon_pid > 0
             and all(type(v) is int and 0 <= v < 2**31 for v in (self.daemon_uid, self.daemon_gid)))


def request(raw):
    value = decode(raw)
    need(set(value) == {"schema_version", "profile", "exchange_nonce", "authority_generation",
         "consumption_command_id", "consumption_sequence", "attempt_id", "worker_id",
         "deadline_monotonic_ns", "prepared_request_base64", "invocation_base64"})
    need(type(value["schema_version"]) is int and value["schema_version"] == 1
         and value["profile"] == PROFILE and digest(value["exchange_nonce"]))
    need(all(identifier(value[k]) for k in ("authority_generation", "consumption_command_id",
                                           "attempt_id", "worker_id")))
    need(type(value["consumption_sequence"]) is int and 0 < value["consumption_sequence"] < 2**63
         and type(value["deadline_monotonic_ns"]) is int and 0 < value["deadline_monotonic_ns"] < 2**63)
    prepared = unbase64(value["prepared_request_base64"], MAX_PREPARED)
    invocation = unbase64(value["invocation_base64"], MAX_INVOCATION)
    return value, prepared, invocation


def response(value, prepared, reason, receipt=None, *, force_unknown=False):
    need(reason in REASONS)
    raw, call_id, input_id, state = None, None, None, "unknown"
    if receipt is not None:
        need(receipt.state in {"accepted", "unknown"}
             and (receipt.reason == reason or (force_unknown and reason == "lease_expired"))
             and receipt.request_sha256 == sha(prepared))
        raw = receipt.raw_response
        need(raw is None or (type(raw) is bytes and len(raw) <= MAX_ACK))
        call_id, input_id = receipt.call_id, receipt.input_id
        need(call_id is None or (type(call_id) is str and re.fullmatch(r"fc-[A-Za-z0-9_-]{1,120}", call_id)))
        need(input_id is None or (type(input_id) is str and re.fullmatch(r"in-[A-Za-z0-9_-]{1,120}", input_id)))
        if receipt.state == "accepted":
            need(receipt.reason == "single_input_acknowledged" and call_id and input_id and raw)
            if not force_unknown:
                state = "accepted"
    return {"schema_version": 1, "profile": RESULT_PROFILE,
        "exchange_nonce": value["exchange_nonce"], "request_sha256": sha(prepared),
        "state": state, "reason": reason, "call_id": call_id, "input_id": input_id,
        "raw_ack_base64": base64.b64encode(raw).decode("ascii") if raw is not None else None,
        "raw_ack_sha256": sha(raw) if raw is not None else None,
        "raw_ack_size": len(raw) if raw is not None else None}


async def _close_writer(writer):
    try:
        writer.close()
        async with asyncio.timeout(.25):
            await writer.wait_closed()
    except (Exception, asyncio.CancelledError):
        writer.transport.abort()


class ExchangeServer:
    """One prewarmed client owned by this process/event loop.

    Fixture injection tests this IPC boundary only. Normal startup always uses
    the private production factory below; wire input cannot select a client.
    """
    def __init__(self, config, rpc):
        config.validate()
        self.config, self.rpc = config, rpc
        self.pid, self.loop = os.getpid(), asyncio.get_running_loop()
        self.seen = set()
        self.active_connections = 0
        self.handlers = {}
        self.closing = False

    async def exchange(self, raw):
        need(os.getpid() == self.pid and asyncio.get_running_loop() is self.loop)
        value, prepared, invocation = request(raw)
        need(self.rpc.prepare_send(self.config.function_id, invocation) == prepared)
        remaining = value["deadline_monotonic_ns"] - time.monotonic_ns()
        if remaining <= 0:
            return response(value, prepared, "lease_expired")
        need(remaining <= MAX_LEASE_NS)
        key = tuple(value[k] for k in ("authority_generation", "attempt_id"))
        if key in self.seen:
            return response(value, prepared, "duplicate_consumption")
        if len(self.seen) >= MAX_EXCHANGES:
            return response(value, prepared, "sidecar_capacity")
        self.seen.add(key)  # No await before irreversible in-process consumption.
        token = _RPC_DEADLINE.set(value["deadline_monotonic_ns"])
        try:
            async with asyncio.timeout_at(value["deadline_monotonic_ns"] / 1e9):
                receipt = await self.rpc.send_prepared(prepared, remaining / 1e9,
                    deadline_monotonic_ns=value["deadline_monotonic_ns"])
            if time.monotonic_ns() >= value["deadline_monotonic_ns"]:
                return response(value, prepared, "lease_expired", receipt, force_unknown=True)
            return response(value, prepared, receipt.reason, receipt)
        except (Exception, asyncio.CancelledError):
            pass
        finally:
            _RPC_DEADLINE.reset(token)
        # Never return exception text or imply a failed send was not executed.
        return response(value, prepared, "sidecar_rpc_failure")

    async def handle(self, reader, writer):
        admitted = False
        task = asyncio.current_task()
        try:
            need(not self.closing and self.active_connections < 2)
            self.active_connections += 1
            admitted = True
            self.handlers[task] = writer
            peer = peer_credentials(writer.get_extra_info("socket"))
            need(peer == (self.config.daemon_pid, self.config.daemon_uid, self.config.daemon_gid))
            async with asyncio.timeout(2):
                size = int.from_bytes(await reader.readexactly(4), "big")
                need(0 < size <= MAX_FRAME)
                raw = await reader.readexactly(size)
            output = record(await self.exchange(raw))
            writer.write(len(output).to_bytes(4, "big") + output)
            async with asyncio.timeout(2):
                await writer.drain()
        except (Exception, asyncio.CancelledError):
            pass
        finally:
            try:
                await _close_writer(writer)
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
            need(not pending)


class _Quiet:
    def write(self, value):
        return len(value)

    def flush(self):
        pass


def _descriptor(fd, maximum):
    need(type(fd) is int and fd >= 3)
    try:
        need(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and before.st_uid in {0, os.geteuid()} and stat.S_IMODE(before.st_mode) in {0o400, 0o600}
             and 0 < before.st_size <= maximum)
        raw = os.pread(fd, maximum + 1, 0)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(len(raw) == before.st_size and tuple(getattr(before, k) for k in fields)
             == tuple(getattr(after, k) for k in fields))
        return raw
    finally:
        os.close(fd)


async def _cleanup_resources(server, client, held, owned, leaf, exchange=None):
    failed = False
    if server is not None:
        try:
            server.close()
        except BaseException:
            failed = True
    if exchange is not None:
        try:
            await exchange.close()
        except BaseException:
            failed = True
    if server is not None:
        try:
            async with asyncio.timeout(1):
                await server.wait_closed()
        except BaseException:
            failed = True
    if client is not None:
        if not await _close_client(client):
            failed = True
    try:
        if owned is not None:
            current = os.stat(leaf, dir_fd=held, follow_symlinks=False)
            need((current.st_dev, current.st_ino) == (owned.st_dev, owned.st_ino))
            os.unlink(leaf, dir_fd=held)
    except BaseException:
        failed = True
    finally:
        try:
            os.close(held)
        except BaseException:
            failed = True
    need(not failed)


async def _close_client(client):
    try:
        async with asyncio.timeout(1):
            await client._close()
        return True
    except BaseException:
        return False


async def _function_map_task(client, method, request, *, timeout=None, metadata=None):
    """Recheck inside the SDK's actual TaskContext task, after queueing delay.

    This gates entry to the RPC coroutine, not provider execution or every
    physical packet. Already begun network work may have an uncertain outcome.
    """
    deadline = _RPC_DEADLINE.get()
    need(method.name == _FUNCTION_MAP and type(deadline) is int and deadline > 0)

    async def guarded():
        remaining = (deadline - time.monotonic_ns()) / 1e9
        if remaining <= 0:
            raise TimeoutError("Modal send lease expired before RPC task entry")
        need(timeout is None or (type(timeout) in {float, int} and timeout > 0))
        actual_timeout = remaining if timeout is None else min(timeout, remaining)
        return await method(request, timeout=actual_timeout, metadata=metadata)

    return await client._call_safely(guarded(), method.name)


def _deadline_client_type(base):
    class DeadlineClient(base):
        async def _call_unary(self, method, request, *, timeout=None, metadata=None):
            if method.name == _FUNCTION_MAP:
                return await _function_map_task(self, method, request, timeout=timeout, metadata=metadata)
            return await super()._call_unary(method, request, timeout=timeout, metadata=metadata)
    return DeadlineClient


async def _production_rpc(credentials):
    # Isolated fresh process only. Prevent all SDK config/credential discovery.
    need(not any(k == "modal" or k.startswith("modal.") for k in sys.modules))
    need(set(os.environ) <= {"PATH", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"})
    os.environ["MODAL_CONFIG_PATH"] = "/dev/null"
    os.environ["MODAL_PROFILE"] = "default"
    os.environ["MODAL_LOGLEVEL"] = "ERROR"
    from .modal_rpc import ModalRpc, _sdk
    api = _sdk()
    from modal.client import _Client
    from google.protobuf.empty_pb2 import Empty
    client = _deadline_client_type(_Client)(ENDPOINT, api.CLIENT_TYPE_CLIENT,
                                          (credentials["token_id"], credentials["token_secret"]))
    try:
        # An authenticated readiness read occurs before the socket can accept sends.
        async with asyncio.timeout(6):
            await client._open()
            need(client.server_url == ENDPOINT and client.client_type == api.CLIENT_TYPE_CLIENT
                 and client._owner_pid == os.getpid() and client._snapshotted is False
                 and client._cancellation_context_event_loop is asyncio.get_running_loop())
            await client.stub.ClientHello(Empty(), retry=None, timeout=5.0)
        return client, ModalRpc(client)
    except BaseException:
        await _close_client(client)
        raise


def _instance_lock(parent_fd, leaf):
    need(type(leaf) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,90}", leaf) is not None)
    lock = os.open(leaf + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                   0o600, dir_fd=parent_fd)
    try:
        info = os.fstat(lock)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and info.st_nlink == 1 and info.st_size == 0 and stat.S_IMODE(info.st_mode) == 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = os.stat(leaf + ".lock", dir_fd=parent_fd, follow_symlinks=False)
        need((info.st_dev, info.st_ino) == (path.st_dev, path.st_ino))
        return lock
    except BaseException:
        os.close(lock)
        raise


def _bind_socket(parent_fd, leaf):
    # Unlike asyncio's path-based listener, bind never unlinks an existing socket.
    need(sys.platform == "linux" and re.fullmatch(r"[A-Za-z0-9_.-]{1,90}", leaf) is not None)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    owned = None
    try:
        sock.setblocking(False)
        sock.bind(f"/proc/self/fd/{parent_fd}/{leaf}")
        owned = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        need(stat.S_ISSOCK(owned.st_mode) and owned.st_uid == os.geteuid() and owned.st_nlink == 1)
        os.chmod(leaf, 0o660, dir_fd=parent_fd)
        after = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        need((owned.st_dev, owned.st_ino) == (after.st_dev, after.st_ino)
             and stat.S_IMODE(after.st_mode) == 0o660)
        return sock, after
    except BaseException:
        sock.close()
        if owned is not None:
            try:
                current = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == (owned.st_dev, owned.st_ino):
                    os.unlink(leaf, dir_fd=parent_fd)
            except OSError:
                pass  # Unknown cleanup remains a failed startup, never adoption.
        raise


async def _run(config, credentials):
    need(sys.platform == "linux" and os.getuid() == os.geteuid() != 0
         and config.daemon_uid != os.geteuid())
    config.validate()
    parent = Path(config.socket_path).parent
    held = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    server = client = exchange = None
    lock = raw_socket = None
    owned = None
    try:
        info = os.fstat(held)
        need(info.st_uid == os.geteuid() and info.st_gid == config.daemon_gid
             and stat.S_IMODE(info.st_mode) == 0o750 and os.getegid() == config.daemon_gid)
        need(os.readlink(f"/proc/self/fd/{held}") == str(parent))
        lock = _instance_lock(held, Path(config.socket_path).name)
        try:
            os.stat(Path(config.socket_path).name, dir_fd=held, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise SidecarError("sidecar_refused")
        client, rpc = await _production_rpc(credentials)
        exchange = ExchangeServer(config, rpc)
        need(os.readlink(f"/proc/self/fd/{held}") == str(parent)
             and os.stat(parent, follow_symlinks=False) == os.fstat(held))
        raw_socket, owned = _bind_socket(held, Path(config.socket_path).name)
        need(stat.S_ISSOCK(owned.st_mode) and owned.st_uid == os.geteuid()
             and owned.st_gid == config.daemon_gid and owned.st_nlink == 1)
        server = await asyncio.start_unix_server(exchange.handle, sock=raw_socket,
                                                 limit=64 * 1024, backlog=2, start_serving=False)
        raw_socket = None  # listener now owns the descriptor
        await server.start_serving()
        os.write(1, b"modal_sidecar_ready\n")
        async with server:
            await server.serve_forever()
    finally:
        try:
            await _cleanup_resources(server, client, held, owned, Path(config.socket_path).name, exchange)
        finally:
            if raw_socket is not None:
                raw_socket.close()
            if lock is not None:
                os.close(lock)


def main():
    unread = []
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
             and not sys.flags.optimize and len(sys.argv) == 3)
        unread = [int(sys.argv[1]), int(sys.argv[2])]
        need(len(set(unread)) == 2 and all(v >= 3 for v in unread))
        cfg_raw = _descriptor(unread.pop(0), 16384)
        credentials_raw = _descriptor(unread.pop(0), 4096)
        cfg = decode(cfg_raw)
        credentials = decode(credentials_raw)
        need(set(cfg) == {"schema_version", "profile", "socket_path", "function_id",
                         "daemon_pid", "daemon_uid", "daemon_gid"}
             and type(cfg["schema_version"]) is int and cfg.pop("schema_version") == 1
             and cfg.pop("profile") == PROFILE)
        need(set(credentials) == {"token_id", "token_secret"}
             and all(type(v) is str and re.fullmatch(r"[\x21-\x7e]{1,512}", v) for v in credentials.values()))
        config = Config(**cfg)
        # SDK warnings/exceptions never share the private response protocol/logs.
        with redirect_stdout(_Quiet()), redirect_stderr(_Quiet()):
            asyncio.run(_run(config, credentials))
        return 0
    except BaseException:
        os.write(2, b"modal_sidecar_unavailable\n")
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
