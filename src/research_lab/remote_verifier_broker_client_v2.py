"""Explicit qualified host-root endpoint outside the coordinator PID namespace.

This successor admits ONLY observed PID0/UID0/GID0 under a separately pinned,
expiring endpoint admission. There is no fallback to/from the frozen v1 mode.
All original protected-path, framing and report checks remain. Construction is
pure validation: no IPC, proc inspection, admission installation or authority.

Locally observed facts are boot ID, own PID/user namespaces, socket metadata,
time and kernel peer credentials. ``external_provenance`` is explicitly root's
qualified service/install/journal/descriptor-custody assertion, NOT locally
verified process identity, a signature, or wire authentication. The expected
admission digest must come from independently installed trusted authority; a
caller who invents a matching object and digest has not qualified a service.
Host root, stable root-controlled mounts/proc and trusted in-process code remain
trusted. FD delegation, service or namespace replacement requires admission
stop and explicit external requalification; socket identities alone cannot
detect every form of root-controlled FD delegation or inode reuse.
The host_pid namespace and the host side of shared_user are external assertions;
only this process's PID/user namespace identities can be checked here. Seven
days is the maximum declared admission interval, not a service uptime timer.

Private admission bytes never enter request bytes or scientific nonce identity.
Expiry or replacement before send refuses; after send it leaves uncertainty.
No reconnect, resend, automatic retrieve, changed request, or local execution.
Explicit retrieve sends only the original retained-only protocol operation.
Read-only local checks and a returned report do not authorize catalog adoption.
Admission renewal must preserve the original journal; a new journal, config,
path or timeout requires separately authorized reconciliation, not fresh execute.
"""
from __future__ import annotations

from contextlib import contextmanager
from functools import wraps
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time

from .contracts import ContractError, canonical_json, digest
from .remote_verifier_broker_protocol_v1 import VerifierBrokerProtocol, MAX_RESPONSE_BYTES, _json
from .remote_verifier_broker_service_v1 import HEADER_LIMIT, SOCKET_NAME, encode_call, decode_reply
from .remote_verifier_broker_client_v1 import _socket_identity, _receive, _remaining

REFUSAL = "Qualified private verifier transport unavailable; no repeat execution authorized"
MAX_ADMISSION_SECONDS = 7 * 24 * 60 * 60
TOPOLOGY = "host-root-outside-private-pidns/v1"
BOOT = "/proc/sys/kernel/random/boot_id"


def _need(value):
    if not value:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _fields(value, fields):
    _need(type(value) is dict and set(value) == set(fields))


def _hex(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _integer(value, *, minimum=1):
    _need(type(value) is int and minimum <= value < 2**63)


def _path(value):
    _need(type(value) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{1,500}", value) is not None
          and str(Path(value)) == value and not {".", ".."}.intersection(Path(value).parts))


def _pair(value):
    _need(type(value) is list and len(value) == 2)
    _integer(value[0], minimum=0); _integer(value[1])


def _validate_admission(value, expected_sha256, socket_directory, expected_config_sha256):
    """Closed shape/pin only; never implies external qualification occurred."""
    _hex(expected_sha256); _hex(expected_config_sha256); _path(socket_directory)
    _fields(value, {"schema_version", "kind", "topology", "socket_directory", "expected_config_sha256",
                    "boot_id", "namespaces", "socket_identity", "issued_at_unix", "expires_at_unix",
                    "external_provenance"})
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["kind"] == "qualified-host-verifier-endpoint/v1" and value["topology"] == TOPOLOGY
          and value["socket_directory"] == socket_directory
          and value["expected_config_sha256"] == expected_config_sha256)
    _need(type(value["boot_id"]) is str and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value["boot_id"]) is not None)
    ns = value["namespaces"]
    _fields(ns, {"host_pid", "coordinator_pid", "shared_user"})
    for pair in ns.values(): _pair(pair)
    _need(ns["host_pid"] != ns["coordinator_pid"])
    identities = value["socket_identity"]
    _fields(identities, {"directory", "socket"})
    for pair in identities.values(): _pair(pair)
    for name in ("issued_at_unix", "expires_at_unix"): _integer(value[name])
    _need(0 < value["expires_at_unix"] - value["issued_at_unix"] <= MAX_ADMISSION_SECONDS)
    external = value["external_provenance"]
    _fields(external, {"qualification_sha256", "installation_manifest_sha256", "journal_id",
                      "service_pid", "service_start_ticks", "service_cgroup_sha256", "listener_fd_custody"})
    for name in ("qualification_sha256", "installation_manifest_sha256", "journal_id", "service_cgroup_sha256"):
        _hex(external[name])
    for name in ("service_pid", "service_start_ticks"): _integer(external[name])
    _need(external["listener_fd_custody"] == "root-service-only")
    raw = canonical_json(value)
    _need(len(raw) <= 8192 and digest(value) == expected_sha256)
    return raw


@contextmanager
def _owned(value, close):
    try:
        yield value
    except BaseException as primary:
        try:
            close(value)
        except BaseException as cleanup:
            if isinstance(primary, Exception) and not isinstance(cleanup, Exception):
                raise cleanup from None
        raise
    else:
        close(value)


def _boot_id():
    fd = os.open(BOOT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with _owned(fd, os.close):
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and not before.st_mode & 0o022)
        raw = bytearray()
        while len(raw) <= 64:
            part = os.read(fd, 65 - len(raw))
            if not part: break
            raw.extend(part)
        _need(len(raw) == 37 and raw[-1:] == b"\n")
        after = os.fstat(fd)
        _need((before.st_dev, before.st_ino, before.st_mode, before.st_uid) ==
              (after.st_dev, after.st_ino, after.st_mode, after.st_uid))
        value = bytes(raw[:-1]).decode("ascii")
        _need(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value))
        return value


def _namespace(name):
    _need(name in {"pid", "user"})
    # Deliberately follow only these literal kernel proc namespace magic links.
    fd = os.open("/proc/self/ns/" + name, os.O_RDONLY)
    with _owned(fd, os.close):
        row = os.fstat(fd)
        return [row.st_dev, row.st_ino]


def _observed(path):
    return dict(boot_id=_boot_id(), coordinator_pid=_namespace("pid"), shared_user=_namespace("user"),
                socket_identity=_socket_identity(path))


def _check(admission, path):
    _need(os.uname().sysname == "Linux" and os.geteuid() == os.getegid() == 10001
          and hasattr(socket, "SO_PEERCRED"))
    now = time.time()
    _need(math.isfinite(now) and admission["issued_at_unix"] <= now < admission["expires_at_unix"])
    facts = _observed(path)
    _need(facts["boot_id"] == admission["boot_id"]
          and facts["coordinator_pid"] == admission["namespaces"]["coordinator_pid"]
          and facts["shared_user"] == admission["namespaces"]["shared_user"]
          and facts["socket_identity"] == tuple(admission["socket_identity"]["directory"]
                                               + admission["socket_identity"]["socket"]))
    # Proc/path checks may have blocked; never rely only on the earlier clock.
    now = time.time()
    _need(math.isfinite(now) and admission["issued_at_unix"] <= now < admission["expires_at_unix"])
    return facts["socket_identity"]


class VerifierBrokerClient:
    """Immutable one-shot client; admission installation is outside this API."""
    __slots__ = ("_path", "_protocol", "_timeout", "_config_sha256", "_admission_bytes")

    def __setattr__(self, name, value): raise AttributeError("Verifier client is immutable")
    def __delattr__(self, name): raise AttributeError("Verifier client is immutable")
    def __init_subclass__(cls, **kwargs): raise TypeError("Verifier client cannot be subclassed")

    @_safe
    def __init__(self, *, socket_directory, protocol, expected_config_sha256,
                 endpoint_admission, expected_endpoint_admission_sha256, timeout_seconds=1860):
        _need(type(self) is VerifierBrokerClient and type(protocol) is VerifierBrokerProtocol)
        _need(type(timeout_seconds) is int and 1 <= timeout_seconds <= 1900)
        raw = _validate_admission(endpoint_admission, expected_endpoint_admission_sha256,
                                  socket_directory, expected_config_sha256)
        for name, value in dict(_path=Path(socket_directory) / SOCKET_NAME, _protocol=protocol,
                               _timeout=timeout_seconds, _config_sha256=expected_config_sha256,
                               _admission_bytes=raw).items():
            object.__setattr__(self, name, value)

    def endpoint_admission(self):
        """PRIVATE provenance; not suitable for public responses or logs."""
        return json.loads(self._admission_bytes)

    def execute(self, request_bytes): return self._exchange("execute", request_bytes)
    def retrieve(self, request_bytes): return self._exchange("retrieve", request_bytes)

    @_safe
    def _exchange(self, action, request_bytes):
        request = self._protocol.decode_request(request_bytes)
        frame = encode_call(action, request_bytes, expected_config_sha256=self._config_sha256)
        admission = json.loads(self._admission_bytes)
        identity = _check(admission, self._path)
        deadline = time.monotonic() + self._timeout
        with _owned(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM), lambda value: value.close()) as connection:
            connection.settimeout(_remaining(deadline)); connection.connect(str(self._path))
            peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
            _need(type(peer) is bytes and len(peer) == struct.calcsize("iII"))
            _need(struct.unpack("iII", peer) == (0, 0, 0))
            _need(_check(admission, self._path) == identity)
            connection.settimeout(_remaining(deadline)); connection.sendall(frame)
            connection.shutdown(socket.SHUT_WR)
            prefix = _receive(connection, 4, deadline)
            length = struct.unpack("!I", prefix)[0]; _need(0 < length <= HEADER_LIMIT)
            header_bytes = _receive(connection, length, deadline)
            header = _json(header_bytes, HEADER_LIMIT)
            size = header.get("response_size_bytes") if type(header) is dict else None
            _need(type(size) is int and 0 <= size <= MAX_RESPONSE_BYTES)
            body = _receive(connection, size, deadline)
            connection.settimeout(_remaining(deadline)); _need(connection.recv(1) == b"")
            _need(_check(admission, self._path) == identity)
        header, response = decode_reply(prefix + header_bytes + body,
                                         expected_request_sha256=request.request_sha256)
        result = None if response is None else self._protocol.decode_response(response, request_bytes=request_bytes)
        return dict(transport_status=header["status"], request_sha256=request.request_sha256,
                    response_bytes=response, response=result, retry_authorized=False)
