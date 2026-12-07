"""Nonroot, one-shot private Unix transport to the fixed root verifier broker.

The trusted coordinator constructs this client. It must retain the exact request
before execute. A lost reply never authorizes a second execute: explicitly
retrieve the original request. Neither peer authentication nor report validation
replaces the catalog's current accepted-effect/model/data checks.
"""
from __future__ import annotations

import os
from pathlib import Path
import socket
import stat
import struct
import time

from .contracts import ContractError
from .remote_verifier_broker_protocol_v1 import VerifierBrokerProtocol, MAX_RESPONSE_BYTES, _json, _hex
from .remote_verifier_broker_service_v1 import HEADER_LIMIT, SOCKET_NAME, encode_call, decode_reply

REFUSAL = "Private verifier transport outcome unavailable; do not repeat execution"


def _need(value):
    if not value:
        raise ContractError(REFUSAL)


def _socket_identity(path):
    parent = path.parent
    info = parent.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == 10001
          and stat.S_IMODE(info.st_mode) == 0o750)
    for ancestor in parent.parents:
        row = ancestor.lstat()
        _need(stat.S_ISDIR(row.st_mode) and row.st_uid == 0 and not row.st_mode & 0o022)
    row = path.lstat()
    _need(stat.S_ISSOCK(row.st_mode) and row.st_uid == 0 and row.st_gid == 10001
          and stat.S_IMODE(row.st_mode) == 0o660)
    return info.st_dev, info.st_ino, row.st_dev, row.st_ino


def _remaining(deadline):
    value = deadline - time.monotonic()
    _need(value > 0)
    return value


def _receive(connection, size, deadline):
    result = bytearray()
    while len(result) < size:
        connection.settimeout(_remaining(deadline))
        chunk = connection.recv(min(65536, size - len(result)))
        _need(chunk)
        result.extend(chunk)
    return bytes(result)


class VerifierBrokerClient:
    """Explicit execute/retrieve with no reconnect, resend or local fallback."""
    def __init__(self, *, socket_directory, protocol, expected_config_sha256, timeout_seconds=1860):
        _need(type(protocol) is VerifierBrokerProtocol)
        _need(type(socket_directory) is str and Path(socket_directory).is_absolute()
              and str(Path(socket_directory)) == socket_directory
              and ".." not in Path(socket_directory).parts)
        _need(type(timeout_seconds) is int and 1 <= timeout_seconds <= 1900)
        _hex(expected_config_sha256)
        self._path = Path(socket_directory) / SOCKET_NAME
        self._protocol, self._timeout = protocol, timeout_seconds
        self._config_sha256 = expected_config_sha256

    def execute(self, request_bytes):
        return self._exchange("execute", request_bytes)

    def retrieve(self, request_bytes):
        return self._exchange("retrieve", request_bytes)

    def _exchange(self, action, request_bytes):
        try:
            _need(os.uname().sysname == "Linux" and os.geteuid() == os.getegid() == 10001
                  and hasattr(socket, "SO_PEERCRED"))
            # All validation precedes connection and transmission.
            request = self._protocol.decode_request(request_bytes)
            frame = encode_call(action, request_bytes, expected_config_sha256=self._config_sha256)
            identity = _socket_identity(self._path)
            deadline = time.monotonic() + self._timeout
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(_remaining(deadline))
                connection.connect(str(self._path))
                peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _need(len(peer) == struct.calcsize("3i"))
                pid, uid, gid = struct.unpack("3i", peer)
                _need(pid > 0 and uid == gid == 0 and _socket_identity(self._path) == identity)
                connection.settimeout(_remaining(deadline))
                connection.sendall(frame)
                connection.shutdown(socket.SHUT_WR)
                prefix = _receive(connection, 4, deadline)
                length = struct.unpack("!I", prefix)[0]
                _need(0 < length <= HEADER_LIMIT)
                header_bytes = _receive(connection, length, deadline)
                header = _json(header_bytes, HEADER_LIMIT)
                size = header.get("response_size_bytes") if type(header) is dict else None
                _need(type(size) is int and 0 <= size <= MAX_RESPONSE_BYTES)
                body = _receive(connection, size, deadline)
                connection.settimeout(_remaining(deadline))
                _need(connection.recv(1) == b"")
            header, response = decode_reply(prefix + header_bytes + body,
                                           expected_request_sha256=request.request_sha256)
            result = None if response is None else self._protocol.decode_response(
                response, request_bytes=request_bytes)
            return dict(transport_status=header["status"], request_sha256=request.request_sha256,
                        response_bytes=response, response=result, retry_authorized=False)
        except Exception:
            raise ContractError(REFUSAL) from None
