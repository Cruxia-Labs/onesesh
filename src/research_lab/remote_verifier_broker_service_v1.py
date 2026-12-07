"""Fixed Linux root verifier broker; no scientific/budget database access.

Root supplies a private hash-pinned config, not a wire caller. UID10001 may ask
only execute or retained-only retrieve for protocol-v1 bytes. Existing literal
runners retain all their Docker/image/numerical guards. The socket is separate
from root-only control/journal paths so the coordinator can traverse it.

One lifetime flock and sequential handling prevent concurrent service work.
ACTIVE.json is fsynced before runner invocation: any exception, interruption or
ambiguous publication leaves execution disabled across restart. Only verified
success plus durable response publication clears that exact latch. No automatic
operator recovery, retry, profile enrollment, plugin, shell or callback exists.

All requests, replies, reports and journal contents remain PRIVATE. Peer UID
authentication is not scientific accepted-effect authority. The coordinator's
future proxy/catalog must still join that authority and validate protocol bytes.
Socket recovery is disposable transport recovery, never journal/latch recovery.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time

from .contracts import ContractError, canonical_json, digest
from . import remote_verifier_runner as structural
from . import remote_evaluation_runner as evaluation
from .remote_verifier_broker_protocol_v1 import (
    VerifierBrokerProtocol, STRUCTURAL, EVALUATION, MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES, MAX_JSON_BYTES, _json, _hex, _fields,
)
from .remote_verifier_broker_journal_v1 import VerifierBrokerJournal

REFUSAL = "Private verifier broker refused; no retry authorized"
SOCKET_NAME, LOCK_NAME, ACTIVE_NAME = "verifier-broker.sock", "service.lock", "ACTIVE.json"
CALLER_UID = 10001
HEADER_LIMIT = 1024
NEW_SOURCES = ("remote_verifier_broker_protocol_v1.py", "remote_verifier_broker_journal_v1.py",
               "remote_verifier_broker_service_v1.py")


def _need(value):
    if not value:
        raise ContractError(REFUSAL)


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def source_fingerprints():
    root = Path(__file__).resolve().parent
    return dict(sorted({**structural.RemoteVerifierRunner.source_fingerprints(),
        **evaluation.RemoteEvaluationRunner.source_fingerprints(),
        **{name: _sha(structural._read(root / name, MAX_JSON_BYTES)) for name in NEW_SOURCES}}.items()))


def _platform():
    _need(os.uname().sysname == "Linux" and os.geteuid() == os.getegid() == 0
          and hasattr(socket, "SO_PEERCRED"))


def _owner(info, *, gid=0):
    _need(info.st_uid == 0 and info.st_gid == gid)


def _identity(info):
    return info.st_dev, info.st_ino


def _ancestors(path, *, client=False):
    for parent in path.parents:
        info = parent.lstat()
        _need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0)
        _need(not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX)
        if client:
            _need(info.st_mode & 0o001 or info.st_gid == CALLER_UID and info.st_mode & 0o010)


def _directory(path, *, client=False):
    _ancestors(path, client=client)
    info = path.lstat()
    _need(stat.S_ISDIR(info.st_mode))
    _owner(info, gid=CALLER_UID if client else 0)
    _need(stat.S_IMODE(info.st_mode) == (0o750 if client else 0o700))
    return _identity(info)


def _private_file(path, *, maximum=MAX_JSON_BYTES):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd); _owner(info)
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
              and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= maximum)
        with os.fdopen(os.dup(fd), "rb") as stream:
            blob = stream.read(maximum + 1)
        _need(len(blob) == info.st_size and structural._signature(info) == structural._signature(os.fstat(fd))
              and structural._signature(info) == structural._signature(path.lstat()))
        return blob, _identity(info)
    finally:
        os.close(fd)


def _sync(path, identity):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _need(_identity(os.fstat(fd)) == identity)
        os.fsync(fd)
    finally:
        os.close(fd)


def _new_private(path, blob):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd); _owner(info)
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(blob); stream.flush()
        os.fsync(fd)
        _need(_identity(path.lstat()) == _identity(info))
        return _identity(info)
    finally:
        os.close(fd)


def _configuration(raw):
    value = _json(raw, MAX_JSON_BYTES)
    _fields(value, {"schema_version", "kind", "socket_directory", "journal_directory", "journal_id",
                    "enrolled_profiles", "source_sha256", "limits"})
    _need(type(value["schema_version"]) is int and value["schema_version"] == 1
          and value["kind"] == "fixed-verifier-broker-service/v1")
    _hex(value["journal_id"])
    for name in ("socket_directory", "journal_directory"):
        structural._path(value[name])
    _need(value["socket_directory"] != value["journal_directory"])
    _fields(value["limits"], {"request_bytes", "receive_seconds", "send_seconds"})
    for name, maximum in (("request_bytes", MAX_REQUEST_BYTES), ("receive_seconds", 60), ("send_seconds", 30)):
        _need(type(value["limits"][name]) is int and 1 <= value["limits"][name] <= maximum)
    _need(value["source_sha256"] == source_fingerprints())
    VerifierBrokerProtocol(enrolled_profiles=value["enrolled_profiles"])
    for profile in value["enrolled_profiles"].values():
        runner = structural.RemoteVerifierRunner if profile["kind"] == "remote-verifier-runner/v1" else evaluation.RemoteEvaluationRunner
        _need(profile["source_sha256"] == runner.source_fingerprints())
    return value


def encode_call(action, request_bytes, *, expected_config_sha256):
    """Pure client framing. Send once, then shutdown(SHUT_WR); no retry policy."""
    _need(action in {"execute", "retrieve"} and type(request_bytes) is bytes
          and 0 < len(request_bytes) <= MAX_REQUEST_BYTES)
    _hex(expected_config_sha256)
    header = canonical_json(dict(schema_version=1, kind="verifier-broker-call/v1", action=action,
        request_sha256=_sha(request_bytes), request_size_bytes=len(request_bytes), config_sha256=expected_config_sha256))
    return struct.pack("!I", len(header)) + header + request_bytes


def _reply(request_sha, status, response=None):
    _need(status in {"retained", "consumed_uncertain", "refused"})
    if request_sha is not None: _hex(request_sha)
    _need((status == "retained") == (type(response) is bytes))
    body = b"" if response is None else response
    _need(len(body) <= MAX_RESPONSE_BYTES)
    header = canonical_json(dict(schema_version=1, kind="verifier-broker-reply/v1", request_sha256=request_sha,
        status=status, response_size_bytes=len(body), response_sha256=_sha(body) if body else None,
        retry_authorized=False))
    return struct.pack("!I", len(header)) + header + body


def decode_reply(frame, *, expected_request_sha256):
    """Pure client framing validation; caller must also decode the protocol reply."""
    _hex(expected_request_sha256)
    _need(type(frame) is bytes and 4 < len(frame) <= 4 + HEADER_LIMIT + MAX_RESPONSE_BYTES)
    length = struct.unpack("!I", frame[:4])[0]
    _need(0 < length <= HEADER_LIMIT)
    header = _json(frame[4:4 + length], HEADER_LIMIT)
    _fields(header, {"schema_version", "kind", "request_sha256", "status", "response_size_bytes", "response_sha256", "retry_authorized"})
    _need(type(header["schema_version"]) is int and header["schema_version"] == 1
          and header["kind"] == "verifier-broker-reply/v1" and header["retry_authorized"] is False
          and header["request_sha256"] in {None, expected_request_sha256})
    body = frame[4 + length:]
    _need(type(header["response_size_bytes"]) is int and header["response_size_bytes"] == len(body))
    _need(header["status"] in {"retained", "consumed_uncertain", "refused"})
    if header["status"] == "retained":
        _need(body and header["request_sha256"] == expected_request_sha256 and _sha(body) == header["response_sha256"])
    else:
        _need(not body and header["response_sha256"] is None
              and (header["status"] == "refused" or header["request_sha256"] == expected_request_sha256))
    return header, body or None


def _peer_uid(connection):
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _need(len(raw) == struct.calcsize("3i"))
    pid, uid, _ = struct.unpack("3i", raw)
    _need(pid > 0 and uid == CALLER_UID)
    return uid


def _receive(connection, size, deadline):
    chunks = bytearray()
    while len(chunks) < size:
        remaining = deadline - time.monotonic(); _need(remaining > 0)
        connection.settimeout(remaining)
        chunk = connection.recv(min(size - len(chunks), 65536))
        _need(chunk)
        chunks.extend(chunk)
    return bytes(chunks)


def _open_journal(config, protocol):
    return VerifierBrokerJournal(config["journal_directory"], protocol=protocol, journal_id=config["journal_id"])


class FixedVerifierBroker:
    """Construct from root policy, enter to listen, then serve_once/serve_forever.

    The operational journal must already be explicitly provisioned. This service
    never creates/replaces it. No socket-provided dependency or callback exists.
    """
    def __init__(self, *, config_path, expected_config_sha256):
        _platform(); _hex(expected_config_sha256)
        self._config_path = structural._path(config_path)
        self._control = self._config_path.parent
        self._control_identity = _directory(self._control)
        self._raw, self._config_identity = _private_file(self._config_path)
        _need(_sha(self._raw) == expected_config_sha256)
        self._config = _configuration(self._raw)
        self._socket_directory = Path(self._config["socket_directory"])
        self._socket_directory_identity = _directory(self._socket_directory, client=True)
        self._socket_path = self._socket_directory / SOCKET_NAME
        _need(len(os.fsencode(self._socket_path)) < 104 and self._socket_directory != self._control)
        self._journal_identity = _directory(Path(self._config["journal_directory"]))
        self._protocol = VerifierBrokerProtocol(enrolled_profiles=self._config["enrolled_profiles"])
        self._journal = _open_journal(self._config, self._protocol)
        self._listener = self._lock_fd = self._socket_identity = None

    def _recheck(self):
        _platform()
        _need(_directory(self._control) == self._control_identity
              and _directory(self._socket_directory, client=True) == self._socket_directory_identity
              and _directory(Path(self._config["journal_directory"])) == self._journal_identity)
        _need(_private_file(self._config_path) == (self._raw, self._config_identity)
              and self._config["source_sha256"] == source_fingerprints())
        if self._lock_fd is not None:
            info = os.fstat(self._lock_fd); _owner(info)
            _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                  and _identity(info) == _identity((self._control / LOCK_NAME).lstat()))

    def _socket_info(self):
        info = self._socket_path.lstat(); _owner(info, gid=CALLER_UID)
        _need(stat.S_ISSOCK(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o660)
        return _identity(info)

    def _stale_socket(self):
        if not self._socket_path.exists() and not self._socket_path.is_symlink(): return
        identity = self._socket_info()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(self._socket_path))
            except OSError as exc:
                _need(exc.errno == errno.ECONNREFUSED)
            else:
                raise ContractError(REFUSAL)
        self._recheck(); _need(self._socket_info() == identity)
        self._socket_path.unlink(); _sync(self._socket_directory, self._socket_directory_identity)

    def __enter__(self):
        _need(self._listener is None and self._lock_fd is None)
        self._recheck()
        lock = self._control / LOCK_NAME
        try: _new_private(lock, b"")
        except FileExistsError: pass
        _, identity = _private_file(lock)
        fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            _need(_identity(os.fstat(fd)) == identity)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_fd = fd
            self._recheck(); self._stale_socket()
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._listener = listener
            listener.bind(str(self._socket_path))
            os.chown(self._socket_path, 0, CALLER_UID); os.chmod(self._socket_path, 0o660)
            self._socket_identity = self._socket_info()
            _sync(self._socket_directory, self._socket_directory_identity)
            listener.listen(4); listener.settimeout(1)
            return self
        except BaseException:
            if self._lock_fd is None: os.close(fd)
            self._close(suppress=True)
            raise

    def _close(self, *, suppress):
        try:
            if self._listener is not None: self._listener.close()
            if self._socket_identity is not None:
                self._recheck(); _need(self._socket_info() == self._socket_identity)
                self._socket_path.unlink(); _sync(self._socket_directory, self._socket_directory_identity)
        except Exception:
            if not suppress: raise
        finally:
            if self._lock_fd is not None: os.close(self._lock_fd)
            self._listener = self._lock_fd = self._socket_identity = None

    def __exit__(self, kind, value, traceback):
        self._close(suppress=kind is not None)
        return False

    def _active(self):
        path = self._control / ACTIVE_NAME
        try: _private_file(path)
        except FileNotFoundError: return False
        return True  # Partial or uncertain content is consumed, not repairable.

    def _perform(self, action, raw, request_sha):
        _need(self._lock_fd is not None and self._listener is not None)
        self._recheck()
        request = self._protocol.decode_request(raw)
        _need(request.request_sha256 == request_sha)
        if action == "retrieve":
            response = self._journal.read_response(raw, expected_request_sha256=request_sha)
            return _reply(request_sha, "consumed_uncertain" if response is None else "retained", response)
        _need(action == "execute" and not self._active())
        claim = self._journal.claim(raw, expected_request_sha256=request_sha)
        active = canonical_json(dict(schema_version=1, kind="verifier-broker-active/v1",
            request_sha256=request_sha, binding=request.binding))
        active_path = self._control / ACTIVE_NAME
        identity = _new_private(active_path, active)
        _sync(self._control, self._control_identity)
        succeeded = False
        try:
            if request.binding["operation"] == STRUCTURAL:
                runner = structural.RemoteVerifierRunner(profile=request.profile)
                report = runner.verify_checkpoint(request.snapshot,
                    expected_snapshot_sha256=request.binding["snapshot_sha256"], checkpoint_name=request.binding["checkpoint_name"])
            else:
                _need(request.binding["operation"] == EVALUATION)
                runner = evaluation.RemoteEvaluationRunner(profile=request.profile)
                report = runner.verify(request.snapshot, expected_snapshot_sha256=request.binding["snapshot_sha256"])
            _need(type(report) is dict)
            self._recheck()
            response = self._protocol.encode_response(raw, report=report)
            succeeded = True
        except Exception:
            response = self._protocol.encode_response(raw)
        # BaseException deliberately propagates with active latch and consumed
        # journal intact. Missing response never justifies reexecuting the runner.
        self._journal.publish_response(raw, expected_request_sha256=request_sha,
            claim_token=claim.claim_token, response_bytes=response)
        if succeeded:
            _need(_private_file(active_path) == (active, identity))
            active_path.unlink(); _sync(self._control, self._control_identity)
        return _reply(request_sha, "retained", response)

    def _handle(self, connection):
        authenticated, request_sha = False, None
        try:
            _need(_peer_uid(connection) == CALLER_UID); authenticated = True
            deadline = time.monotonic() + self._config["limits"]["receive_seconds"]
            length = struct.unpack("!I", _receive(connection, 4, deadline))[0]
            _need(0 < length <= HEADER_LIMIT)
            header = _json(_receive(connection, length, deadline), HEADER_LIMIT)
            _fields(header, {"schema_version", "kind", "action", "request_sha256", "request_size_bytes", "config_sha256"})
            _need(type(header["schema_version"]) is int and header["schema_version"] == 1
                  and header["kind"] == "verifier-broker-call/v1" and header["action"] in {"execute", "retrieve"})
            _hex(header["request_sha256"]); request_sha = header["request_sha256"]
            _hex(header["config_sha256"])
            _need(header["config_sha256"] == _sha(self._raw))
            size = header["request_size_bytes"]
            _need(type(size) is int and 0 < size <= self._config["limits"]["request_bytes"])
            raw = _receive(connection, size, deadline)
            remaining = deadline - time.monotonic(); _need(remaining > 0)
            connection.settimeout(remaining); _need(connection.recv(1) == b"")
            _need(_sha(raw) == request_sha)
            response = self._perform(header["action"], raw, request_sha)
        except Exception:
            if not authenticated: return
            response = _reply(request_sha, "refused")
        connection.settimeout(self._config["limits"]["send_seconds"])
        try: connection.sendall(response)
        except OSError: pass  # Publication precedes send; retrieval never reruns.

    def serve_once(self):
        _need(self._listener is not None and self._lock_fd is not None)
        self._recheck()
        try: connection, _ = self._listener.accept()
        except socket.timeout: return False
        with connection: self._handle(connection)
        return True

    def serve_forever(self):
        """Use inside the context manager; process-control exceptions propagate."""
        while True: self.serve_once()
