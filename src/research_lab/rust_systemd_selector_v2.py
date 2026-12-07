"""Early, stdlib-only fixed digest selection under exclusive root custody.

Import is inert. Pure parse results are comparison data, never a runtime/source
or command proof. A future production constructor must consume/check the held
FixedBootstrapSelector, rather than promoting uploaded or cached parse output.
The observed hash is private provenance, not independent authentication.
"""
import enum
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

FIXED_PATH = "/etc/research-lab/sandbox-bootstrap-v2.json"
PROFILE = "fixed_modal_sandbox_bootstrap_hashes_v2"
CUSTODY_PROFILE = "root_owned_fixed_bootstrap_selector_custody_v2"
MAX_BYTES = 4096
_FIELDS = {"schema_version", "profile", "runtime_sha256", "sidecar_config_sha256", "enrollment_command_sha256"}
PROVISIONING_PATH = "/etc/research-lab/provisioning-bootstrap-v1.json"
PROVISIONING_PROFILE = "fixed_modal_provisioning_bootstrap_hashes_v1"


class SelectorError(ValueError):
    """Only a fixed diagnostic; never includes selected bytes or paths."""


def _need(value):
    if not value:
        raise SelectorError("fixed bootstrap selector refused")


class AdminSelection(enum.Enum):
    """Separate explicit startup selection; cannot select/authorize a command."""
    ABSENT = "absent"
    EXPLICIT = "explicit"


class _Opaque:
    __slots__ = ()
    def __copy__(self):
        raise TypeError("bootstrap selection cannot be copied")
    def __deepcopy__(self, memo):
        raise TypeError("bootstrap selection cannot be copied")
    def __reduce_ex__(self, protocol):
        raise TypeError("bootstrap selection cannot be serialized")


class BootstrapHashes(_Opaque):
    """Immutable pure-codec comparison data only, without custody or authority."""
    __slots__ = ("_runtime", "_sidecar", "_enrollment")
    def __init__(self, *args, **kwargs):
        raise TypeError("use the pure selector codec")
    def __setattr__(self, name, value):
        raise TypeError("bootstrap comparison data is immutable")
    @property
    def runtime_sha256(self): return self._runtime
    @property
    def sidecar_config_sha256(self): return self._sidecar
    @property
    def enrollment_command_sha256(self): return self._enrollment


def parse_selector(raw, selection):
    """Accept exact canonical ASCII bytes. This public codec supplies no trust."""
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES and raw.isascii())
    _need(selection is AdminSelection.ABSENT or selection is AdminSelection.EXPLICIT)
    def unique(items):
        result = {}
        for key, value in items:
            _need(key not in result)
            result[key] = value
        return result
    def integer(text):
        _need(len(text) <= 20)
        return int(text)
    parsed = None
    try:
        parsed = json.loads(raw.decode("ascii"), object_pairs_hook=unique, parse_int=integer,
            parse_float=lambda _: _need(False), parse_constant=lambda _: _need(False))
    except (ValueError, UnicodeError, RecursionError):
        pass
    _need(type(parsed) is dict and set(parsed) == _FIELDS)
    _need(type(parsed["schema_version"]) is int and parsed["schema_version"] == 2 and parsed["profile"] == PROFILE)
    runtime, sidecar, enrollment = (parsed[key] for key in
        ("runtime_sha256", "sidecar_config_sha256", "enrollment_command_sha256"))
    for digest in (runtime, sidecar):
        _need(type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest) is not None)
    if selection is AdminSelection.ABSENT:
        _need(enrollment is None)
    else:
        _need(type(enrollment) is str and re.fullmatch(r"[0-9a-f]{64}", enrollment) is not None)
    canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    _need(canonical == raw)
    result = object.__new__(BootstrapHashes)
    object.__setattr__(result, "_runtime", runtime)
    object.__setattr__(result, "_sidecar", sidecar)
    object.__setattr__(result, "_enrollment", enrollment)
    return result


class ProvisioningHashes(_Opaque):
    """Pure provisioning comparison data, without custody or authority."""
    __slots__ = ("_sidecar",)
    def __init__(self, *_): raise TypeError("use the pure selector codec")
    def __setattr__(self, *_): raise TypeError("bootstrap comparison data is immutable")
    @property
    def sidecar_config_sha256(self): return self._sidecar


def parse_provisioning_selector(raw):
    """Independent closed codec; never reinterprets a Sandbox runtime digest."""
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES and raw.isascii())
    def unique(items):
        out = {}
        for key, value in items: _need(key not in out); out[key] = value
        return out
    value = None
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=unique,
            parse_float=lambda _: _need(False), parse_constant=lambda _: _need(False))
    except (ValueError, UnicodeError, RecursionError): pass
    _need(type(value) is dict and set(value) == {"schema_version", "profile", "sidecar_config_sha256"}
        and type(value["schema_version"]) is int and value["schema_version"] == 1
        and value["profile"] == PROVISIONING_PROFILE and type(value["sidecar_config_sha256"]) is str
        and re.fullmatch(r"[0-9a-f]{64}", value["sidecar_config_sha256"]) is not None
        and json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") == raw)
    result = object.__new__(ProvisioningHashes)
    object.__setattr__(result, "_sidecar", value["sidecar_config_sha256"])
    return result


def _flags(fd):
    access = fcntl.fcntl(fd, fcntl.F_GETFL)
    _need(access & os.O_ACCMODE == os.O_RDONLY and not access & os.O_APPEND
        and not access & getattr(os, "O_PATH", 0)
        and fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)


def _parent_identity(fd):
    _flags(fd)
    m = os.fstat(fd)
    _need(stat.S_ISDIR(m.st_mode) and m.st_uid == 0 and not m.st_mode & 0o022)
    # Sibling writes legitimately change size, mtime, ctime and link count.
    return (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode)


def _file_identity(fd):
    _flags(fd)
    m = os.fstat(fd)
    _need(stat.S_ISREG(m.st_mode) and m.st_uid == 0 and stat.S_IMODE(m.st_mode) == 0o444
        and m.st_nlink == 1 and 0 < m.st_size <= MAX_BYTES)
    return (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode, m.st_nlink,
        m.st_size, m.st_mtime_ns, m.st_ctime_ns)


def _open(parent, name, directory):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory: flags |= os.O_DIRECTORY
    return os.open(name, flags, dir_fd=parent)


def _read_zero(fd, size):
    raw = bytearray()
    while True:
        part = os.pread(fd, size + 1 - len(raw), len(raw))
        if not part: break
        raw.extend(part)
        _need(len(raw) <= size)
    _need(len(raw) == size)
    return bytes(raw)


class FixedBootstrapSelector(_Opaque):
    """Held, fixed-path custody. No path selection, raw serialization or reload."""
    __slots__ = ("_parents", "_name", "_fd", "_identity", "_hashes", "_original", "_observed", "_closed")
    def __init__(self, *args, **kwargs):
        raise TypeError("use fixed-path capture")

    def _check_parents(self):
        for index, (fd, name, identity) in enumerate(self._parents):
            _need(_parent_identity(fd) == identity)
            parent = None if index == 0 else self._parents[index - 1][0]
            named = _open(parent, name, True)
            try: _need(_parent_identity(named) == identity)
            finally: os.close(named)

    def check_unchanged(self):
        """Refuse change/unlink/replacement; never adopt new selector bytes."""
        failed = False
        try:
            _need(not self._closed)
            self._check_parents()
            before = _file_identity(self._fd)
            _need(before == self._identity)
            raw = _read_zero(self._fd, before[6])
            named = _open(self._parents[-1][0], self._name, False)
            try:
                _need(raw == self._original and _file_identity(self._fd) == self._identity
                    and _file_identity(named) == self._identity)
            finally: os.close(named)
            self._check_parents()
        except (OSError, ValueError):
            failed = True
        if failed: raise SelectorError("fixed bootstrap selector refused")

    def hashes(self):
        self.check_unchanged()
        return self._hashes

    def private_original(self):
        self.check_unchanged()
        return self._original

    def observed_sha256(self):
        self.check_unchanged()
        return self._observed

    def close(self):
        if self._closed: return
        self._closed = True
        failed = False
        for fd in [self._fd] + [row[0] for row in reversed(self._parents)]:
            try: os.close(fd)
            except OSError: failed = True
        if failed: raise SelectorError("fixed bootstrap selector refused")

    def __enter__(self):
        self.check_unchanged()
        return self

    def __exit__(self, *_): self.close()

    def __del__(self):
        try: self.close()
        except BaseException: pass


def _capture_path(path, selection, *, _codec=None):
    """Internal generated-path fixture seam; production uses one literal only."""
    parts = Path(path).parts
    _need(2 <= len(parts) <= 16 and parts[0] == "/"
        and all(name not in {"", ".", ".."} and "\x00" not in name for name in parts[1:]))
    parents, fd, transferred = [], None, False
    try:
        root = _open(None, "/", True)
        parents.append((root, "/", None))
        parents[-1] = (root, "/", _parent_identity(root))
        for name in parts[1:-1]:
            opened = _open(parents[-1][0], name, True)
            # Own the new FD before validation, so refusal still closes it.
            parents.append((opened, name, None))
            parents[-1] = (opened, name, _parent_identity(opened))
        fd = _open(parents[-1][0], parts[-1], False)
        identity = _file_identity(fd)
        original = _read_zero(fd, identity[6])
        hashes = parse_selector(original, selection) if _codec is None else _codec(original)
        held = object.__new__(FixedBootstrapSelector)
        held._parents, held._name, held._fd = parents, parts[-1], fd
        held._identity, held._hashes = identity, hashes
        held._original, held._observed, held._closed = original, hashlib.sha256(original).hexdigest(), False
        transferred = True
        try:
            held.check_unchanged()
        except BaseException:
            held.close()
            raise
        return held
    finally:
        if not transferred:
            for selected_fd in ([fd] if fd is not None else []) + [row[0] for row in reversed(parents)]:
                try: os.close(selected_fd)
                except OSError: pass


def capture_fixed(selection):
    """Only production reader: no path/env/frame selector and no startup effect."""
    _need(sys.platform == "linux")
    failed, held = False, None
    try:
        held = _capture_path(FIXED_PATH, selection)
    except (OSError, ValueError):
        failed = True
    if failed: raise SelectorError("fixed bootstrap selector refused")
    return held


def capture_fixed_provisioning():
    """Independent production path only; no path/env/frame or admin selector."""
    _need(sys.platform == "linux")
    failed, held = False, None
    try:
        held = _capture_path(PROVISIONING_PATH, None, _codec=parse_provisioning_selector)
    except (OSError, ValueError): failed = True
    if failed: raise SelectorError("fixed bootstrap selector refused")
    return held
