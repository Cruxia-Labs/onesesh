"""Standalone -I -S -B entry for the selected systemd SDK role.

No application/SDK imports occur at module import. Startup accepts only the
closed --administrative-selector mode, never FD/path/config/credential argv.
All captured control bodies remain private and are never diagnostic output.
"""
import fcntl
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

_CAPTURED = False
_CONFIG = "sandbox-sidecar-config"
_CREDENTIALS = "sandbox-sdk-credentials"
_SOURCE_FILES = ("__init__.py", "contracts.py", "modal_rpc.py", "modal_wire.py", "rust_modal_sandbox_bootstrap_v2.py",
    "rust_modal_sandbox_rpc_v1.py", "rust_modal_sandbox_sidecar_v1.py",
    "rust_modal_sandbox_sidecar_v2.py", "rust_modal_sidecar_v1.py",
    "rust_systemd_identity_v2.py", "rust_systemd_selector_v2.py")
_MAX_SOURCE = 16 * 1024 * 1024
_MAX_TOTAL_SOURCE = 128 * 1024 * 1024


class BootstrapError(ValueError): pass
class _NoCopy:
    __slots__ = ()
    def __copy__(self): raise TypeError("held bootstrap input cannot be copied")
    def __deepcopy__(self, memo): raise TypeError("held bootstrap input cannot be copied")
    def __reduce_ex__(self, protocol): raise TypeError("held bootstrap input cannot be serialized")
def _need(value):
    if not value: raise BootstrapError("sandbox_systemd_bootstrap_refused")
def _digest(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
def _stamp(m): return (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode, m.st_nlink, m.st_size, m.st_mtime_ns, m.st_ctime_ns)


def _json(raw, maximum):
    _need(type(raw) is bytes and 0 < len(raw) <= maximum)
    def unique(items):
        value = {}
        for key, item in items: _need(key not in value); value[key] = item
        return value
    def integer(value):
        _need(len(value) <= 20); number = int(value); _need(-(2**63) <= number < 2**63); return number
    value = None
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_int=integer,
            parse_float=lambda _: _need(False), parse_constant=lambda _: _need(False))
    except (ValueError, UnicodeError, RecursionError): pass
    _need(type(value) is dict)
    return value


def _read_zero(fd, size):
    raw = bytearray()
    while True:
        part = os.pread(fd, min(65536, size + 1 - len(raw)), len(raw))
        if not part: break
        raw.extend(part); _need(len(raw) <= size)
    _need(len(raw) == size); return bytes(raw)


class _HeldInput(_NoCopy):
    __slots__ = ("fd", "identity", "sha256", "_raw", "closed")
    def __init__(self, fd, maximum):
        self.fd, self.closed = fd, False
        try:
            os.set_inheritable(fd, False)
            flags, meta = fcntl.fcntl(fd, fcntl.F_GETFL), os.fstat(fd)
            _need(flags & os.O_ACCMODE == os.O_RDONLY and not flags & (os.O_APPEND | getattr(os, "O_PATH", 0))
                and stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_nlink == 1
                and stat.S_IMODE(meta.st_mode) in {0o400, 0o600} and 0 < meta.st_size <= maximum)
            self.identity = _stamp(meta); self._raw = _read_zero(fd, meta.st_size)
            self.sha256 = hashlib.sha256(self._raw).hexdigest(); self.check()
        except BaseException:
            self.close(); raise
    def check(self):
        _need(not self.closed)
        flags = fcntl.fcntl(self.fd, fcntl.F_GETFL)
        _need(_stamp(os.fstat(self.fd)) == self.identity
            and flags & os.O_ACCMODE == os.O_RDONLY and not flags & (os.O_APPEND | getattr(os, "O_PATH", 0))
            and fcntl.fcntl(self.fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)
    def close(self):
        if not self.closed: self.closed = True; os.close(self.fd)
    def __del__(self):
        try: self.close()
        except BaseException: pass


def _capture_inputs():
    global _CAPTURED
    _need(not _CAPTURED); _CAPTURED = True
    pid, count, names = (os.environ.pop(key, None) for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"))
    notify = os.environ.pop("NOTIFY_SOCKET", None)
    owned, held, transferred = [], {}, False
    try:
        _need(pid == str(os.getpid()) and type(count) is str and re.fullmatch(r"[1-9]", count) is not None)
        missing = False
        for fd in range(3, 3 + int(count)):
            # Own all valid members of the selected finite range even if the
            # later exact role/name validation refuses. No fallback FD exists.
            try: os.fstat(fd)
            except OSError:
                missing = True; continue
            owned.append(fd)
        _need(not missing)
        for fd in owned: os.set_inheritable(fd, False)
        _need(count == "2" and type(names) is str)
        labels = names.split(":")
        _need(len(labels) == 2 and set(labels) == {_CONFIG, _CREDENTIALS})
        _need(notify == "/run/systemd/notify")
        # Remove ambient credential discovery/proxies before any app/SDK import.
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8", LC_ALL="C.UTF-8", PYTHONDONTWRITEBYTECODE="1")
        for name, fd in zip(labels, tuple(owned)):
            owned.remove(fd)
            held[name] = _HeldInput(fd, 1024 * 1024 if name == _CONFIG else 4096)
        _need(held[_CONFIG].identity[:2] != held[_CREDENTIALS].identity[:2])
        transferred = True; return held, notify
    finally:
        if not transferred:
            for selected in held.values():
                try: selected.close()
                except OSError: pass
            for fd in owned:
                try: os.close(fd)
                except OSError: pass


class _Source(_NoCopy):
    """Early immutable public source custody, before importing app code."""
    __slots__ = ("path", "fd", "identity", "raw", "sha256", "closed")
    def __init__(self, path, expected=None):
        self.fd, self.closed = None, True
        _need(type(path) is str and path.startswith("/") and str(Path(path)) == path
            and ".." not in Path(path).parts and (expected is None or _digest(expected)))
        self.path = path; current = Path("/")
        for part in Path(path).parts[1:]:
            current /= part; meta = os.lstat(current)
            _need(not stat.S_ISLNK(meta.st_mode) and meta.st_uid == 0
                and (not stat.S_ISDIR(meta.st_mode) or not meta.st_mode & 0o022))
        self.fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK); self.closed = False
        try:
            meta = os.fstat(self.fd)
            _need(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_nlink == 1
                and not meta.st_mode & 0o6222 and 0 <= meta.st_size <= _MAX_SOURCE
                and (meta.st_size > 0 or expected is not None))
            self.identity = _stamp(meta); self.raw = _read_zero(self.fd, meta.st_size)
            self.sha256 = hashlib.sha256(self.raw).hexdigest()
            _need(expected is None or self.sha256 == expected); self.check()
        except BaseException:
            self.close(); raise
    def check(self):
        _need(not self.closed and _stamp(os.fstat(self.fd)) == self.identity and _stamp(os.lstat(self.path)) == self.identity)
    def close(self):
        if not self.closed: self.closed = True; os.close(self.fd)
    def __del__(self):
        try: self.close()
        except BaseException: pass


def _load_exact(name, source, *, package=False):
    source.check(); _need(name not in sys.modules)
    value = types.ModuleType(name); value.__file__ = source.path
    value.__package__ = name if package else name.rpartition(".")[0]
    value.__spec__ = importlib.util.spec_from_file_location(name, source.path,
        submodule_search_locations=[str(Path(source.path).parent)] if package else None)
    if package: value.__path__ = [str(Path(source.path).parent)]
    sys.modules[name] = value
    try: exec(compile(source.raw, source.path, "exec"), value.__dict__)
    except BaseException:
        sys.modules.pop(name, None); raise
    source.check(); return value


def _bounded_release_pins(value):
    """Preliminary finite count only; every selected pin is validated later."""
    _need(type(value) is list and 11 <= len(value) <= 2048)
    return value


class PreparedBootstrap:
    """Actual held inputs/source only; not an origin or enrollment constructor."""
    __slots__ = ("controls", "selector", "sources", "selected", "config_raw", "identity", "notify", "administrative", "closed")
    def __init__(self, *_): raise TypeError("use fixed standalone startup")
    def __copy__(self): raise TypeError("held bootstrap cannot be copied")
    def __deepcopy__(self, memo): raise TypeError("held bootstrap cannot be copied")
    def __reduce_ex__(self, protocol): raise TypeError("held bootstrap cannot be serialized")
    def check(self):
        _need(not self.closed); self.selector.check_unchanged()
        for held in list(self.controls.values()) + list(self.sources.values()): held.check()
    def private_credentials(self):
        self.check()
        raw = self.controls[_CREDENTIALS]._raw
        _need(hashlib.sha256(raw).hexdigest() == self.selected["credentials_sha256"])
        value = _json(raw, 4096)
        _need(set(value) == {"token_id", "token_secret"}
            and all(type(item) is str and re.fullmatch(r"[\x21-\x7e]{1,512}", item) is not None for item in value.values()))
        return value
    def close(self):
        if self.closed: return
        self.closed = True; failed = False
        for held in list(self.controls.values()) + list(self.sources.values()) + [self.selector]:
            try: held.close()
            except (OSError, ValueError): failed = True
        if failed: raise BootstrapError("sandbox_systemd_cleanup_unknown")


def prepare():
    """Fixed actual startup; no injectable factory, path, environment or FD argv."""
    _need(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
        and not sys.flags.optimize and os.getresuid()[0] == os.getresuid()[1] == os.getresuid()[2] != 0)
    _need(len(sys.argv) in {1, 2} and (len(sys.argv) == 1 or sys.argv[1] == "--administrative-selector"))
    administrative = len(sys.argv) == 2
    controls, notify = _capture_inputs()
    sources, selector, transferred = {}, None, False
    try:
        here = str(Path(__file__).absolute()); _need(Path(here).name == "rust_modal_sandbox_bootstrap_v2.py")
        early_selector = _Source(str(Path(here).with_name("rust_systemd_selector_v2.py")))
        sources[early_selector.path] = early_selector
        # This fixed early helper, like the installed bootstrap, starts under
        # root installation custody. C subsequently pins its exact full bytes.
        codec = _load_exact("_research_lab_fixed_selector_v2", early_selector)
        selection = codec.AdminSelection.EXPLICIT if administrative else codec.AdminSelection.ABSENT
        selector = codec.capture_fixed(selection)
        config_raw = controls[_CONFIG]._raw
        _need(hashlib.sha256(config_raw).hexdigest() == selector.hashes().sidecar_config_sha256)
        preliminary = _json(config_raw, 1024 * 1024)
        _need(preliminary.get("schema_version") == 2 and type(preliminary.get("schema_version")) is int
            and preliminary.get("profile") == "rust_modal_sandbox_sidecar_systemd_v2"
            and preliminary.get("source_directory") == str(Path(here).parent))
        pins = _bounded_release_pins(preliminary.get("release_files"))
        dependencies = preliminary.get("dependencies_directory")
        _need(type(dependencies) is str and Path(dependencies).is_absolute() and str(Path(dependencies)) == dependencies
            and ".." not in Path(dependencies).parts)
        total, seen = 0, set()
        for pin in pins:
            _need(type(pin) is dict and set(pin) == {"path", "sha256"} and _digest(pin["sha256"]))
            path = pin["path"]
            _need(type(path) is str and path not in seen and any(Path(path).is_relative_to(root)
                for root in (Path(here).parent, Path(dependencies))))
            seen.add(path)
            if path in sources:
                _need(path == early_selector.path and sources[path].sha256 == pin["sha256"])
            else: sources[path] = _Source(path, pin["sha256"])
            total += len(sources[path].raw); _need(total <= _MAX_TOTAL_SOURCE)
        by_name = {name: sources.get(str(Path(here).parent / name)) for name in _SOURCE_FILES}
        _need(all(held is not None for held in by_name.values()))
        identity = _load_exact("_research_lab_systemd_identity_v2", by_name["rust_systemd_identity_v2.py"])
        selected = identity.sidecar_config(config_raw)
        _need(len(sources) == len(pins) and controls[_CREDENTIALS].sha256 == selected["credentials_sha256"])
        sidecar = selected["systemd"]["sidecar"]
        _need(os.getresuid() == (sidecar["uid"],) * 3 and os.getresgid() == (sidecar["gid"],) * 3
            and sidecar["argv"] == [sidecar["executable"]["path"], "-I", "-S", "-B", here]
                + (["--administrative-selector"] if administrative else []))
        _need(not any(name == "research_lab" or name.startswith(("research_lab.", "modal.", "modal_proto."))
            or name in {"modal", "modal_proto"} for name in sys.modules))
        # Qualified package/source roots precede the interpreter's isolated
        # stdlib paths. Neither caller frames nor environment provide sys.path.
        sys.path[:0] = [str(Path(selected["source_directory"]).parent), selected["dependencies_directory"]]
        package = _load_exact("research_lab", by_name["__init__.py"], package=True)
        sys.modules["research_lab.rust_systemd_identity_v2"] = identity
        package.rust_systemd_identity_v2 = identity
        prepared = object.__new__(PreparedBootstrap)
        prepared.controls, prepared.selector, prepared.sources = controls, selector, sources
        prepared.selected, prepared.config_raw, prepared.identity = selected, config_raw, identity
        prepared.notify, prepared.administrative, prepared.closed = notify, administrative, False
        prepared.check(); transferred = True; return prepared
    finally:
        if not transferred:
            for held in list(controls.values()) + list(sources.values()) + ([selector] if selector is not None else []):
                try: held.close()
                except (OSError, ValueError): pass


def main():
    prepared, result = None, 2
    try:
        prepared = prepare()
        sidecar = importlib.import_module("research_lab.rust_modal_sandbox_sidecar_v2")
        prepared.check()
        result = sidecar.main_prepared(prepared)
    except BaseException:
        os.write(2, b"sandbox_systemd_sidecar_unavailable\n")
    finally:
        if prepared is not None:
            try: prepared.close()
            except BaseException:
                result = 2
                os.write(2, b"sandbox_systemd_cleanup_unknown\n")
    return result


if __name__ == "__main__": raise SystemExit(main())
