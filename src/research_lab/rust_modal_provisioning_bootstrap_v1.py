"""Fixed -I -S -B provisioning SDK-role startup; import is stdlib-only/inert.

Two named FDs are captured once before file opens. The independent root-owned
selector selects C, never a Sandbox target, command or mutation permission.
"""
import fcntl
import hashlib
import importlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import sys
import types

CONFIG_ROLE = "provisioning-sidecar-config"
CREDENTIAL_ROLE = "provisioning-sdk-credentials"
SOURCE_FILES = ("__init__.py", "contracts.py", "modal_rpc.py", "modal_wire.py",
    "rust_modal_provisioning_bootstrap_v1.py", "rust_modal_provisioning_rpc_v1.py",
    "rust_modal_provisioning_sidecar_v1.py", "rust_modal_sandbox_bootstrap_v2.py",
    "rust_modal_sandbox_rpc_v1.py", "rust_modal_sandbox_sidecar_v2.py",
    "rust_modal_sidecar_v1.py", "rust_systemd_identity_v2.py", "rust_systemd_selector_v2.py")
_CAPTURED = False


class BootstrapError(ValueError): pass
def need(value):
    if not value: raise BootstrapError("provisioning_bootstrap_refused")
def stamp(m): return (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode, m.st_nlink,
    m.st_size, m.st_mtime_ns, m.st_ctime_ns)


def _capture_inputs():
    global _CAPTURED
    need(not _CAPTURED); _CAPTURED = True
    pid, count, names = (os.environ.pop(k, None) for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"))
    notify = os.environ.pop("NOTIFY_SOCKET", None)
    owned, transferred = [], False
    try:
        need(pid == str(os.getpid()) and type(count) is str and re.fullmatch(r"[1-9]", count) is not None)
        missing = False
        for fd in range(3, 3 + int(count)):
            try: os.fstat(fd)
            except OSError: missing = True; continue
            owned.append(fd)
        need(not missing)
        for fd in owned: os.set_inheritable(fd, False)
        need(count == "2" and type(names) is str and len(names.split(":")) == 2
            and set(names.split(":")) == {CONFIG_ROLE, CREDENTIAL_ROLE} and notify == "/run/systemd/notify")
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8", LC_ALL="C.UTF-8", PYTHONDONTWRITEBYTECODE="1")
        selected = dict(zip(names.split(":"), owned)); transferred = True
        return selected, notify
    finally:
        if not transferred:
            for fd in owned:
                try: os.close(fd)
                except OSError: pass


def _load_custody_helper(path):
    """Initial root installation custody, then C pins these exact cached bytes."""
    current = Path("/")
    for part in Path(path).parts[1:]:
        current /= part; m = os.lstat(current)
        need(m.st_uid == 0 and not stat.S_ISLNK(m.st_mode)
            and (not stat.S_ISDIR(m.st_mode) or not m.st_mode & 0o022))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1
            and not before.st_mode & 0o6222 and 0 < before.st_size <= 1024 * 1024)
        raw = bytearray()
        while len(raw) <= before.st_size:
            part = os.pread(fd, min(65536, before.st_size + 1 - len(raw)), len(raw))
            if not part: break
            raw.extend(part)
        need(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
            and stamp(os.lstat(path)) == stamp(before))
        name = "_provisioning_early_bootstrap_custody"
        need(name not in sys.modules)
        module = types.ModuleType(name); module.__file__, module.__package__ = path, ""
        module.__spec__ = importlib.util.spec_from_file_location(name, path)
        sys.modules[name] = module
        try: exec(compile(bytes(raw), path, "exec"), module.__dict__)
        except BaseException:
            sys.modules.pop(name, None); raise
        need(stamp(os.fstat(fd)) == stamp(before) and stamp(os.lstat(path)) == stamp(before))
        return module, hashlib.sha256(raw).hexdigest()
    finally: os.close(fd)


class PreparedBootstrap:
    """Held installation data only; no production origin or effect permission."""
    __slots__ = ("controls", "sources", "selector", "selected", "config_raw", "notify", "closed", "helper")
    def __init__(self, *_): raise TypeError("use fixed provisioning startup")
    def __copy__(self): raise TypeError("held startup cannot be copied")
    def __deepcopy__(self, _): raise TypeError("held startup cannot be copied")
    def __reduce_ex__(self, _): raise TypeError("held startup cannot be serialized")
    def check(self):
        need(not self.closed); self.selector.check_unchanged()
        for held in list(self.controls.values()) + list(self.sources.values()): held.check()
    def private_credentials(self):
        self.check(); value = self.helper._json(self.controls[CREDENTIAL_ROLE]._raw, 4096)
        need(self.controls[CREDENTIAL_ROLE].sha256 == self.selected["credentials_sha256"]
            and set(value) == {"token_id", "token_secret"}
            and all(type(v) is str and re.fullmatch(r"[\x21-\x7e]{1,512}", v) for v in value.values()))
        return value
    def close(self):
        if self.closed: return
        self.closed = True; failed = False
        for held in list(self.controls.values()) + list(self.sources.values()) + [self.selector]:
            try: held.close()
            except (OSError, ValueError): failed = True
        need(not failed)


def prepare():
    need(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
        and not sys.flags.optimize and len(sys.argv) == 1 and os.getresuid() == (11002,) * 3
        and os.getresgid() == (11001,) * 3)
    descriptors, notify = _capture_inputs()  # Sole capture before any file opens.
    controls, sources, selector, transferred = {}, {}, None, False
    try:
        here = str(Path(__file__).absolute()); need(Path(here).name == "rust_modal_provisioning_bootstrap_v1.py")
        old_path = str(Path(here).with_name("rust_modal_sandbox_bootstrap_v2.py"))
        helper, early_hash = _load_custody_helper(old_path)
        for name in tuple(descriptors):
            fd = descriptors.pop(name)
            controls[name] = helper._HeldInput(fd, 1024 * 1024 if name == CONFIG_ROLE else 4096)
        need(controls[CONFIG_ROLE].identity[:2] != controls[CREDENTIAL_ROLE].identity[:2])
        old_source = helper._Source(old_path, early_hash); sources[old_path] = old_source
        selector_source = helper._Source(str(Path(here).with_name("rust_systemd_selector_v2.py")))
        sources[selector_source.path] = selector_source
        selector_module = helper._load_exact("_provisioning_fixed_selector", selector_source)
        selector = selector_module.capture_fixed_provisioning()
        config_raw = controls[CONFIG_ROLE]._raw
        need(hashlib.sha256(config_raw).hexdigest() == selector.hashes().sidecar_config_sha256)
        value = helper._json(config_raw, 1024 * 1024)
        need(set(value) == {"schema_version", "profile", "socket_path", "credentials_sha256", "systemd",
            "release_files", "source_directory", "dependencies_directory", "rpc"}
            and type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["profile"] == "rust_modal_provisioning_sidecar_systemd_v1"
            and value["source_directory"] == str(Path(here).parent))
        pins, dependencies = value["release_files"], value["dependencies_directory"]
        need(type(pins) is list and len(SOURCE_FILES) + 8 <= len(pins) <= 2048
            and type(dependencies) is str and Path(dependencies).is_absolute()
            and str(Path(dependencies)) == dependencies and ".." not in Path(dependencies).parts
            and dependencies != value["source_directory"])
        total, seen = 0, set()
        for pin in pins:
            need(type(pin) is dict and set(pin) == {"path", "sha256"} and helper._digest(pin["sha256"]))
            path = pin["path"]
            need(type(path) is str and path not in seen and any(Path(path).is_relative_to(root)
                for root in (Path(here).parent, Path(dependencies))))
            seen.add(path)
            if path in sources: need(sources[path].sha256 == pin["sha256"])
            else: sources[path] = helper._Source(path, pin["sha256"])
            total += len(sources[path].raw); need(total <= 128 * 1024 * 1024)
        by_name = {name: sources.get(str(Path(here).parent / name)) for name in SOURCE_FILES}
        need(all(held is not None for held in by_name.values()) and len(sources) == len(pins))
        identity = helper._load_exact("_provisioning_systemd_identity", by_name["rust_systemd_identity_v2.py"])
        identity.systemd_selection(value["systemd"])
        identity.absolute(value["socket_path"]); need(len(os.fsencode(value["socket_path"])) < 100)
        need(all(str(Path(dependencies) / name) in sources for name in identity.SDK_CORE_FILES))
        own, owner = value["systemd"]["sidecar"], value["systemd"]["daemon"]
        need(own["uid"] == 11002 and own["gid"] == 11001 and owner["uid"] == owner["gid"] == 11001
            and own["argv"] == [own["executable"]["path"], "-I", "-S", "-B", here]
            and helper._digest(value["credentials_sha256"]) and controls[CREDENTIAL_ROLE].sha256 == value["credentials_sha256"]
            and identity.record(value) == config_raw)
        need(not any(name in {"research_lab", "modal", "modal_proto"}
            or name.startswith(("research_lab.", "modal.", "modal_proto.")) for name in sys.modules))
        sys.path[:0] = [str(Path(value["source_directory"]).parent), dependencies]
        package = helper._load_exact("research_lab", by_name["__init__.py"], package=True)
        sys.modules["research_lab.rust_systemd_identity_v2"] = identity
        package.rust_systemd_identity_v2 = identity
        prepared = object.__new__(PreparedBootstrap)
        prepared.controls, prepared.sources, prepared.selector = controls, sources, selector
        prepared.selected, prepared.config_raw, prepared.notify = value, config_raw, notify
        prepared.closed, prepared.helper = False, helper
        prepared.check(); transferred = True; return prepared
    finally:
        if not transferred:
            for held in list(controls.values()) + list(sources.values()) + ([selector] if selector else []):
                try: held.close()
                except (OSError, ValueError): pass
            for fd in descriptors.values():
                try: os.close(fd)
                except OSError: pass


def main():
    prepared, code = None, 2
    try:
        prepared = prepare()
        sidecar = importlib.import_module("research_lab.rust_modal_provisioning_sidecar_v1")
        prepared.check(); code = sidecar.main_prepared(prepared)
    except BaseException: os.write(2, b"provisioning_sidecar_unavailable\n")
    finally:
        if prepared is not None:
            try: prepared.close()
            except BaseException:
                code = 2; os.write(2, b"provisioning_sidecar_cleanup_unknown\n")
    return code


if __name__ == "__main__": raise SystemExit(main())
