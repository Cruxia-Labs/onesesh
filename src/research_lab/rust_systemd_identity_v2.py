"""Finite systemd255 launch custody, not SDK, enrollment or effect authority.

Import is inert and stdlib-only. The fixed reader observes one selected notify
sidecar at startup and one selected exec daemon on the first actual socket peer.
Private originals and held lifetimes never become an owner-supplied wire proof.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import selectors
import socket
import stat
import struct
import subprocess
import threading
import time

BUSCTL = "/usr/bin/busctl"
BUS_SOCKET = "/run/dbus/system_bus_socket"
NOTIFY_SOCKET = "/run/systemd/notify"
MAX_CONFIG = 1024 * 1024
MAX_STDOUT, MAX_STDERR = 32768, 4096
SOURCE_FILES = ("__init__.py", "contracts.py", "modal_rpc.py", "modal_wire.py", "rust_modal_sandbox_bootstrap_v2.py",
    "rust_modal_sandbox_rpc_v1.py", "rust_modal_sandbox_sidecar_v1.py",
    "rust_modal_sandbox_sidecar_v2.py", "rust_modal_sidecar_v1.py",
    "rust_systemd_identity_v2.py", "rust_systemd_selector_v2.py")
SDK_CORE_FILES = ("modal/client.py", "modal/_grpc_client.py", "modal/_utils/grpc_utils.py",
    "modal_proto/api_pb2.py", "grpclib/client.py", "certifi/__init__.py", "certifi/core.py", "certifi/cacert.pem")
PROPERTIES = ("Id", "Names", "LoadState", "ActiveState", "SubState", "FragmentPath", "DropInPaths",
    "Transient", "InvocationID", "MainPID", "ExecStart", "User", "Group", "Type")
METHODS = ("GetConnectionUnixProcessID", "GetConnectionUnixUser")
ORDER = tuple(("name_owner_method", name) for name in METHODS) + tuple(("property", name) for name in PROPERTIES) * 2 \
    + tuple(("name_owner_method", name) for name in METHODS)


class IdentityError(ValueError):
    """Fixed code only. Private originals are retained separately, never repr'd."""
    def __init__(self, code="systemd_identity_refused", originals=(), cleanup_pending=False):
        super().__init__(code)
        self._originals, self.cleanup_pending = tuple(originals), cleanup_pending
    def private_originals(self): return self._originals


class _Opaque:
    __slots__ = ()
    def __copy__(self): raise TypeError("held systemd custody cannot be copied")
    def __deepcopy__(self, memo): raise TypeError("held systemd custody cannot be copied")
    def __reduce_ex__(self, protocol): raise TypeError("held systemd custody cannot be serialized")


def need(value):
    if not value: raise IdentityError()


def digest(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
def integer(value, minimum=0, maximum=2**63 - 1): return type(value) is int and minimum <= value <= maximum
def text(value, maximum=4096):
    if type(value) is not str or "\x00" in value: return False
    length = 0
    try: length = len(value.encode("utf-8"))
    except UnicodeError: pass
    return 0 < length <= maximum


def record(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    need(0 < len(raw) <= MAX_CONFIG)
    return raw


def decode(raw, maximum=MAX_CONFIG, *, manager_numbers=False):
    need(type(raw) is bytes and 0 < len(raw) <= maximum)
    def unique(items):
        out = {}
        for key, value in items:
            need(key not in out); out[key] = value
        return out
    def number(value):
        need(len(value) <= 20)
        out = int(value); need(integer(out, -(2**63), 2**64 - 1 if manager_numbers else 2**63 - 1)); return out
    out = None
    try:
        out = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_int=number,
            parse_float=lambda _: need(False), parse_constant=lambda _: need(False))
    except (ValueError, UnicodeError, RecursionError): pass
    need(type(out) is dict)
    return out


def absolute(value):
    need(text(value) and value.startswith("/") and str(Path(value)) == value
        and all(part not in {".", ".."} for part in value.split("/")[1:]))
    return value


def file_pin(value):
    need(type(value) is dict and set(value) == {"path", "sha256"} and digest(value["sha256"]))
    absolute(value["path"])
    return value


def service(value):
    need(type(value) is dict and set(value) == {"unit_name", "fragment", "drop_in_files", "executable",
        "argv", "user", "group", "uid", "gid"})
    name = value["unit_name"]
    need(type(name) is str and 8 < len(name) <= 128 and name.endswith(".service")
        and re.fullmatch(r"[A-Za-z0-9_.-]+", name) is not None)
    fragment, executable = file_pin(value["fragment"]), file_pin(value["executable"])
    need(Path(fragment["path"]).name == name and type(value["drop_in_files"]) is list and len(value["drop_in_files"]) <= 8)
    paths = set()
    for pin in value["drop_in_files"]:
        file_pin(pin)
        need(Path(pin["path"]).parent == Path(fragment["path"]).parent / (name + ".d")
            and Path(pin["path"]).suffix == ".conf" and pin["path"] not in paths)
        paths.add(pin["path"])
    argv = value["argv"]
    need(type(argv) is list and 1 <= len(argv) <= 32 and all(text(v) for v in argv)
        and sum(len(v.encode("utf-8")) for v in argv) <= 16384 and argv[0] == executable["path"])
    need(all(type(value[key]) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value[key]) is not None
        for key in ("user", "group")))
    need(integer(value["uid"], 1, 2**31 - 1) and integer(value["gid"], 0, 2**31 - 1))
    return value


def systemd_selection(value):
    need(type(value) is dict and set(value) == {"schema_version", "profile", "reader_sha256", "bus", "daemon", "sidecar"}
        and type(value["schema_version"]) is int and value["schema_version"] == 2
        and value["profile"] == "selected_systemd_sandbox_launch_v2" and digest(value["reader_sha256"]))
    bus = value["bus"]
    need(type(bus) is dict and set(bus) == {"run", "directory", "socket", "peer"})
    for key in ("run", "directory", "socket"):
        pin = bus[key]
        need(type(pin) is dict and set(pin) == {"dev", "ino", "uid", "gid", "mode"}
            and integer(pin["dev"]) and integer(pin["ino"], 1)
            and all(integer(pin[k], 0, 2**32 - 1) for k in ("uid", "gid")) and integer(pin["mode"], 0, 0o7777))
    peer = bus["peer"]
    need(type(peer) is dict and set(peer) == {"pid", "uid", "gid"} and integer(peer["pid"], 1, 2**31 - 1)
        and all(integer(peer[k], 0, 2**32 - 1) for k in ("uid", "gid")))
    daemon, sidecar = service(value["daemon"]), service(value["sidecar"])
    need(daemon["unit_name"] != sidecar["unit_name"] and daemon["uid"] != sidecar["uid"])
    return value


def sidecar_config(raw):
    value = decode(raw)
    need(set(value) == {"schema_version", "profile", "socket_path", "credentials_sha256", "systemd",
        "release_files", "source_directory", "dependencies_directory", "rpc"}
        and type(value["schema_version"]) is int and value["schema_version"] == 2
        and value["profile"] == "rust_modal_sandbox_sidecar_systemd_v2" and digest(value["credentials_sha256"]))
    absolute(value["socket_path"]); need(len(os.fsencode(value["socket_path"])) < 100)
    systemd_selection(value["systemd"])
    source, dependencies = absolute(value["source_directory"]), absolute(value["dependencies_directory"])
    need(source != dependencies and type(value["release_files"]) is list
        and len(SOURCE_FILES) + len(SDK_CORE_FILES) <= len(value["release_files"]) <= 2048
        and type(value["rpc"]) is dict)
    paths = set()
    for pin in value["release_files"]:
        file_pin(pin)
        need(pin["path"] not in paths and any(Path(pin["path"]).is_relative_to(Path(root)) for root in (source, dependencies)))
        paths.add(pin["path"])
    need(all(str(Path(source) / name) in paths for name in SOURCE_FILES)
        and all(str(Path(dependencies) / name) in paths for name in SDK_CORE_FILES) and record(value) == raw)
    # These eight files are only core SDK/TLS minimum pins. The separately
    # qualified immutable dependency bundle/inventory must cover actual eager
    # and runtime imports; minimum membership is not proof of a full SDK tree.
    # The exact unchanged RPC Config V1 is validated by that reviewed engine
    # only after the entire selected launch/dependency source closure is held.
    return value


def _stamp(m):
    return (m.st_dev, m.st_ino, m.st_uid, m.st_gid, m.st_mode, m.st_nlink, m.st_size, m.st_mtime_ns, m.st_ctime_ns)


class RootFile(_Opaque):
    """Exact selected root file; no JSON or repr is an authenticated result."""
    __slots__ = ("path", "fd", "identity", "sha256", "_raw", "closed")
    def __init__(self, pin, maximum, *, executable=False, immutable=False):
        file_pin(pin); self.fd, self.closed = None, True
        self.path, self.sha256 = pin["path"], pin["sha256"]
        current = Path("/")
        for part in Path(self.path).parts[1:]:
            current /= part; meta = os.lstat(current)
            need(not stat.S_ISLNK(meta.st_mode) and meta.st_uid == 0
                and (not stat.S_ISDIR(meta.st_mode) or not meta.st_mode & 0o022))
        self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        self.closed = False
        try:
            meta = os.fstat(self.fd)
            need(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_nlink == 1
                and 0 < meta.st_size <= maximum and not meta.st_mode & 0o6022
                and (not executable or meta.st_mode & 0o111) and (not immutable or not meta.st_mode & 0o222))
            self.identity = _stamp(meta)
            raw, offset = bytearray(), 0
            while True:
                part = os.pread(self.fd, min(65536, maximum + 1 - offset), offset)
                if not part: break
                raw.extend(part); offset += len(part); need(offset <= maximum)
            need(len(raw) == meta.st_size and hashlib.sha256(raw).hexdigest() == self.sha256)
            self._raw = bytes(raw); self.check()
        except BaseException:
            self.close(); raise
    def check(self):
        need(not self.closed and _stamp(os.fstat(self.fd)) == self.identity
            and _stamp(os.lstat(self.path)) == self.identity)
    def private_original(self): self.check(); return self._raw
    def close(self):
        if not self.closed:
            self.closed = True; os.close(self.fd)
    def __del__(self):
        try: self.close()
        except BaseException: pass


class PidLifetime(_Opaque):
    __slots__ = ("pid", "fd", "closed")
    def __init__(self, pid):
        need(integer(pid, 1, 2**31 - 1)); self.pid, self.fd, self.closed = pid, None, True
        self.fd = os.pidfd_open(pid, 0); self.closed = False
        try:
            os.set_inheritable(self.fd, False); self.check()
        except BaseException:
            self.close(); raise
    def check(self):
        need(not self.closed and not select.select([self.fd], [], [], 0)[0])
        fd = os.open("/proc/self/fdinfo/" + str(self.fd), os.O_RDONLY | os.O_CLOEXEC)
        try: raw = os.read(fd, 16385)
        finally: os.close(fd)
        need(len(raw) <= 16384)
        values = [row[4:].strip() for row in raw.splitlines() if row.startswith(b"Pid:")]
        need(values == [str(self.pid).encode("ascii")])
    def close(self):
        if not self.closed: self.closed = True; os.close(self.fd)
    def __del__(self):
        try: self.close()
        except BaseException: pass


def query_arguments(kind, name, selected=None):
    args = [BUSCTL, "--system", "--json=short", "--timeout=5s"]
    if kind == "name_owner_method":
        need(name in METHODS and selected is None)
        return args + ["call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            name, "s", "org.freedesktop.systemd1"]
    need(kind == "property" and name in PROPERTIES and selected is not None)
    unit = selected["unit_name"]
    encoded = "".join(chr(byte) if chr(byte).isascii() and chr(byte).isalnum() else "_%02x" % byte for byte in unit.encode("ascii"))
    interface = "org.freedesktop.systemd1." + ("Service" if name in {"MainPID", "ExecStart", "User", "Group", "Type"} else "Unit")
    return args + ["get-property", "org.freedesktop.systemd1", "/org/freedesktop/systemd1/unit/" + encoded, interface, name]


def decode_reply(kind, name, raw):
    value = decode(raw, MAX_STDOUT, manager_numbers=True)
    need(set(value) == {"type", "data"})
    if kind == "name_owner_method":
        need(name in METHODS and value["type"] == "u" and type(value["data"]) is list and len(value["data"]) == 1
            and integer(value["data"][0], 0, 2**32 - 1))
        return value["data"][0]
    need(kind == "property" and name in PROPERTIES)
    signature = {"Names": "as", "DropInPaths": "as", "Transient": "b", "InvocationID": "ay",
        "MainPID": "u", "ExecStart": "a(sasbttttuii)"}.get(name, "s")
    need(value["type"] == signature)
    return value["data"]


def normalize(values, selected, phase, expected_pid):
    need(type(values) is dict and set(values) == set(PROPERTIES))
    need(values["Id"] == selected["unit_name"] and values["Names"] == [selected["unit_name"]]
        and values["LoadState"] == "loaded" and values["Transient"] is False
        and values["FragmentPath"] == selected["fragment"]["path"]
        and values["DropInPaths"] == [pin["path"] for pin in selected["drop_in_files"]]
        and values["User"] == selected["user"] and values["Group"] == selected["group"])
    pid, invocation, starts = values["MainPID"], values["InvocationID"], values["ExecStart"]
    need(integer(pid, 1, 2**31 - 1) and pid == expected_pid and type(invocation) is list and len(invocation) == 16
        and all(integer(v, 0, 255) for v in invocation) and any(invocation)
        and type(starts) is list and len(starts) == 1 and type(starts[0]) is list and len(starts[0]) == 10)
    row = starts[0]
    need(row[0] == selected["executable"]["path"] and row[1] == selected["argv"] and row[2] is False
        and all(integer(v, 0, 2**64 - 1) for v in row[3:7]) and integer(row[7], 1, 2**31 - 1) and row[7] == pid
        and all(integer(v, -(2**31), 2**31 - 1) for v in row[8:]))
    need((phase == "sidecar_pre_ready_self" and pid == os.getpid() and values["Type"] == "notify"
        and (values["ActiveState"], values["SubState"]) == ("activating", "start"))
        or (phase == "daemon_ready_peer" and values["Type"] == "exec"
        and (values["ActiveState"], values["SubState"]) == ("active", "running")))
    return (pid, bytes(invocation), row[0], tuple(row[1]), tuple(row[3:]), values["ActiveState"], values["SubState"])


class Original(_Opaque):
    __slots__ = ("kind", "name", "stdout", "stderr", "exit_code", "complete", "child_reaped")
    def __init__(self, kind, name, stdout, stderr, code, complete, reaped):
        self.kind, self.name, self.stdout, self.stderr = kind, name, stdout, stderr
        self.exit_code, self.complete, self.child_reaped = code, complete, reaped


class Runner:
    """One owned bounded busctl child; unresolved cleanup blocks later queries."""
    def __init__(self): self.pending = None
    def cleanup_pending(self):
        child = self.pending
        if child is None: return True
        if child.poll() is None:
            try: os.killpg(child.pid, 9)
            except ProcessLookupError: pass
        try: child.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired): return False
        self.pending = None; return True
    def call(self, kind, name, selected, deadline, cancelled):
        need(self.pending is None and not cancelled.is_set() and time.monotonic() < deadline)
        args = query_arguments(kind, name, selected)
        streams, buffers, selector, code, complete = [], [bytearray(), bytearray()], None, None, False
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, close_fds=True, start_new_session=True)
        try:
            streams = [child.stdout, child.stderr]
            selector = selectors.DefaultSelector()
            for index, stream in enumerate(streams):
                os.set_blocking(stream.fileno(), False); selector.register(stream, selectors.EVENT_READ, index)
            end = min(deadline, time.monotonic() + 5)
            while selector.get_map():
                need(not cancelled.is_set() and time.monotonic() < end)
                for key, _ in selector.select(min(.05, max(0, end - time.monotonic()))):
                    raw = os.read(key.fileobj.fileno(), 4096)
                    if not raw: selector.unregister(key.fileobj); continue
                    need(len(buffers[key.data]) + len(raw) <= (MAX_STDOUT, MAX_STDERR)[key.data])
                    buffers[key.data].extend(raw)
            code = child.wait(timeout=max(.001, end - time.monotonic()))
            need(not cancelled.is_set() and time.monotonic() < end)
            complete = True
        except BaseException:
            if child.poll() is None:
                try: os.killpg(child.pid, 9)
                except ProcessLookupError: pass
            try: code = child.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired): self.pending = child
        finally:
            try:
                if selector is not None: selector.close()
            finally:
                for stream in (child.stdout, child.stderr):
                    if stream is not None: stream.close()
        return Original(kind, name, bytes(buffers[0]), bytes(buffers[1]), code, complete, child.returncode is not None)


class ObservedUnit(_Opaque):
    __slots__ = ("snapshot", "_originals", "_lifetimes", "_files", "_reader")
    def __init__(self, *_): raise TypeError("observations require fixed manager acquisition")
    def check_lifetime(self):
        self._reader.check()
        for held in self._lifetimes + self._files: held.check()
    def private_originals(self): self.check_lifetime(); return self._originals
    @property
    def main_pid(self): self.check_lifetime(); return self.snapshot[0]
    def close(self):
        for held in self._lifetimes + self._files: held.close()


class FixedSystemdReader(_Opaque):
    def __init__(self, selected):
        systemd_selection(selected); need(os.name == "posix" and hasattr(os, "pidfd_open"))
        self.selected, self.runner, self.lock = selected, Runner(), threading.Lock()
        self.reader = RootFile({"path": BUSCTL, "sha256": selected["reader_sha256"]}, 1024 * 1024, executable=True)
        self.bus_lifetime = None
        try:
            self.check_paths()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as bus:
                bus.settimeout(5); bus.connect(BUS_SOCKET)
                peer = struct.unpack("3i", bus.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            pin = selected["bus"]["peer"]; need(peer == (pin["pid"], pin["uid"], pin["gid"]))
            self.bus_lifetime = PidLifetime(peer[0]); self.check()
        except BaseException:
            self.close(); raise
    def check_paths(self):
        for path, key, sock in (("/run", "run", False), ("/run/dbus", "directory", False), (BUS_SOCKET, "socket", True)):
            meta, pin = os.lstat(path), self.selected["bus"][key]
            need((meta.st_dev, meta.st_ino, meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) ==
                (pin["dev"], pin["ino"], pin["uid"], pin["gid"], pin["mode"])
                and (stat.S_ISSOCK(meta.st_mode) if sock else stat.S_ISDIR(meta.st_mode) and not meta.st_mode & 0o022))
    def check(self):
        self.reader.check(); self.check_paths(); self.bus_lifetime.check()
    def _observe(self, role, phase, pid, cancelled):
        need(self.lock.acquire(blocking=False))
        originals, files, lifetimes, transferred, failure = [], [], [], False, None
        try:
            need(self.runner.pending is None)
            selected = self.selected[role]; deadline = time.monotonic() + 30
            files.append(RootFile(selected["fragment"], 128 * 1024))
            for pin in selected["drop_in_files"]: files.append(RootFile(pin, 128 * 1024))
            files.append(RootFile(selected["executable"], 128 * 1024 * 1024, executable=True))
            values, snapshots, owners = {}, [], []
            for index, (kind, name) in enumerate(ORDER):
                self.check(); need(not cancelled.is_set() and time.monotonic() < deadline)
                original = self.runner.call(kind, name, selected if kind == "property" else None, deadline, cancelled)
                originals.append(original)
                need(original.complete and original.child_reaped and original.exit_code == 0)
                value = decode_reply(kind, name, original.stdout)
                if kind == "name_owner_method":
                    owners.append(value)
                    if index == 1: need(owners == [1, 0]); lifetimes.append(PidLifetime(1))
                else:
                    values[name] = value
                    if name == "Type":
                        snapshots.append(normalize(values, selected, phase, pid)); values = {}
                        if len(snapshots) == 1: lifetimes.append(PidLifetime(pid))
            need(owners == [1, 0, 1, 0] and snapshots[0] == snapshots[1]
                and not cancelled.is_set() and time.monotonic() < deadline)
            for held in files + lifetimes: held.check()
            self.check()
            out = object.__new__(ObservedUnit)
            out.snapshot, out._originals, out._lifetimes, out._files, out._reader = snapshots[1], tuple(originals), lifetimes, files, self
            transferred = True; return out
        except BaseException:
            failure = IdentityError(originals=originals, cleanup_pending=self.runner.pending is not None)
        finally:
            if not transferred:
                for held in files + lifetimes:
                    try: held.close()
                    except OSError: pass
            self.lock.release()
        if failure is not None: raise failure
    def observe_sidecar_self(self, cancelled):
        selected = self.selected["sidecar"]
        need(os.getresuid() == (selected["uid"],) * 3 and os.getresgid() == (selected["gid"],) * 3)
        return self._observe("sidecar", "sidecar_pre_ready_self", os.getpid(), cancelled)
    def observe_daemon_peer(self, peer, cancelled):
        selected = self.selected["daemon"]
        need(type(peer) is tuple and len(peer) == 3 and peer[1:] == (selected["uid"], selected["gid"]))
        return self._observe("daemon", "daemon_ready_peer", peer[0], cancelled)
    def close(self):
        complete = self.runner.cleanup_pending()
        try:
            if self.bus_lifetime is not None: self.bus_lifetime.close()
        finally: self.reader.close()
        if not complete: raise IdentityError("systemd_cleanup_unknown", cleanup_pending=True)


def notify_recipe(files):
    """Closed literal recipe, in addition to actual manager Type/MainPID proof."""
    assignments = {"Type": [], "NotifyAccess": []}
    for held in files:
        section = ""
        raw = held.private_original(); need(raw.isascii())
        for line in raw.decode("ascii").splitlines():
            value = line.strip()
            if not value or value.startswith(("#", ";")): continue
            need(not value.endswith("\\"))
            if value.startswith("["):
                need(value.endswith("]")); section = value[1:-1]; continue
            if "=" in value:
                key, item = value.split("=", 1)
                if key.strip() in assignments:
                    need(section == "Service"); assignments[key.strip()].append(item.strip())
    need(assignments == {"Type": ["notify"], "NotifyAccess": ["main"]})


class NotifyEndpoint(_Opaque):
    """One fixed local READY datagram, never an environment-selected endpoint."""
    def __init__(self, captured):
        need(captured == NOTIFY_SOCKET); self.sent = False
        self.identities = []
        for path in ("/run", "/run/systemd", NOTIFY_SOCKET):
            meta = os.lstat(path)
            need(meta.st_uid == 0 and (stat.S_ISSOCK(meta.st_mode) if path == NOTIFY_SOCKET
                else stat.S_ISDIR(meta.st_mode) and not meta.st_mode & 0o022))
            self.identities.append((path, (meta.st_dev, meta.st_ino, meta.st_uid, meta.st_gid, meta.st_mode)))
    def check(self):
        for path, identity in self.identities:
            meta = os.lstat(path)
            need((meta.st_dev, meta.st_ino, meta.st_uid, meta.st_gid, meta.st_mode) == identity)
    def ready(self, own_observation):
        need(not self.sent and own_observation.main_pid == os.getpid())
        own_observation.check_lifetime(); self.check()
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.settimeout(2); need(channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_DGRAM)
            channel.connect(NOTIFY_SOCKET); own_observation.check_lifetime(); self.check()
            self.sent = True  # Ambiguous send is never resent.
            need(channel.send(b"READY=1") == 7)
