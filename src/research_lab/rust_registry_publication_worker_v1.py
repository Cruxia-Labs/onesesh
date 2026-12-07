"""Finite root-only cached-image transfer worker; never a financial authority.

Import is inert and stdlib-only. Production uses only inspect_selected()/main().
No request can choose a module, process, path, callback, credential or target.
The private channel is released only by a future source-qualified Rust fresh
permit; JSON comparison fields alone are not that capability. No readback or
publication acceptance is implemented by this transfer worker.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import sys
import time
import types

SELECTION = "/etc/research-lab/admin-registry-worker-v1.json"
PROFILE = "rust_registry_publication_worker_v1"
ROLE = "administrative-ecr-password-v1"
OWNER_UNIT = "research-lab-administrative-control-2894-01.service"
REGISTRY = "005535963664.dkr.ecr.us-east-2.amazonaws.com"
REPOSITORY = REGISTRY + "/research-lab-alpha-worker"
BASE_SHA = "8619c816de83d78bac70d1cd1365c7602876d206515aaa1e928db242c3f05e23"
TRANSFER_SHA = "5258a05a4a42da76a5f6358cddf952ed6b6672941bb540ca3067cd890a1762eb"
ANCHOR_SHA = "9b2fd28315802484a026c949b7577e305288b05ecff5a8f5f45f76a4e01d1667"
# The frozen transfer's declaration identifies its historical anchor source.
# Its actual embedded string is a separate, unchanged 1315-byte object.
SUPERVISOR_TEXT_SHA = "b3b92808d8d99e10e8042141055d799803838815457e3bf69ce5c008bfaa9e1a"
INIT_SHA = "df9025f3026131db723b164bf8796ef9156ceedd5af30e0a5cfa4b48c48dc852"
CONTRACTS_SHA = "796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93"
SOURCE_NAMES = {"__init__.py", "contracts.py", "docker_registry_transfer.py",
                "docker_registry_transfer_cloud_v2.py", "rust_registry_publication_worker_v1.py"}
STAMP = ("dev", "ino", "uid", "gid", "mode", "nlink", "size", "mtime_ns", "ctime_ns")
CONTEXT_FIELDS = {"generation", "session_sha256", "execution_id", "attempt_id", "worker_id",
                  "specification_id", "request_sha256", "declaration_sha256", "instrument_sha256",
                  "enrollment_id", "cost_policy_sha256", "owner_id", "directive_sha256"}
BINDING_FIELDS = CONTEXT_FIELDS - {"session_sha256", "execution_id", "attempt_id", "worker_id"}
MAX_FRAME, MAX_REPORT = 32768, 4 * 1024 * 1024
STAGES = ("version", "source_inspect", "tag", "destination_inspect", "push")


class WorkerRefused(ValueError):
    def __init__(self): super().__init__("registry_publication_worker_refused")


def need(value):
    if not value: raise WorkerRefused()


def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(value): return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
def integer(value, low=0, high=2**63 - 1): return type(value) is int and low <= value <= high
def identifier(value): return type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) is not None
def fields(value, names): need(type(value) is dict and set(value) == set(names))


def record(value, maximum=MAX_REPORT):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    need(0 < len(raw) <= maximum)
    return raw


def decode(raw, maximum=MAX_FRAME, *, canonical=True):
    need(type(raw) is bytes and 0 < len(raw) <= maximum)
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out); out[key] = value
        return out
    def number(value):
        need(len(value) <= 20); out = int(value); need(integer(out)); return out
    try:
        value = json.loads(raw.decode(), object_pairs_hook=pairs, parse_int=number,
                           parse_float=lambda _: need(False), parse_constant=lambda _: need(False))
    except (UnicodeError, ValueError, RecursionError): raise WorkerRefused() from None
    need(type(value) is dict and (not canonical or record(value, maximum) == raw))
    return value


def absolute(value):
    need(type(value) is str and value.startswith("/") and len(value) <= 4096
         and all(part not in {"", ".", ".."} for part in value.split("/")[1:])
         and not any(c in value for c in "\x00\r\n"))
    need(len(value.split("/")) <= 32)
    return value


def stamp(row):
    return {key: stat.S_IMODE(row.st_mode) if key == "mode" else getattr(row, "st_" + key) for key in STAMP}


def pin(value, maximum=128 * 1024 * 1024):
    fields(value, {*STAMP, "path", "sha256"}); absolute(value["path"])
    need(digest(value["sha256"]) and all(integer(value[key]) for key in STAMP)
         and value["uid"] == value["gid"] == 0 and value["nlink"] == 1
         and value["mode"] in {0o400, 0o444, 0o555, 0o644, 0o755} and value["size"] <= maximum)


def directory_pin(value):
    fields(value, {"dev", "ino", "uid", "gid", "mode"})
    need(all(integer(v) for v in value.values()) and value["ino"] > 0)


class Held:
    """Fixed no-symlink ancestry and named leaf, held until worker shutdown."""
    def __init__(self, path, *, expected=None, directory=False, metadata_only=False,
                 maximum=128 * 1024 * 1024, deadline=None):
        if deadline is not None: need(time.monotonic() < deadline)
        absolute(path); self.path, self.fds, self.raw, self.edges = path, [], None, []
        self.directory = directory
        try:
            parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC); self.fds.append(parent)
            parts = path.split("/")[1:]
            for component in parts[:-1]:
                old_parent = parent
                parent = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                self.edges.append((old_parent, component, parent))
                self.fds.append(parent); row = os.fstat(parent)
                need(row.st_uid == 0 and not stat.S_IMODE(row.st_mode) & 0o022)
            self.parent, self.leaf = parent, parts[-1]
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            if directory: flags |= os.O_DIRECTORY
            if metadata_only: flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            self.fd = os.open(self.leaf, flags, dir_fd=parent); self.fds.append(self.fd)
            row = os.fstat(self.fd); self.before = stamp(row); self.expected = expected
            need(stat.S_ISDIR(row.st_mode) if directory else stat.S_ISREG(row.st_mode))
            if directory:
                need(expected is not None)
                self.compare_directory(row, expected)
            else:
                need(row.st_uid == row.st_gid == 0 and row.st_nlink == 1
                     and stat.S_IMODE(row.st_mode) in {0o400, 0o444, 0o555, 0o644, 0o755} and row.st_size <= maximum)
                if metadata_only:
                    pin(expected, maximum); need(self.before == {key: expected[key] for key in STAMP})
                    self.check(); return
                raw = bytearray()
                while True:
                    if deadline is not None: need(time.monotonic() < deadline)
                    block = os.read(self.fd, min(65536, maximum + 1 - len(raw)))
                    if not block: break
                    raw.extend(block); need(len(raw) <= maximum)
                self.raw = bytes(raw)
                need(len(self.raw) == row.st_size)
                if expected is not None:
                    pin(expected, maximum); need(expected["path"] == path
                        and self.before == {key: expected[key] for key in STAMP}
                        and sha(self.raw) == expected["sha256"])
            self.check()
        except BaseException:
            self.close(); raise

    @staticmethod
    def compare_directory(row, expected):
        need({key: stat.S_IMODE(row.st_mode) if key == "mode" else getattr(row, "st_" + key)
              for key in ("dev", "ino", "uid", "gid", "mode")} == expected)

    def check(self):
        for parent, name, child in self.edges:
            row = os.fstat(child); named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            need(stat.S_ISDIR(named.st_mode) and (row.st_dev, row.st_ino) == (named.st_dev, named.st_ino)
                 and row.st_uid == 0 and not stat.S_IMODE(row.st_mode) & 0o022)
        row = os.fstat(self.fd); named = os.stat(self.leaf, dir_fd=self.parent, follow_symlinks=False)
        need((row.st_dev, row.st_ino) == (named.st_dev, named.st_ino))
        if self.directory: self.compare_directory(row, self.expected)
        else: need(stamp(row) == self.before and stamp(named) == self.before)

    def close(self):
        while self.fds:
            os.close(self.fds.pop())


def kernel(path, maximum=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw = os.read(fd, maximum + 1); need(len(raw) <= maximum); return raw
    finally: os.close(fd)


class Lifetime:
    def __init__(self, pid):
        need(integer(pid, 1, 2**31 - 1)); self.pid = pid; self.fd = os.pidfd_open(pid, 0)
        try: os.set_inheritable(self.fd, False); self.check()
        except BaseException: os.close(self.fd); raise

    def check(self):
        poller = select.poll(); poller.register(self.fd, select.POLLIN | select.POLLERR | select.POLLHUP)
        need(not poller.poll(0))
        rows = [row[4:].strip() for row in kernel("/proc/self/fdinfo/" + str(self.fd)).splitlines() if row.startswith(b"Pid:")]
        need(rows == [str(self.pid).encode()])

    def close(self): os.close(self.fd)


def process(expected):
    prefix = "/proc/" + str(expected["pid"])
    before = kernel(prefix + "/stat").rsplit(b")", 1)[1].split()[19]
    need(before == str(expected["start_ticks"]).encode()
         and kernel(prefix + "/cmdline") == b"\x00".join(os.fsencode(v) for v in expected["argv"]) + b"\x00"
         and kernel(prefix + "/cgroup") == expected["cgroup"].encode()
         and os.readlink(prefix + "/exe") == expected["executable"]["path"])
    row = os.stat(prefix + "/exe")
    need((row.st_dev, row.st_ino) == (expected["executable"]["dev"], expected["executable"]["ino"]))
    status = kernel(prefix + "/status")
    props = dict(row.split(b":", 1) for row in status.splitlines() if b":" in row)
    need(props[b"Uid"].split() == [str(expected["uid"]).encode()] * 4
         and props[b"Gid"].split() == [str(expected["gid"]).encode()] * 4)
    if expected["uid"] == 11001:
        need(props[b"Groups"].split() in ([], [b"11001"]) and props[b"NoNewPrivs"].strip() == b"1"
             and all(int(props[name], 16) == 0 for name in (b"CapInh", b"CapPrm", b"CapEff", b"CapBnd", b"CapAmb")))
    need({name: os.readlink(prefix + "/ns/" + name) for name in ("mnt", "pid", "net", "user")} == expected["namespaces"]
         and kernel(prefix + "/stat").rsplit(b")", 1)[1].split()[19] == before)


def validate_selection(p):
    fields(p, {"schema_version", "profile", "operation_id", "generation", "boot_id", "sources", "tools", "owner", "docker",
               "credential", "target", "binding", "bounds", "evidence", "directories", "window"})
    need(p["schema_version"] == 1 and type(p["schema_version"]) is int and p["profile"] == PROFILE
         and digest(p["operation_id"]) and identifier(p["generation"])
         and type(p["boot_id"]) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", p["boot_id"]))
    fields(p["sources"], SOURCE_NAMES)
    inventory = {name: value["sha256"] for name, value in p["sources"].items()}
    root = "/opt/research-lab-registry-publication-worker-sha256-" + sha(record(inventory)) + "/research_lab/"
    for name, value in p["sources"].items():
        pin(value, 256 * 1024); need(value["path"] == root + name and value["mode"] == 0o444)
    need(inventory["docker_registry_transfer.py"] == BASE_SHA and inventory["docker_registry_transfer_cloud_v2.py"] == TRANSFER_SHA)
    need(inventory["__init__.py"] == INIT_SHA and inventory["contracts.py"] == CONTRACTS_SHA)
    fields(p["tools"], {"python", "docker"})
    for value in p["tools"].values(): pin(value)
    need(p["tools"]["docker"]["path"] == "/usr/bin/docker")
    for key in ("owner", "docker"):
        obj = p[key]
        required = {"unit_name", "pid", "start_ticks", "uid", "gid", "executable", "argv", "cgroup", "namespaces", "unit_files"}
        if key == "docker": required |= {"socket", "cgroup_directory"}
        fields(obj, required); pin(obj["executable"])
        need(integer(obj["pid"], 1, 2**31 - 1) and integer(obj["start_ticks"], 1)
             and type(obj["argv"]) is list and 1 <= len(obj["argv"]) <= 32
             and all(type(v) is str and 0 < len(v) <= 8192 and "\x00" not in v for v in obj["argv"])
             and obj["argv"][0] == obj["executable"]["path"])
        fields(obj["namespaces"], {"mnt", "pid", "net", "user"})
        need(all(type(v) is str and re.fullmatch(r"(?:mnt|pid|net|user):\[[0-9]+\]", v) for v in obj["namespaces"].values()))
        need(type(obj["unit_files"]) is list and 1 <= len(obj["unit_files"]) <= 10)
        unit = OWNER_UNIT if key == "owner" else "docker.service"
        need(obj["unit_name"] == unit)
        fragments = {"/etc/systemd/system/" + unit}
        if key == "docker": fragments.add("/usr/lib/systemd/system/" + unit)
        paths = set()
        for index, value in enumerate(obj["unit_files"]):
            pin(value, 1024 * 1024)
            need(value["path"] not in paths and (value["path"] in fragments if index == 0 else
                str(Path(value["path"]).parent) in {fragment + ".d" for fragment in fragments}
                and Path(value["path"]).suffix == ".conf"))
            paths.add(value["path"])
    need(p["owner"]["uid"] == p["owner"]["gid"] == 11001
         and p["owner"]["cgroup"] == "0::/system.slice/" + OWNER_UNIT + "\n"
         and p["owner"]["argv"][1:2] == ["serve-administrative-registry-v1"]
         and p["docker"]["uid"] == p["docker"]["gid"] == 0
         and p["docker"]["cgroup"] == "0::/system.slice/docker.service\n")
    fields(p["docker"]["socket"], {"dev", "ino", "uid", "gid", "mode", "kernel_inode"})
    need(all(integer(v) for v in p["docker"]["socket"].values()) and p["docker"]["socket"]["uid"] == 0
         and stat.S_ISSOCK(p["docker"]["socket"]["mode"]) and not p["docker"]["socket"]["mode"] & 0o007)
    directory_pin(p["docker"]["cgroup_directory"])
    fields(p["credential"], {"file", "selected"}); pin(p["credential"]["file"], 32768)
    selected = p["credential"]["selected"]
    fields(selected, {"principal_sha256", "credential_enrollment_sha256", "registry_domain", "expires_unix_seconds", "credential_sha256"})
    need(all(digest(selected[k]) for k in ("principal_sha256", "credential_enrollment_sha256", "credential_sha256"))
         and selected["registry_domain"] == REGISTRY and integer(selected["expires_unix_seconds"], 1)
         and p["credential"]["file"]["mode"] == 0o400)
    fields(p["target"], {"source_image_id", "manifest_digest", "config_digest", "destination", "platform",
                          "manifest_file", "config_file", "maximum_layer_bytes"})
    t = p["target"]
    need(all(type(t[k]) is str and t[k].startswith("sha256:") and digest(t[k][7:])
             for k in ("source_image_id", "manifest_digest", "config_digest"))
         and t["source_image_id"] == t["manifest_digest"] and t["platform"] == "linux/amd64"
         and t["destination"] == REPOSITORY + ":transfer-" + t["manifest_digest"][7:]
         and integer(t["maximum_layer_bytes"], 1, 16 * 1024**3))
    for key in ("manifest_file", "config_file"): pin(t[key], 1024 * 1024)
    need(t["manifest_file"]["sha256"] == t["manifest_digest"][7:]
         and t["config_file"]["sha256"] == t["config_digest"][7:])
    fields(p["binding"], BINDING_FIELDS)
    need(p["binding"]["generation"] == p["generation"])
    for key, value in p["binding"].items(): need(digest(value) if key.endswith("sha256") else identifier(value))
    fields(p["bounds"], {"preparation_seconds", "transfer_seconds", "total_seconds", "maximum_output_bytes", "release_before_unix_seconds"})
    b = p["bounds"]
    need(integer(b["preparation_seconds"], 1, 120) and integer(b["transfer_seconds"], 1, 900)
         and integer(b["total_seconds"], b["preparation_seconds"] + b["transfer_seconds"], 1050)
         and integer(b["maximum_output_bytes"], 1024, 2 * 1024 * 1024)
         and integer(b["release_before_unix_seconds"], 1))
    fields(p["evidence"], {"permission", "allocation", "source_fence", "principal", "credential_enrollment", "exclusive_custody"})
    for value in p["evidence"].values(): pin(value, 1024 * 1024)
    need(p["evidence"]["principal"]["sha256"] == selected["principal_sha256"]
         and p["evidence"]["credential_enrollment"]["sha256"] == selected["credential_enrollment_sha256"])
    fields(p["window"], {"not_before_unix_seconds", "expires_unix_seconds"})
    need(integer(p["window"]["not_before_unix_seconds"], 1)
         and integer(p["window"]["expires_unix_seconds"], p["window"]["not_before_unix_seconds"] + 1)
         and b["release_before_unix_seconds"] + b["transfer_seconds"] <= min(p["window"]["expires_unix_seconds"], selected["expires_unix_seconds"]))
    fields(p["directories"], {"operation", "socket", "workspace"})
    for value in p["directories"].values(): directory_pin(value)
    need(p["directories"]["operation"]["uid"] == p["directories"]["operation"]["gid"] == 0
         and p["directories"]["operation"]["mode"] == 0o700
         and p["directories"]["workspace"] == p["directories"]["operation"]
         and p["directories"]["socket"]["uid"] == 0 and p["directories"]["socket"]["gid"] == 11001
         and p["directories"]["socket"]["mode"] == 0o710)
    return p


def receive(sock, deadline):
    raw, wanted = bytearray(), 4
    while len(raw) < wanted:
        sock.settimeout(max(.001, deadline - time.monotonic())); need(time.monotonic() < deadline)
        part, ancillary, flags, _ = sock.recvmsg(wanted - len(raw), socket.CMSG_SPACE(4))
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                for offset in range(0, len(data) - len(data) % 4, 4):
                    os.close(struct.unpack("i", data[offset:offset + 4])[0])
        need(part and not ancillary and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        raw.extend(part)
        if len(raw) == 4 and wanted == 4:
            length = struct.unpack("!I", raw)[0]; need(0 < length <= MAX_FRAME); wanted = 4 + length
    return decode(bytes(raw[4:]))


def send(sock, value, deadline):
    raw = record(value); framed = memoryview(struct.pack("!I", len(raw)) + raw)
    while framed:
        need(time.monotonic() < deadline); sock.settimeout(max(.001, deadline - time.monotonic()))
        size = sock.send(framed); need(size > 0); framed = framed[size:]


def write_original(directory, name, raw):
    need(name in {"WORKER_INTENT.json", "PREPARED.json", "ACCEPTED.json", "PRIVATE_REPORT.json", "FAILURE.json"})
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400, dir_fd=directory.fd)
    try:
        row = os.fstat(fd); need(stat.S_ISREG(row.st_mode) and row.st_uid == row.st_gid == 0 and row.st_nlink == 1)
        view = memoryview(raw)
        while view:
            size = os.write(fd, view); need(size > 0); view = view[size:]
        os.fsync(fd)
    finally: os.close(fd)
    os.fsync(directory.fd)
    read_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory.fd)
    try:
        final = os.fstat(read_fd)
        need(stat.S_ISREG(final.st_mode) and final.st_uid == final.st_gid == 0 and final.st_nlink == 1
             and stat.S_IMODE(final.st_mode) == 0o400 and final.st_size == len(raw)
             and os.read(read_fd, len(raw) + 1) == raw
             and (final.st_dev, final.st_ino) == (row.st_dev, row.st_ino)
             and stamp(os.fstat(read_fd)) == stamp(final))
    finally: os.close(read_fd)
    return {"sha256": sha(raw), "size_bytes": len(raw), "dev": row.st_dev, "ino": row.st_ino}


def raw_object(raw): return {"base64": base64.b64encode(raw).decode(), "sha256": sha(raw), "size_bytes": len(raw)}


class RootWorker:
    """Only inspect_selected constructs production state; not serde or a ticket."""
    def __init__(self): raise WorkerRefused()

    def _check(self):
        need(os.getpid() == self.pid and time.monotonic() < self.end)
        need(kernel("/proc/sys/kernel/random/boot_id", 64).decode().strip() == self.p["boot_id"])
        own_exe = os.stat("/proc/self/exe")
        need((own_exe.st_dev, own_exe.st_ino) == (self.p["tools"]["python"]["dev"], self.p["tools"]["python"]["ino"]))
        # The unchanged anchor uses select on its control FD. Refuse pressure
        # before dispatch instead of altering its algorithm/limits/descriptor set.
        for name in os.listdir("/proc/self/fd"):
            try: os.fstat(int(name))
            except OSError: continue
            need(int(name) < 900)
        for held in self.held: held.check()
        self.owner_life.check(); self.docker_life.check(); process(self.p["owner"]); process(self.p["docker"])
        row = os.stat("/run/docker.sock", follow_symlinks=False)
        expected_socket = self.p["docker"]["socket"]
        need({key: getattr(row, "st_" + key) for key in ("dev", "ino", "uid", "gid", "mode")}
             == {key: expected_socket[key] for key in ("dev", "ino", "uid", "gid", "mode")})
        rows = [row.split() for row in kernel("/proc/net/unix", 1024 * 1024).splitlines()[1:]]
        need(any(len(row) == 8 and row[3:6] == [b"00010000", b"0001", b"01"]
            and row[6] == str(expected_socket["kernel_inode"]).encode()
            and row[7] in {b"/run/docker.sock", b"/var/run/docker.sock"} for row in rows))
        names = os.listdir("/proc/" + str(self.p["docker"]["pid"]) + "/fd"); need(len(names) <= 4096)
        sockets = []
        for name in names:
            try: sockets.append(os.readlink("/proc/" + str(self.p["docker"]["pid"]) + "/fd/" + name))
            except FileNotFoundError: pass
        need("socket:[" + str(expected_socket["kernel_inode"]) + "]" in sockets)
        self.credential_check()
        now = time.time(); need(now >= self.last_wall and self.p["window"]["not_before_unix_seconds"] <= now
            and now + 1 < min(self.p["window"]["expires_unix_seconds"], self.p["credential"]["selected"]["expires_unix_seconds"]))
        self.last_wall = now
        if self.connection is not None: self.peer_check(self.connection)

    def credential_check(self):
        need(stamp(os.fstat(self.credential_fd)) == {key: self.p["credential"]["file"][key] for key in STAMP}
             and fcntl.fcntl(self.credential_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)

    def peer_check(self, connection):
        peer = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        need(peer == (self.p["owner"]["pid"], 11001, 11001)); self.owner_life.check(); process(self.p["owner"])

    def _gate(self):
        need(self.accepted is not None and self.used and self.transfer_entered)
        need(type(self.transfer) is self.transfer_module.CloudDockerRegistryTransferV2
             and self.transfer._process is self.transfer_module._bounded_process)
        self._check()
        need(time.monotonic() < self.transfer_end)
        fd = os.open("ACCEPTED.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.operation.fd)
        try:
            row = os.fstat(fd)
            need(stat.S_ISREG(row.st_mode) and row.st_uid == row.st_gid == 0 and row.st_nlink == 1
                 and stat.S_IMODE(row.st_mode) == 0o400
                 and (row.st_dev, row.st_ino) == (self.accepted_reference["dev"], self.accepted_reference["ino"])
                 and os.read(fd, MAX_FRAME + 1) == self.accepted)
        finally: os.close(fd)

    def prepare(self, request):
        self._check(); need(not self.used and self.prepared is None)
        fields(request, {"schema_version", "kind", "challenge", "selection_sha256", "context"})
        need(request["schema_version"] == 1 and request["kind"] == "prepare" and request["challenge"] == self.challenge
             and request["selection_sha256"] == self.selection_sha256)
        context = request["context"]; fields(context, CONTEXT_FIELDS)
        for key, value in context.items(): need(digest(value) if key.endswith("sha256") else identifier(value))
        need({key: context[key] for key in BINDING_FIELDS} == self.p["binding"])
        prepared = {"schema_version": 1, "profile": "prepared_registry_publication_v1", "challenge": self.challenge,
                    "selection_sha256": self.selection_sha256, "context": context, "target": self.target,
                    "worker": self.worker_identity, "deadline_unix_seconds": self.p["bounds"]["release_before_unix_seconds"]}
        self.prepared = record(prepared, MAX_FRAME); self.preparation_sha256 = sha(self.prepared)
        write_original(self.operation, "PREPARED.json", self.prepared)
        return {"schema_version": 1, "kind": "prepared", "preparation_sha256": self.preparation_sha256, **prepared}

    def release(self, request):
        self._check(); need(not self.used and self.prepared is not None)
        fields(request, {"schema_version", "kind", "challenge", "selection_sha256", "preparation_sha256", "context_sha256", "consumption"})
        need(request["schema_version"] == 1 and request["kind"] == "release" and request["challenge"] == self.challenge
             and request["selection_sha256"] == self.selection_sha256 and request["preparation_sha256"] == self.preparation_sha256
             and request["context_sha256"] == sha(record(decode(self.prepared)["context"]))
             and time.time() < self.p["bounds"]["release_before_unix_seconds"])
        consumption = request["consumption"]; fields(consumption, {"command_id", "request_hash", "sequence", "head"})
        need(identifier(consumption["command_id"]) and digest(consumption["request_hash"])
             and integer(consumption["sequence"], 1) and digest(consumption["head"]))
        # Spent in memory before the create-only durable acceptance. If write or
        # fsync/readback is uncertain, this process cannot try acceptance again.
        self.used = True; self.accepted = record(request, MAX_FRAME)
        self.accepted_reference = write_original(self.operation, "ACCEPTED.json", self.accepted)
        self.transfer_entered = True
        self.phase = "transport"
        self.transfer_end = min(self.end, time.monotonic() + self.p["bounds"]["transfer_seconds"])
        projection, failure = None, None
        try:
            self._gate()
            remaining = int(self.transfer_end - time.monotonic()); need(remaining >= 1)
            projection = self.transfer.run(self.target["source_image_id"], self.target["manifest_digest"], self.password,
                workspace_parent=self.operation.path, timeout_seconds=remaining,
                max_output_bytes=self.p["bounds"]["maximum_output_bytes"], before_process=self._gate)
        except BaseException: failure = "transfer_refused_or_unknown"
        report = self.report(projection, failure)
        self.phase = "report"
        self.report_reference = write_original(self.operation, "PRIVATE_REPORT.json", record(report))
        wire = record(report)
        originals = [raw for receipt in self.transfer.receipts for raw in
            (receipt.request, *(() if receipt.result is None else (receipt.result.stdout, receipt.result.stderr)))]
        if any(secret and secret in raw for secret in self.secret_forms for raw in [wire, *originals]):
            return {"schema_version": 1, "profile": "registry_publication_private_report_withheld_v1",
                "outcome": "unknown", "private_originals_withheld": True, "report": self.report_reference,
                "readback_required": True, "publication_accepted": False, "automatic_retry": False}
        return report

    def report(self, projection, failure):
        receipts = []
        total = 0
        for index, receipt in enumerate(self.transfer.receipts):
            need(index < len(STAGES) and receipt.stage == STAGES[index])
            item = {"stage": receipt.stage, "request": raw_object(receipt.request), "result": None}
            if receipt.result is not None:
                result = receipt.result; total += len(result.stdout) + len(result.stderr)
                need(total <= self.p["bounds"]["maximum_output_bytes"])
                item["result"] = {"returncode": result.returncode, "failure": result.failure,
                                  "stdout": raw_object(result.stdout), "stderr": raw_object(result.stderr)}
            receipts.append(item)
        return {"schema_version": 1, "profile": "owned_root_registry_transfer_report_v1", "selection_sha256": self.selection_sha256,
            "worker": self.worker_identity, "preparation_sha256": self.preparation_sha256,
            "accepted_release": self.accepted_reference, "challenge": self.challenge, "target": self.target,
            "transfer_entered": self.transfer_entered, "outcome": "transfer_candidate" if projection is not None and failure is None else "unknown",
            "failure_code": failure, "projection": projection, "receipts": receipts,
            "cleanup_complete": self.transfer._cleanup_complete, "readback_required": True,
            "publication_accepted": False, "daemon_activity_stopped": False, "automatic_retry": False,
            "financial_authority": False}

    def serve_once(self):
        self._check(); listener = None
        try:
            self.phase = "listen"
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            listener.bind(self.socket_path); os.chown(self.socket_path, 0, 11001); os.chmod(self.socket_path, 0o660)
            self.socket_identity = os.stat(self.socket_path, follow_symlinks=False)
            listener.listen(1); listener.settimeout(self.preparation_end - time.monotonic())
            self.connection, _ = listener.accept(); listener.close(); listener = None
            self.phase = "peer"
            self.connection.set_inheritable(False); self.peer_check(self.connection)
            send(self.connection, {"schema_version": 1, "kind": "hello", "challenge": self.challenge,
                "selection_sha256": self.selection_sha256, "worker": self.worker_identity}, self.preparation_end)
            self.phase = "prepare"
            prepared = self.prepare(receive(self.connection, self.preparation_end))
            send(self.connection, prepared, self.preparation_end)
            self.phase = "release"
            result = self.release(receive(self.connection, self.preparation_end))
            self.phase = "send_result"
            send(self.connection, result, self.end)
            self.connection.shutdown(socket.SHUT_WR)
        except BaseException:
            # Preserve a static, bounded failure classification. Failure of this
            # publication leaves the consumed original intent/acceptance intact.
            try:
                write_original(self.operation, "FAILURE.json", record({"schema_version": 1,
                    "profile": "registry_worker_failure_v1", "phase": self.phase,
                    "selection_sha256": self.selection_sha256, "worker": self.worker_identity,
                    "outcome": "unknown" if self.used else "refused_before_release",
                    "accepted_marker_attempted": self.used,
                    "accepted_release_acknowledged": hasattr(self, "accepted_reference"),
                    "transfer_entered": self.transfer_entered, "publication_accepted": False,
                    "automatic_retry": False, "financial_authority": False}))
            except BaseException: pass
            raise
        finally:
            if listener is not None: listener.close()
            self.close()

    def close(self):
        failed = False
        if self.connection is not None:
            try: self.connection.close()
            except BaseException: failed = True
            self.connection = None
        if self.socket_identity is not None:
            try:
                row = os.stat("w.sock", dir_fd=self.channel_directory.fd, follow_symlinks=False)
                need((row.st_dev, row.st_ino) == (self.socket_identity.st_dev, self.socket_identity.st_ino))
                os.unlink("w.sock", dir_fd=self.channel_directory.fd); os.fsync(self.channel_directory.fd)
                self.socket_identity = None
            except BaseException: failed = True
        for name in ("owner_life", "docker_life"):
            lifetime = getattr(self, name, None)
            if lifetime is not None:
                try: lifetime.close()
                except BaseException: failed = True
                setattr(self, name, None)
        while self.held:
            try: self.held.pop().close()
            except BaseException: failed = True
        if self.credential_fd is not None:
            fd, self.credential_fd = self.credential_fd, None
            try: os.close(fd)
            except BaseException: failed = True
        need(not failed)


def _load_transport(worker):
    # Source bytes were held/hash-qualified before any application import.
    package_name = "_owned_registry_transfer_v1"
    need(not any(name == package_name or name.startswith(package_name + ".") for name in sys.modules))
    modules = {}
    for name in ("__init__.py", "contracts.py", "docker_registry_transfer.py", "docker_registry_transfer_cloud_v2.py"):
        qualified = package_name if name == "__init__.py" else package_name + "." + name[:-3]
        module = types.ModuleType(qualified); module.__file__ = worker.p["sources"][name]["path"]
        module.__package__ = package_name
        if name == "__init__.py": module.__path__ = [str(Path(module.__file__).parent)]
        sys.modules[qualified] = module
        exec(compile(worker.source_raws[name], module.__file__, "exec", dont_inherit=True), module.__dict__)
        modules[name] = module
    transfer = modules["docker_registry_transfer_cloud_v2.py"]
    need(transfer.BASE_SOURCE_SHA256 == BASE_SHA and transfer.ANCHOR_SOURCE_SHA256 == ANCHOR_SHA
         and sha(transfer.SUPERVISOR.encode()) == SUPERVISOR_TEXT_SHA)
    worker.transfer_module = transfer
    profile = {"schema_version": 1, "docker_path": "/usr/bin/docker", "docker_sha256": worker.p["tools"]["docker"]["sha256"],
               "daemon_endpoint": "unix:///var/run/docker.sock", "client_version": "29.9.0", "engine_version": "29.9.0",
               "api_version": "1.56", "daemon_architecture": "amd64"}
    worker.transfer = transfer.CloudDockerRegistryTransferV2(profile)


def inspect_selected():
    """Cold root production factory. No Docker/AWS/process is invoked here."""
    started = time.monotonic()
    need(sys.platform == "linux" and os.getresuid() == os.getresgid() == (0, 0, 0)
         and sys.version_info[:2] == (3, 12) and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and len(sys.argv) == 1 and sys.argv[0] == str(Path(__file__).absolute())
         and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
         and not any(os.environ.get(key) is not None for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "NOTIFY_SOCKET")))
    var = os.lstat("/var"); run_alias = os.lstat("/var/run")
    need(stat.S_ISDIR(var.st_mode) and var.st_uid == 0 and not stat.S_IMODE(var.st_mode) & 0o022
         and stat.S_ISLNK(run_alias.st_mode) and run_alias.st_uid == 0 and os.readlink("/var/run") == "/run")
    initial = set()
    for name in os.listdir("/proc/self/fd"):
        try: os.fstat(int(name)); initial.add(int(name))
        except OSError: pass
    need(initial <= {0, 1, 2, 3} and 3 in initial)
    need(fcntl.fcntl(3, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
    credential_stamp = stamp(os.fstat(3))
    need(stat.S_ISREG(os.fstat(3).st_mode) and credential_stamp["uid"] == credential_stamp["gid"] == 0
         and credential_stamp["mode"] == 0o400 and credential_stamp["nlink"] == 1 and credential_stamp["size"] <= 32768)
    os.set_inheritable(3, False)
    worker = object.__new__(RootWorker)
    worker.held, worker.connection, worker.socket_identity = [], None, None
    worker.credential_fd, worker.used, worker.accepted, worker.prepared = 3, False, None, None
    worker.transfer_entered, worker.pid, worker.phase = False, os.getpid(), "inspection"
    try:
        selected = Held(SELECTION, maximum=1024 * 1024, deadline=started + 120); worker.held.append(selected)
        need(selected.before["mode"] == 0o444)
        worker.p = validate_selection(decode(selected.raw, 1024 * 1024)); worker.selection_sha256 = sha(selected.raw)
        p = worker.p; need(credential_stamp == {key: p["credential"]["file"][key] for key in STAMP})
        preparation_end = started + p["bounds"]["preparation_seconds"]
        os.lseek(3, 0, os.SEEK_SET); credential_raw = os.read(3, 32769)
        need(sha(credential_raw) == p["credential"]["file"]["sha256"] and len(credential_raw) == credential_stamp["size"])
        holder = decode(credential_raw); fields(holder, {"selected", "password"})
        need(holder["selected"] == p["credential"]["selected"] and type(holder["password"]) is str)
        worker.password = holder["password"].encode("ascii"); need(16 <= len(worker.password) <= 16384
            and all(33 <= value <= 126 for value in worker.password) and sha(worker.password) == holder["selected"]["credential_sha256"])
        worker.secret_forms = (worker.password, base64.b64encode(worker.password), base64.b64encode(b"AWS:" + worker.password), credential_raw)
        worker.held.append(Held(p["credential"]["file"]["path"], expected=p["credential"]["file"], metadata_only=True, maximum=32768, deadline=preparation_end))
        worker.source_raws = {}
        all_pins = list(p["tools"].values()) + list(p["evidence"].values())
        for role in ("owner", "docker"):
            all_pins += [p[role]["executable"]] + p[role]["unit_files"]
        all_pins += [p["target"]["manifest_file"], p["target"]["config_file"]]
        for value in all_pins:
            worker.held.append(Held(value["path"], expected=value, deadline=preparation_end))
        for name, value in p["sources"].items():
            item = Held(value["path"], expected=value, maximum=256 * 1024, deadline=preparation_end)
            worker.held.append(item); worker.source_raws[name] = item.raw
        need(str(Path(__file__).absolute()) == p["sources"]["rust_registry_publication_worker_v1.py"]["path"]
             and os.path.realpath(sys.executable) == p["tools"]["python"]["path"]
             and kernel("/proc/self/cmdline") == b"\x00".join(os.fsencode(v) for v in
                [p["tools"]["python"]["path"], "-I", "-S", "-B", str(Path(__file__).absolute())]) + b"\x00")
        identifier_raws = {item.path: item.raw for item in worker.held if item.raw is not None}
        manifest = decode(identifier_raws[p["target"]["manifest_file"]["path"]], 1024 * 1024, canonical=False)
        config = decode(identifier_raws[p["target"]["config_file"]["path"]], 1024 * 1024, canonical=False)
        need(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") in {
            "application/vnd.docker.distribution.manifest.v2+json", "application/vnd.oci.image.manifest.v1+json"}
            and manifest.get("config", {}).get("digest") == p["target"]["config_digest"]
            and config.get("os") == "linux" and config.get("architecture") == "amd64")
        layers = manifest.get("layers"); need(type(layers) is list and 1 <= len(layers) <= 128)
        need(all(type(layer) is dict and integer(layer.get("size"), 1) for layer in layers)
             and sum(layer["size"] for layer in layers) <= p["target"]["maximum_layer_bytes"])
        op_path = "/srv/research-lab-private/admin-registry-worker-" + p["operation_id"]
        channel_path = "/run/research-lab-admin-registry-" + p["operation_id"]
        worker.operation = Held(op_path, directory=True, expected=p["directories"]["operation"], deadline=preparation_end)
        worker.held.append(worker.operation)
        worker.channel_directory = Held(channel_path, directory=True, expected=p["directories"]["socket"], deadline=preparation_end)
        worker.held.append(worker.channel_directory)
        worker.held.append(Held("/sys/fs/cgroup/system.slice/docker.service", directory=True, expected=p["docker"]["cgroup_directory"], deadline=preparation_end))
        need(not os.listdir(worker.operation.fd) and not os.listdir(worker.channel_directory.fd))
        worker.socket_path = channel_path + "/w.sock"; need(len(os.fsencode(worker.socket_path)) < 108)
        worker.owner_life = Lifetime(p["owner"]["pid"])
        worker.docker_life = Lifetime(p["docker"]["pid"])
        worker.challenge = os.urandom(32).hex(); worker.target = {key: p["target"][key] for key in
            ("source_image_id", "manifest_digest", "config_digest", "destination", "platform")}
        worker.worker_identity = {"pid": worker.pid, "start_ticks": int(kernel("/proc/self/stat").rsplit(b")", 1)[1].split()[19]),
            "worker_source_sha256": p["sources"]["rust_registry_publication_worker_v1.py"]["sha256"],
            "python_sha256": p["tools"]["python"]["sha256"], "argv_sha256": sha(kernel("/proc/self/cmdline")),
            "uid": os.getuid(), "gid": os.getgid(), "boot_id": p["boot_id"],
            "cgroup": kernel("/proc/self/cgroup").decode(),
            "namespaces": {name: os.readlink("/proc/self/ns/" + name) for name in ("mnt", "pid", "net", "user")}}
        worker.end = started + p["bounds"]["total_seconds"]
        worker.last_wall = time.time()
        worker.preparation_end = preparation_end
        worker._check(); need(time.monotonic() < preparation_end
            and time.time() + max(0, preparation_end - time.monotonic()) < p["bounds"]["release_before_unix_seconds"])
        _load_transport(worker)
        write_original(worker.operation, "WORKER_INTENT.json", record({"schema_version": 1, "profile": PROFILE,
            "selection_sha256": worker.selection_sha256, "worker": worker.worker_identity, "credential_role": ROLE,
            "financial_authority": False, "automatic_retry": False}))
        return worker
    except BaseException:
        worker.close(); raise


def main():
    worker = None
    try:
        worker = inspect_selected(); worker.serve_once(); return 0
    except BaseException:
        # No exception args, traceback, credentials, private receipts or report
        # bodies reach stdout/stderr. The root journal remains consumed/held.
        return 1
    finally:
        if worker is not None and worker.credential_fd is not None:
            try: worker.close()
            except BaseException: pass


if __name__ == "__main__": raise SystemExit(main())
