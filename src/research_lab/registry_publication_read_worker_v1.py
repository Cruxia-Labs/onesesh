"""Finite Root registry read actor. Parsed frames are never financial authority.

Two closed operations, one accepted marker, no reconnect/retry. Import is inert;
production uses only the fixed physical isolated entrypoint and inspect_selected.
No SDK, subprocess, Docker, canonical Store, credential refresh or push exists.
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
import ssl
import stat
import struct
import sys
import time
from contextlib import contextmanager

PROFILE = "registry_publication_read_channel_v1"
SELECTION_PROFILE = "registry_publication_read_selection_v2"
LAUNCH_PARENT = "/srv/research-lab-registry-read-launch-v1"
LAUNCH_PROFILE = "fixed_root_registry_read_actor_launch_v1"
SELECTION = "/etc/research-lab/admin-registry-read-worker-v1.json"
LEAF = "registry_publication_read_worker_v1.py"
SOURCE_PREFIX = "/opt/research-lab-registry-read-actor-sha256-"
PRIVATE = "/srv/research-lab-private"
OWNER_UNIT = "research-lab-administrative-control-2894-01.service"
HOST = "005535963664.dkr.ecr.us-east-2.amazonaws.com"
REPOSITORY = "research-lab-alpha-worker"
V3_SHA = "aa52f2fe31db7fdc1cabea80458fa8a021279f9b3764953f94348dd55c020b4c"
MAX_REQUEST, MAX_REPORT, MAX_MANIFEST, MAX_HEADERS = 32768, 4 * 1024**2, 1024**2, 16384
MEDIA = {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}
STAMP = ("dev", "ino", "uid", "gid", "mode", "nlink", "size", "mtime_ns", "ctime_ns")
ORIGINALS = {"WORKER_INTENT.json", "PREPARED.json", "ACCEPTED.json", "PRIVATE_REPORT.json", "FAILURE.json"}
OWN_FILES = {"READ_INTENT.json", "READ_PREPARED.json", "READ_ACCEPTED.json", "HTTP_RESPONSE.bin", "READ_PRIVATE_REPORT.json", "READ_FAILURE.json",
             "READ_LAUNCH_INTENT.json", "READ_LAUNCH_PUBLISHED.json"}
CONTEXT = {"generation", "session_sha256", "execution_id", "attempt_id", "worker_id", "specification_id", "request_sha256",
           "declaration_sha256", "instrument_sha256", "enrollment_id", "cost_policy_sha256", "owner_id", "directive_sha256"}
USED = False


class ReadRefused(ValueError):
    def __init__(self): super().__init__("registry_publication_read_refused")
def need(value):
    if not value: raise ReadRefused()
def sha(raw): return hashlib.sha256(raw).hexdigest()
def digest(v): return type(v) is str and re.fullmatch("[0-9a-f]{64}", v) is not None
def integer(v, low=0, high=2**63-1): return type(v) is int and low <= v <= high
def identifier(v): return type(v) is str and re.fullmatch("[A-Za-z0-9_-]{1,120}", v) is not None
def fields(v, names): need(type(v) is dict and set(v) == set(names))
def record(v, maximum=MAX_REPORT):
    try: raw = json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError): raise ReadRefused() from None
    need(0 < len(raw) <= maximum); return raw
def decode(raw, maximum=MAX_REQUEST, canonical=True):
    need(type(raw) is bytes and 0 < len(raw) <= maximum)
    def pairs(rows):
        out = {}
        for key, value in rows: need(key not in out); out[key] = value
        return out
    def number(v): need(len(v) <= 20); n = int(v); need(integer(n,-2**63,2**63-1)); return n
    try: v = json.loads(raw.decode(), object_pairs_hook=pairs, parse_int=number,
                        parse_float=lambda _: need(False), parse_constant=lambda _: need(False))
    except (ValueError, UnicodeError, RecursionError): raise ReadRefused() from None
    need(type(v) is dict)
    pending=[(v,1)];nodes=0
    while pending:
        item,depth=pending.pop();nodes+=1;need(depth<=132 and nodes<=262144)
        if type(item) is dict:pending.extend((x,depth+1) for x in item.values())
        elif type(item) is list:pending.extend((x,depth+1) for x in item)
    need(not canonical or record(v, maximum) == raw); return v
def ref(v, maximum=MAX_REPORT):
    fields(v, {"sha256", "size_bytes"}); need(digest(v["sha256"]) and integer(v["size_bytes"], 1, maximum))
def consumption(v):
    fields(v, {"command_id", "request_hash", "sequence", "head"})
    need(identifier(v["command_id"]) and digest(v["request_hash"]) and integer(v["sequence"], 1) and digest(v["head"]))
def absolute(v):
    need(type(v) is str and v.startswith("/") and len(v) <= 4096 and len(v.split("/")) <= 32
         and all(p not in ("", ".", "..") for p in v.split("/")[1:]) and not any(c in v for c in "\0\r\n")); return v
def stamp(m): return {k: stat.S_IMODE(m.st_mode) if k == "mode" else getattr(m, "st_" + k) for k in STAMP}
def pin(v, maximum=128*1024**2):
    fields(v, {*STAMP, "path", "sha256"}); absolute(v["path"])
    need(all(integer(v[k]) for k in STAMP) and digest(v["sha256"]) and v["uid"] == v["gid"] == 0
         and v["nlink"] == 1 and 0 < v["size"] <= maximum and v["mode"] in (0o400, 0o444, 0o555, 0o644, 0o755))
def directory_pin(v, gid=0, mode=0o700):
    fields(v, {"dev", "ino", "uid", "gid", "mode"})
    need(all(integer(n) for n in v.values()) and v["ino"] > 0 and (v["uid"], v["gid"], v["mode"]) == (0, gid, mode))
def target(v):
    fields(v, {"account_id", "region", "repository", "manifest_digest", "config_digest", "expected_media_type"})
    need((v["account_id"], v["region"], v["repository"]) == ("005535963664", "us-east-2", REPOSITORY)
         and all(type(v[k]) is str and v[k].startswith("sha256:") and digest(v[k][7:]) for k in ("manifest_digest", "config_digest"))
         and v["expected_media_type"] in MEDIA)


def validate_definition(v):
    fields(v, {"schema_version", "profile", "kind", "generation", "native_owner_source_sha256", "execution_id", "attempt_id", "worker_id",
        "request_sha256", "enrollment_id", "start_consumption", "start_origin", "original_observation_id", "original_receipt",
        "original_operation_id", "original_selection_sha256", "preparation_sha256", "target", "actor_release_sha256", "credential_selection", "bounds"})
    need(type(v["schema_version"]) is int and v["schema_version"] == 1 and v["profile"] == "registry_read_operation_v1"
         and v["kind"] in ("collect_originals", "read_image"))
    for k in ("generation", "execution_id", "attempt_id", "worker_id", "original_observation_id"): need(identifier(v[k]))
    for k in ("native_owner_source_sha256", "request_sha256", "enrollment_id", "original_operation_id", "original_selection_sha256", "preparation_sha256", "actor_release_sha256"): need(digest(v[k]))
    consumption(v["start_consumption"]); ref(v["start_origin"]); ref(v["original_receipt"]); target(v["target"])
    b = v["bounds"]; fields(b, {"maximum_response_bytes", "timeout_seconds", "maximum_manifest_bytes"})
    need(integer(b["maximum_response_bytes"], 4096, MAX_REPORT) and integer(b["timeout_seconds"], 1, 120)
         and integer(b["maximum_manifest_bytes"], 0, MAX_MANIFEST))
    c = v["credential_selection"]
    if c is not None:
        fields(c, {"role", "principal_sha256", "enrollment_sha256", "holder_sha256", "expiry_unix_seconds"})
        need(c["role"] == ("registry-pull-password-v1" if v["kind"] == "read_image" else "registry-original-scan-only-v1")
             and all(digest(c[k]) for k in ("principal_sha256", "enrollment_sha256", "holder_sha256")) and integer(c["expiry_unix_seconds"], 1))
    if v["kind"] == "read_image":
        need(c is not None and b["maximum_manifest_bytes"] > 0
             and ((b["maximum_manifest_bytes"] + 2)//3)*4 + 65536 <= b["maximum_response_bytes"])
    else: need(b["maximum_manifest_bytes"] == 0)
    return sha(record(v, MAX_REQUEST))


def validate_owner(v):
    fields(v, {"unit_name", "pid", "start_ticks", "uid", "gid", "executable", "argv", "cgroup", "namespaces", "unit_files"})
    pin(v["executable"]); need(v["unit_name"] == OWNER_UNIT and integer(v["pid"], 1, 2**31-1) and integer(v["start_ticks"], 1)
        and v["uid"] == v["gid"] == 11001 and v["cgroup"] == "0::/system.slice/" + OWNER_UNIT + "\n")
    need(type(v["argv"]) is list and 2 <= len(v["argv"]) <= 32 and v["argv"][0] == v["executable"]["path"]
         and v["argv"][1] == "serve-administrative-registry-v1"
         and all(type(x) is str and 0 < len(x) <= 8192 and "\0" not in x for x in v["argv"]))
    fields(v["namespaces"], {"mnt", "net", "pid", "user"})
    need(all(type(x) is str and re.fullmatch(k + r":\[[0-9]+\]", x) for k, x in v["namespaces"].items()))
    need(type(v["unit_files"]) is list and 1 <= len(v["unit_files"]) <= 10)
    seen = set(); fragment = "/etc/systemd/system/" + OWNER_UNIT
    for n, p in enumerate(v["unit_files"]):
        pin(p, 1024**2); need(p["path"] not in seen and (p["path"] == fragment if n == 0 else
            str(Path(p["path"]).parent) == fragment + ".d" and p["path"].endswith(".conf"))); seen.add(p["path"])


def validate_selection(p):
    fields(p, {"schema_version", "profile", "read_id", "definition", "boot_id", "source", "interpreter", "ca_bundle", "owner", "credential", "original", "directories", "window"})
    need(type(p["schema_version"]) is int and p["schema_version"] == 1 and p["profile"] in (PROFILE,SELECTION_PROFILE)
         and p["read_id"] == validate_definition(p["definition"]) and type(p["boot_id"]) is str
         and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", p["boot_id"]))
    d = p["definition"]; pin(p["source"], 128*1024); pin(p["interpreter"])
    need(p["source"]["mode"] == 0o444 and p["source"]["path"] == SOURCE_PREFIX + p["source"]["sha256"] + "/" + LEAF)
    validate_owner(p["owner"])
    o = p["original"]; fields(o, {"selection", "directory"}); pin(o["selection"], 1024**2); directory_pin(o["directory"])
    need(o["selection"]["sha256"] == d["original_selection_sha256"] and o["selection"]["mode"] == 0o444)
    fields(p["directories"], {"operation", "socket"} if p["profile"]==PROFILE else {"operation", "socket", "launch_parent"})
    directory_pin(p["directories"]["operation"]); directory_pin(p["directories"]["socket"], 11001, 0o710)
    if p["profile"]==SELECTION_PROFILE:directory_pin(p["directories"]["launch_parent"],11001,0o710)
    fields(p["window"], {"not_before_unix_seconds", "read_before_unix_seconds", "preparation_seconds"})
    w = p["window"]; need(integer(w["not_before_unix_seconds"], 1) and integer(w["read_before_unix_seconds"], w["not_before_unix_seconds"] + 1)
        and integer(w["preparation_seconds"], 1, 120))
    if d["kind"] == "read_image": pin(p["ca_bundle"], 1024**2); need(p["ca_bundle"]["mode"] == 0o444)
    else: need(p["ca_bundle"] is None)
    c = p["credential"]; selected = d["credential_selection"]
    if selected is None: need(c is None)
    else:
        fields(c, {"file", "selected"}); pin(c["file"], 32768)
        s = c["selected"]; fields(s, {"principal_sha256", "credential_enrollment_sha256", "registry_domain", "expires_unix_seconds", "credential_sha256"})
        need(c["file"]["mode"] == 0o400 and c["file"]["path"].startswith(PRIVATE + "/") and c["file"]["sha256"] == selected["holder_sha256"]
             and s["principal_sha256"] == selected["principal_sha256"] and s["credential_enrollment_sha256"] == selected["enrollment_sha256"]
             and s["expires_unix_seconds"] == selected["expiry_unix_seconds"] and s["registry_domain"] == HOST and digest(s["credential_sha256"]))
        if d["kind"] == "read_image": need(w["read_before_unix_seconds"] + d["bounds"]["timeout_seconds"] < s["expires_unix_seconds"])
    return p


def bounded_read(fd, maximum, end):
    out = bytearray()
    while len(out) <= maximum:
        need(time.monotonic() < end); block = os.read(fd, min(65536, maximum + 1 - len(out)))
        if not block: break
        out.extend(block)
    need(len(out) <= maximum); return bytes(out)


class Held:
    """Fixed protected ancestry; metadata-only uses O_PATH and never reads."""
    def __init__(self, path, expected=None, *, directory=False, metadata_only=False, maximum=MAX_REPORT, end=None):
        absolute(path); self.path, self.fds, self.edges, self.raw = path, [], [], None
        self.directory, self.expected, self.end = directory, expected, time.monotonic()+120 if end is None else end
        try:
            parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC); self.fds.append(parent)
            for name in path.split("/")[1:-1]:
                old = parent; parent = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                self.fds.append(parent); self.edges.append((old, name, parent)); m = os.fstat(parent)
                need(m.st_uid == 0 and not stat.S_IMODE(m.st_mode) & 0o022)
            self.parent, self.leaf = parent, path.split("/")[-1]
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            if directory: flags |= os.O_DIRECTORY
            if metadata_only: flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            self.fd = os.open(self.leaf, flags, dir_fd=parent); self.fds.append(self.fd); m = os.fstat(self.fd); self.before = stamp(m)
            if directory:
                need(stat.S_ISDIR(m.st_mode) and expected is not None); self.check()
            else:
                need(stat.S_ISREG(m.st_mode) and m.st_uid == m.st_gid == 0 and m.st_nlink == 1 and 0 < m.st_size <= maximum)
                if expected is not None: pin(expected, maximum); need(expected["path"] == path and self.before == {k: expected[k] for k in STAMP})
                if not metadata_only:
                    self.raw = bounded_read(self.fd, maximum, self.end); need(len(self.raw) == m.st_size)
                    if expected is not None: need(sha(self.raw) == expected["sha256"])
                self.check()
        except BaseException: self.close(); raise
    def check(self):
        need(time.monotonic() < self.end)
        for parent, name, child in self.edges:
            a, b = os.fstat(child), os.stat(name, dir_fd=parent, follow_symlinks=False)
            need(stat.S_ISDIR(b.st_mode) and (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) and a.st_uid == b.st_uid == 0
                 and not stat.S_IMODE(a.st_mode) & 0o022 and not stat.S_IMODE(b.st_mode) & 0o022)
        a, b = os.fstat(self.fd), os.stat(self.leaf, dir_fd=self.parent, follow_symlinks=False)
        if self.directory:
            need(stat.S_ISDIR(b.st_mode) and all((stat.S_IMODE(x.st_mode) if k == "mode" else getattr(x, "st_"+k)) == v
                for x in (a, b) for k, v in self.expected.items()))
        else: need(stamp(a) == self.before == stamp(b))
    def rehash(self):
        self.check(); h = hashlib.sha256(); offset = 0
        while offset < self.before["size"]:
            need(time.monotonic() < self.end); part = os.pread(self.fd, min(65536, self.before["size"]-offset), offset); need(part)
            h.update(part); offset += len(part)
        need(self.expected is not None and h.hexdigest() == self.expected["sha256"]); self.check()
    def close(self):
        while self.fds: os.close(self.fds.pop())


def kernel(path, maximum=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try: return bounded_read(fd, maximum, time.monotonic()+2)
    finally: os.close(fd)
class Lifetime:
    def __init__(self, pid):
        self.pid, self.fd = pid, os.pidfd_open(pid, 0)
        try: self.check()
        except BaseException: os.close(self.fd); raise
    def check(self):
        p = select.poll(); p.register(self.fd, select.POLLIN | select.POLLHUP | select.POLLERR); need(not p.poll(0))
        need([x[4:].strip() for x in kernel("/proc/self/fdinfo/"+str(self.fd), 4096).splitlines() if x.startswith(b"Pid:")] == [str(self.pid).encode()])
    def close(self): os.close(self.fd)
def process(p):
    root = "/proc/" + str(p["pid"]); before = kernel(root+"/stat").rsplit(b")",1)[1].split()[19]
    need(before == str(p["start_ticks"]).encode() and kernel(root+"/cmdline") == b"\0".join(x.encode() for x in p["argv"])+b"\0"
        and kernel(root+"/cgroup").decode() == p["cgroup"] and os.readlink(root+"/exe") == p["executable"]["path"]
        and stamp(os.stat(root+"/exe")) == {k:p["executable"][k] for k in STAMP})
    props = dict(x.split(b":",1) for x in kernel(root+"/status").splitlines() if b":" in x)
    need(props[b"Uid"].split() == props[b"Gid"].split() == [b"11001"]*4 and props[b"Groups"].split() in ([], [b"11001"])
        and props[b"NoNewPrivs"].strip() == b"1" and all(int(props[k],16) == 0 for k in (b"CapInh",b"CapPrm",b"CapEff",b"CapBnd",b"CapAmb"))
        and {k:os.readlink(root+"/ns/"+k) for k in ("mnt","pid","net","user")} == p["namespaces"]
        and kernel(root+"/stat").rsplit(b")",1)[1].split()[19] == before)


def cold_descriptor(fd, expected):
    m=os.fstat(fd)
    need(stat.S_ISREG(m.st_mode) and stamp(m)=={k:expected[k] for k in STAMP} and m.st_uid==m.st_gid==0
        and stat.S_IMODE(m.st_mode)==0o400 and m.st_nlink==1 and 0<m.st_size<=32768
        and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)


def write_original(directory, name, raw):
    need(name in OWN_FILES and type(raw) is bytes and 0 < len(raw) <= MAX_REPORT)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400, dir_fd=directory.fd)
    try:
        m = os.fstat(fd); need(stat.S_ISREG(m.st_mode) and m.st_uid == m.st_gid == 0 and m.st_nlink == 1 and stat.S_IMODE(m.st_mode) == 0o400)
        view = memoryview(raw)
        while view:
            n = os.write(fd, view); need(n > 0); view = view[n:]
        os.fsync(fd)
    finally: os.close(fd)
    os.fsync(directory.fd)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory.fd)
    try:
        after = os.fstat(fd); need((m.st_dev,m.st_ino) == (after.st_dev,after.st_ino) and after.st_size == len(raw)
            and bounded_read(fd, len(raw), time.monotonic()+2) == raw and stamp(after) == stamp(os.fstat(fd))
            == stamp(os.stat(name,dir_fd=directory.fd,follow_symlinks=False)))
    finally: os.close(fd)
    return {"sha256":sha(raw),"size_bytes":len(raw)}


def receive(sock, end):
    raw, wanted = bytearray(), 4
    while len(raw) < wanted:
        need(time.monotonic() < end); sock.settimeout(max(.001,end-time.monotonic()))
        part, ancillary, flags, _ = sock.recvmsg(wanted-len(raw), socket.CMSG_SPACE(16*4))
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                for i in range(0,len(data)-len(data)%4,4): os.close(struct.unpack("i",data[i:i+4])[0])
        need(part and not ancillary and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)); raw.extend(part)
        if len(raw) == 4 and wanted == 4:
            n = struct.unpack("!I",raw)[0]; need(0 < n <= MAX_REQUEST); wanted = n+4
    try: extra = sock.recv(1,socket.MSG_PEEK | socket.MSG_DONTWAIT)
    except (BlockingIOError, socket.timeout): extra = b""
    need(not extra); return decode(bytes(raw[4:]))
def send(sock, value, end, maximum):
    raw = record(value, maximum); need(len(raw)+4 <= maximum); view = memoryview(struct.pack("!I",len(raw))+raw)
    while view:
        need(time.monotonic() < end); sock.settimeout(max(.001,end-time.monotonic())); n = sock.send(view); need(n > 0); view=view[n:]
def raw_object(raw): return {"base64":base64.b64encode(raw).decode(),"sha256":sha(raw),"size_bytes":len(raw)}
def original_bytes(v, maximum=MAX_REPORT):
    fields(v, {"base64","sha256","size_bytes"}); need(digest(v["sha256"]) and integer(v["size_bytes"],0,maximum) and type(v["base64"]) is str)
    try: raw=base64.b64decode(v["base64"],validate=True)
    except (ValueError,TypeError): raise ReadRefused() from None
    need(len(raw)==v["size_bytes"] and sha(raw)==v["sha256"] and base64.b64encode(raw).decode()==v["base64"]); return raw
def no_secret(raws, secrets): return not any(secret and secret in raw for secret in secrets for raw in raws)


@contextmanager
def phase_deadline(end):
    """Selected effect bound covers DNS/TLS, scan, marker and retention stalls."""
    need(time.monotonic()<end)
    old_handler=signal.getsignal(signal.SIGALRM);old_timer=signal.getitimer(signal.ITIMER_REAL);began=time.monotonic()
    def expired(_signum,_frame):raise ReadRefused()
    signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,max(.001,end-began),.1)
    try:yield
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old_handler)
        if old_timer[0]>0:signal.setitimer(signal.ITIMER_REAL,max(.001,old_timer[0]-(time.monotonic()-began)),old_timer[1])


def parse_http(raw, selected, maximum):
    need(type(raw) is bytes and len(raw) <= MAX_HEADERS+maximum+4 and b"\r\n\r\n" in raw)
    header, body = raw.split(b"\r\n\r\n",1); need(len(header)+4 <= MAX_HEADERS and len(body) <= maximum)
    lines=header.split(b"\r\n"); need(len(lines)<=65 and all(0<len(x)<=4096 for x in lines))
    need(re.fullmatch(rb"HTTP/1\.[01] 200(?: [\x20-\x7e]*)?",lines[0]) is not None)
    pairs=[]; headers={}
    for line in lines[1:]:
        need(not line.startswith((b" ",b"\t")) and b":" in line); key,value=line.split(b":",1)
        need(re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+",key) is not None and all(32<=x<=126 or x==9 for x in value))
        name=key.decode("ascii").lower(); value=value.strip(b" \t").decode("ascii"); pairs.append([name,value]); headers.setdefault(name,[]).append(value)
    need("transfer-encoding" not in headers and headers.get("content-encoding",["identity"])==["identity"]
        and len(headers.get("content-length",[]))==1 and re.fullmatch("0|[1-9][0-9]{0,9}",headers["content-length"][0]) is not None
        and int(headers["content-length"][0])==len(body) and headers.get("content-type")==[selected["expected_media_type"]]
        and headers.get("docker-content-digest")==[selected["manifest_digest"]] and sha(body)==selected["manifest_digest"][7:])
    manifest=decode(body,MAX_MANIFEST,False)
    need(type(manifest.get("schemaVersion")) is int and manifest["schemaVersion"]==2 and manifest.get("mediaType")==selected["expected_media_type"])
    config=manifest.get("config");need(type(config) is dict and config.get("digest")==selected["config_digest"] and integer(config.get("size"),1,MAX_MANIFEST))
    layers=manifest.get("layers");need(type(layers) is list and 1<=len(layers)<=128)
    for layer in layers:
        need(type(layer) is dict and integer(layer.get("size"),1,1<<40) and type(layer.get("mediaType")) is str
            and type(layer.get("digest")) is str and layer["digest"].startswith("sha256:") and digest(layer["digest"][7:]))
    return {"status":200,"headers_representation":"parsed_header_pairs_not_tls_wire","headers":pairs,"manifest":raw_object(body)}


def read_http(actor):
    """One fixed DNS lookup/one address/one TLS connection/one GET, no retry."""
    actor.http_attempts=1; captured=bytearray(); plain=tls=None
    try:
        actor.check(); definition=actor.p["definition"]; end=actor.effect_end; need(time.time()+1<definition["credential_selection"]["expiry_unix_seconds"])
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=True;context.verify_mode=ssl.CERT_REQUIRED;context.keylog_filename=None
        context.minimum_version=ssl.TLSVersion.TLSv1_2;context.load_verify_locations(cadata=actor.ca.raw.decode("ascii"))
        addresses=socket.getaddrinfo(HOST,443,socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP);need(0<len(addresses)<=64)
        family,kind,protocol,_,address=addresses[0];need(family==socket.AF_INET and kind==socket.SOCK_STREAM and address[1]==443)
        plain=socket.socket(family,kind|socket.SOCK_CLOEXEC,protocol);plain.settimeout(max(.001,end-time.monotonic()));plain.connect(address)
        tls=context.wrap_socket(plain,server_hostname=HOST);plain=None;need(context.check_hostname and context.verify_mode==ssl.CERT_REQUIRED)
        auth=base64.b64encode(b"AWS:"+actor.password)
        request=(b"GET /v2/"+REPOSITORY.encode()+b"/manifests/"+definition["target"]["manifest_digest"].encode()+b" HTTP/1.1\r\nHost: "+HOST.encode()
            +b"\r\nAuthorization: Basic "+auth+b"\r\nAccept: "+definition["target"]["expected_media_type"].encode()+b"\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
        need(len(request)<=MAX_REQUEST);view=memoryview(request)
        actor.check();actor.check_marker()
        while view:
            need(time.monotonic()<end);tls.settimeout(max(.001,end-time.monotonic()));n=tls.send(view);need(n>0);view=view[n:]
        limit=MAX_HEADERS+definition["bounds"]["maximum_manifest_bytes"]+4
        while len(captured)<=limit:
            need(time.monotonic()<end);tls.settimeout(max(.001,end-time.monotonic()));part=tls.recv(min(65536,limit+1-len(captured)))
            if not part:break
            captured.extend(part)
        need(len(captured)<=limit); result=parse_http(bytes(captured),definition["target"],definition["bounds"]["maximum_manifest_bytes"])
        need(no_secret([bytes(captured),record(result)],actor.secrets));return result
    finally:
        if tls is not None:tls.close()
        if plain is not None:plain.close()
        if captured:actor.http_original=write_original(actor.operation,"HTTP_RESPONSE.bin",bytes(captured))


def worker_identity(v):
    fields(v,{"pid","start_ticks","worker_source_sha256","python_sha256","argv_sha256","uid","gid","boot_id","cgroup","namespaces"})
    need(integer(v["pid"],1) and integer(v["start_ticks"],1) and type(v["uid"]) is type(v["gid"]) is int and v["uid"]==v["gid"]==0
        and all(digest(v[k]) for k in ("worker_source_sha256","python_sha256","argv_sha256"))
        and type(v["boot_id"]) is str and type(v["cgroup"]) is str and len(v["cgroup"])<=4096)
    fields(v["namespaces"],{"mnt","pid","net","user"})
    need(all(type(x) is str and re.fullmatch(k+r":\[[0-9]+\]",x) for k,x in v["namespaces"].items()))


def validate_collected(raws, definition, secrets):
    """Post-admission validation only. Returns safe canonical values or refs."""
    need(set(raws)<=ORIGINALS and "WORKER_INTENT.json" in raws)
    values={name:decode(raw,MAX_REPORT) for name,raw in raws.items() if name!="PRIVATE_REPORT.json"}
    intent=values["WORKER_INTENT.json"];fields(intent,{"schema_version","profile","selection_sha256","worker","credential_role","financial_authority","automatic_retry"})
    need(type(intent["schema_version"]) is int and intent["schema_version"]==1 and intent["profile"]=="rust_registry_publication_worker_v1" and intent["selection_sha256"]==definition["original_selection_sha256"]
        and intent["credential_role"]=="administrative-ecr-password-v1" and intent["financial_authority"] is False and intent["automatic_retry"] is False)
    worker_identity(intent["worker"]);need(intent["worker"]["worker_source_sha256"]==V3_SHA)
    prepared=values.get("PREPARED.json"); accepted=values.get("ACCEPTED.json")
    if prepared is not None:
        fields(prepared,{"schema_version","profile","challenge","selection_sha256","context","target","worker","deadline_unix_seconds"})
        need(sha(raws["PREPARED.json"])==definition["preparation_sha256"] and type(prepared["schema_version"]) is int and prepared["schema_version"]==1 and prepared["profile"]=="prepared_registry_publication_v1"
            and digest(prepared["challenge"]) and prepared["selection_sha256"]==definition["original_selection_sha256"] and prepared["worker"]==intent["worker"]
            and integer(prepared["deadline_unix_seconds"],1))
        fields(prepared["context"],CONTEXT)
        for key,value in prepared["context"].items():need(digest(value) if key.endswith("sha256") else identifier(value))
        need(all(prepared["context"][k]==definition[k] for k in ("generation","execution_id","attempt_id","worker_id","request_sha256","enrollment_id")))
        t=prepared["target"];fields(t,{"source_image_id","manifest_digest","config_digest","destination","platform"})
        need(t["source_image_id"]==t["manifest_digest"]==definition["target"]["manifest_digest"] and t["config_digest"]==definition["target"]["config_digest"]
            and t["platform"]=="linux/amd64" and t["destination"]==HOST+"/"+REPOSITORY+":transfer-"+t["manifest_digest"][7:])
    if accepted is not None:
        fields(accepted,{"schema_version","kind","challenge","selection_sha256","preparation_sha256","context_sha256","consumption"})
        need(prepared is not None and type(accepted["schema_version"]) is int and accepted["schema_version"]==1 and accepted["kind"]=="release" and accepted["challenge"]==prepared["challenge"]
            and accepted["selection_sha256"]==definition["original_selection_sha256"] and accepted["preparation_sha256"]==definition["preparation_sha256"]
            and accepted["context_sha256"]==sha(record(prepared["context"])) and accepted["consumption"]==definition["start_consumption"])
    if "FAILURE.json" in values:
        f=values["FAILURE.json"];fields(f,{"schema_version","profile","phase","selection_sha256","worker","outcome","accepted_marker_attempted","accepted_release_acknowledged",
            "transfer_entered","publication_accepted","automatic_retry","financial_authority"})
        need(type(f["schema_version"]) is int and f["schema_version"]==1 and f["profile"]=="registry_worker_failure_v1" and f["selection_sha256"]==definition["original_selection_sha256"]
            and f["worker"]==intent["worker"] and f["phase"] in {"inspection","listen","peer","prepare","release","transport","report","send_result"}
            and f["outcome"] in {"unknown","refused_before_release"} and all(type(f[k]) is bool for k in ("accepted_marker_attempted","accepted_release_acknowledged","transfer_entered"))
            and f["publication_accepted"] is False and f["automatic_retry"] is False and f["financial_authority"] is False)
    result=[]
    for name,raw in sorted(raws.items()):
        item={"name":name,"original":{"sha256":sha(raw),"size_bytes":len(raw)},"value":None,"withheld":True}
        if name=="PRIVATE_REPORT.json":
            if secrets:
                report=decode(raw,MAX_REPORT);fields(report,{"schema_version","profile","selection_sha256","worker","preparation_sha256","accepted_release","challenge","target",
                    "transfer_entered","outcome","failure_code","projection","receipts","cleanup_complete","readback_required","publication_accepted","daemon_activity_stopped","automatic_retry","financial_authority"})
                need(accepted is not None and type(report["schema_version"]) is int and report["schema_version"]==1 and report["profile"]=="owned_root_registry_transfer_report_v1" and report["selection_sha256"]==definition["original_selection_sha256"]
                    and report["worker"]==intent["worker"] and report["preparation_sha256"]==definition["preparation_sha256"] and report["challenge"]==prepared["challenge"] and report["target"]==prepared["target"])
                r=report["accepted_release"];fields(r,{"sha256","size_bytes","dev","ino"});need((r["sha256"],r["size_bytes"])==(sha(raws["ACCEPTED.json"]),len(raws["ACCEPTED.json"])) and integer(r["dev"]) and integer(r["ino"],1))
                need(report["outcome"] in {"unknown","transfer_candidate"} and type(report["transfer_entered"]) is bool and type(report["cleanup_complete"]) is bool
                    and report["readback_required"] is True and all(report[k] is False for k in ("publication_accepted","daemon_activity_stopped","automatic_retry","financial_authority")))
                need(report["failure_code"] in (None,"transfer_refused_or_unknown"))
                projection=report["projection"]
                if projection is not None:
                    fields(projection,{"source_image_id","expected_manifest_digest","destination","platform","push_invocations","readback_required","publication_accepted","image_qualified","daemon_activity_stopped","inspection_contract"})
                    need(projection["source_image_id"]==projection["expected_manifest_digest"]==definition["target"]["manifest_digest"]
                        and projection["destination"]==prepared["target"]["destination"] and projection["platform"]=="linux/amd64"
                        and type(projection["push_invocations"]) is int and projection["push_invocations"]==1 and projection["readback_required"] is True
                        and all(projection[k] is False for k in ("publication_accepted","image_qualified","daemon_activity_stopped"))
                        and projection["inspection_contract"]=="cloud29-single-manifest-v2")
                need(type(report["receipts"]) is list and len(report["receipts"])<=5);decoded=[]
                for i,row in enumerate(report["receipts"]):
                    fields(row,{"stage","request","result"});need(row["stage"]==("version","source_inspect","tag","destination_inspect","push")[i]);decoded.append(original_bytes(row["request"]))
                    if row["result"] is not None:
                        r=row["result"];fields(r,{"returncode","failure","stdout","stderr"})
                        need((r["returncode"] is None or type(r["returncode"]) is int and -255<=r["returncode"]<=255)
                            and (r["failure"] is None or r["failure"] in {"timeout","output_limit","process_error","cleanup_error"}))
                        decoded.extend(original_bytes(r[k]) for k in ("stdout","stderr"))
                if no_secret([raw,*decoded],secrets):item.update(value=report,withheld=False)
        else:
            # Closed public metadata originals; never forward an arbitrary key.
            if no_secret([raw],secrets):item.update(value=values[name],withheld=False)
        result.append(item)
    return result


def held_original(item):
    item.check();need(item.raw is not None)
    return {"path":item.path,"size_bytes":len(item.raw),"sha256":sha(item.raw),"physical":item.before}


def publish_original(parent,read_id,raw,end):
    """Only the fixed single LAUNCH leaf; no overwrite/repair/rollback path."""
    need(digest(read_id) and type(raw) is bytes and 0<len(raw)<=32768 and time.monotonic()<end)
    m=os.fstat(parent);need(stat.S_ISDIR(m.st_mode) and (m.st_uid,m.st_gid,stat.S_IMODE(m.st_mode))==(0,11001,0o710))
    os.mkdir(read_id,0o700,dir_fd=parent)
    directory=os.open(read_id,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    try:
        os.fchown(directory,0,11001);os.fchmod(directory,0o710);os.fsync(directory);os.fsync(parent)
        before=os.fstat(directory);need(before.st_uid==0 and before.st_gid==11001 and stat.S_IMODE(before.st_mode)==0o710 and not os.listdir(directory))
        fd=os.open("LAUNCH.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400,dir_fd=directory)
        try:
            initial=os.fstat(fd);need(stat.S_ISREG(initial.st_mode) and initial.st_uid==initial.st_gid==0 and initial.st_nlink==1 and stat.S_IMODE(initial.st_mode)==0o400)
            view=memoryview(raw)
            while view:
                need(time.monotonic()<end);n=os.write(fd,view);need(n>0);view=view[n:]
            os.fsync(fd);os.fchown(fd,0,11001);os.fchmod(fd,0o440);os.fsync(fd);final=stamp(os.fstat(fd))
        finally:os.close(fd)
        os.fsync(directory);os.fsync(parent)
        fd=os.open("LAUNCH.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
        try:
            actual=os.fstat(fd);need(stat.S_ISREG(actual.st_mode) and (actual.st_uid,actual.st_gid,stat.S_IMODE(actual.st_mode),actual.st_nlink)==(0,11001,0o440,1)
                and stamp(actual)==final and bounded_read(fd,32768,end)==raw and stamp(os.fstat(fd))==final
                ==stamp(os.stat("LAUNCH.json",dir_fd=directory,follow_symlinks=False)))
        finally:os.close(fd)
        named=os.stat(read_id,dir_fd=parent,follow_symlinks=False);after=os.fstat(directory)
        need(stat.S_ISDIR(named.st_mode) and (before.st_dev,before.st_ino,before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode))
            ==(after.st_dev,after.st_ino,after.st_uid,after.st_gid,stat.S_IMODE(after.st_mode))
            ==(named.st_dev,named.st_ino,named.st_uid,named.st_gid,stat.S_IMODE(named.st_mode)) and set(os.listdir(directory))=={"LAUNCH.json"})
        need(time.monotonic()<end);return {"sha256":sha(raw),"size_bytes":len(raw),"physical":final}
    finally:os.close(directory)


class RootReadActor:
    def __init__(self): raise ReadRefused()
    def check(self):
        need(os.getpid()==self.pid and time.monotonic()<self.end and kernel("/proc/sys/kernel/random/boot_id",64).decode().strip()==self.p["boot_id"])
        for item in self.held:item.check()
        self.source.rehash();self.owner_life.check();process(self.p["owner"])
        need(stamp(os.stat("/proc/self/exe"))=={k:self.p["interpreter"][k] for k in STAMP}
            and kernel("/proc/self/cmdline")==self.cmdline and time.time()>=self.last_wall)
        need(int(kernel("/proc/self/stat").rsplit(b")",1)[1].split()[19])==self.identity["start_ticks"]
            and kernel("/proc/self/cgroup").decode()==self.identity["cgroup"]
            and {k:os.readlink("/proc/self/ns/"+k) for k in ("mnt","pid","net","user")}==self.identity["namespaces"])
        self.last_wall=time.time()
        if self.credential_fd is not None:
            need(stamp(os.fstat(self.credential_fd))=={k:self.p["credential"]["file"][k] for k in STAMP}
                and fcntl.fcntl(self.credential_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY)
        if self.connection is not None:self.peer_check(self.connection)
    def peer_check(self,connection):
        need(struct.unpack("3i",connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))==(self.p["owner"]["pid"],11001,11001))
        self.owner_life.check();process(self.p["owner"])
    def listener_original(self,listener,path_fd):
        named=os.lstat(self.socket_path);held=os.fstat(path_fd);live=os.fstat(listener.fileno())
        need(stat.S_ISSOCK(named.st_mode) and stamp(named)==stamp(held)==self.socket_stamp
            and (named.st_uid,named.st_gid,stat.S_IMODE(named.st_mode))==(0,11001,0o660)
            and stat.S_ISSOCK(live.st_mode) and listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==1
            and os.readlink("/proc/self/fd/"+str(listener.fileno()))=="socket:["+str(live.st_ino)+"]")
        rows=[line.split() for line in kernel("/proc/net/unix",1024**2).splitlines()[1:]]
        matches=[row for row in rows if len(row)==8 and row[7]==self.socket_path.encode()]
        need(len(matches)==1 and matches[0][3:6]==[b"00010000",b"0001",b"01"] and matches[0][6]==str(live.st_ino).encode())
        return {"path":self.socket_path,"physical":self.socket_stamp,"kernel_inode":live.st_ino}
    def producer_process(self):
        cmdline=kernel("/proc/self/cmdline");need(cmdline==self.cmdline and cmdline.endswith(b"\0"))
        return {"argv":[x.decode("utf-8") for x in cmdline[:-1].split(b"\0")],"argv_sha256":sha(cmdline),
            "executable":os.readlink("/proc/self/exe"),"executable_physical":stamp(os.stat("/proc/self/exe"))}
    def publish_launch(self,listener):
        need(not self.launch_attempted);self.launch_attempted=True
        write_original(self.operation,"READ_LAUNCH_INTENT.json",record({"schema_version":1,"profile":"registry_read_launch_publication_intent_v1",
            "read_id":self.p["read_id"],"selection_sha256":self.selection_sha,"source_sha256":self.p["source"]["sha256"],"pid":self.pid,
            "path":LAUNCH_PARENT+"/"+self.p["read_id"]+"/LAUNCH.json","automatic_retry":False}))
        self.check();need(self.p["profile"]==SELECTION_PROFILE and self.connection is None and not self.used and time.monotonic()<self.preparation_end)
        self.launch_parent.check()
        path_fd=os.open(self.socket_path,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            observed=self.listener_original(listener,path_fd);producer=self.producer_process()
            intent=Held(self.operation.path+"/READ_INTENT.json",maximum=MAX_REQUEST,end=self.end);self.held.append(intent)
            expected={"schema_version":1,"profile":PROFILE,"read_id":self.p["read_id"],"selection_sha256":self.selection_sha,
                "actor":self.identity,"credential_body_exported":False,"financial_authority":False,"automatic_retry":False}
            need(intent.before["mode"]==0o400 and intent.raw==record(expected,MAX_REQUEST))
            credential=None
            if self.credential_fd is not None:
                cold_descriptor(self.credential_fd,self.p["credential"]["file"])
                credential={"fd":3,"role":self.p["definition"]["credential_selection"]["role"],"readonly":True,
                    "metadata":stamp(os.fstat(self.credential_fd)),"holder_sha256":self.p["credential"]["file"]["sha256"]}
            selected=held_original(self.selected)
            selected["inputs"]={"original_selection":held_original(self.original_selection),"ca_bundle":None if self.p["ca_bundle"] is None else held_original(self.ca)}
            value={"schema_version":1,"profile":LAUNCH_PROFILE,"read_id":self.p["read_id"],"definition_sha256":self.p["read_id"],
                "selection":selected,"source":held_original(self.source),"interpreter":held_original(self.interpreter),"actor":self.identity,
                "process":producer,"owner":self.p["owner"],"socket":observed,
                "directories":dict(self.p["directories"],original=self.p["original"]["directory"]),"credential_descriptor":credential,
                "intent":{"original":raw_object(intent.raw),"physical":intent.before},
                "observation":{"boot_id":self.p["boot_id"],"monotonic_ns":time.monotonic_ns(),"unix_seconds":int(time.time()),
                    "clock_ticks_per_second":os.sysconf("SC_CLK_TCK"),"preparation_deadline_monotonic_ns":self.preparation_deadline_ns,
                    "read_before_unix_seconds":self.p["window"]["read_before_unix_seconds"]},
                "trust_basis":"exclusive_administrator_and_held_standalone_root_read_actor_v1","scope":"read_launch_custody_only_no_financial_authority"}
            raw=record(value,32768);need(no_secret([raw],self.secrets));self.check();self.launch_parent.check()
            receipt=publish_original(self.launch_parent.fd,self.p["read_id"],raw,self.preparation_end)
            self.check();self.launch_parent.check();need(self.producer_process()==producer and self.listener_original(listener,path_fd)==observed)
            write_original(self.operation,"READ_LAUNCH_PUBLISHED.json",record({"schema_version":1,"profile":"registry_read_launch_publication_retained_v1",
                "read_id":self.p["read_id"],"launch_original":receipt,"automatic_retry":False}))
            need(time.monotonic()<self.preparation_end);self.launch_published=True
        finally:os.close(path_fd)
    def prepare(self,request):
        self.check();need(not self.used and self.prepared is None and time.monotonic()<self.preparation_end)
        need(len(record({"actor":self.identity,"source":self.p["source"],"target":self.p["definition"]["target"]}))+4096<=self.response_limit)
        fields(request,{"schema_version","profile","kind","challenge","selection_sha256","read_id","definition"})
        need(validate_definition(request["definition"])==self.p["read_id"])
        need(type(request["schema_version"]) is int and request=={"schema_version":1,"profile":PROFILE,"kind":"prepare","challenge":self.challenge,"selection_sha256":self.selection_sha,
            "read_id":self.p["read_id"],"definition":self.p["definition"]})
        # Exact membership and metadata only. No original body is opened here.
        need(set(os.listdir(self.original.fd))<=ORIGINALS)
        for name in os.listdir(self.original.fd):
            m=os.stat(name,dir_fd=self.original.fd,follow_symlinks=False)
            need(stat.S_ISREG(m.st_mode) and (m.st_uid,m.st_gid,stat.S_IMODE(m.st_mode),m.st_nlink)==(0,0,0o400,1) and 0<m.st_size<=MAX_REPORT)
        value={"schema_version":1,"profile":"prepared_registry_read_v1","challenge":self.challenge,"selection_sha256":self.selection_sha,
            "read_id":self.p["read_id"],"definition_sha256":self.p["read_id"],"target":self.p["definition"]["target"],"bounds":self.p["definition"]["bounds"],
            "actor":self.identity,"deadline_unix_seconds":self.p["window"]["read_before_unix_seconds"]}
        self.prepared=record(value,MAX_REQUEST);self.preparation_sha=sha(self.prepared);write_original(self.operation,"READ_PREPARED.json",self.prepared)
        return dict(value,kind="prepared",preparation_sha256=self.preparation_sha)
    def check_marker(self):
        need(self.used and self.accepted is not None)
        fd=os.open("READ_ACCEPTED.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.operation.fd)
        try:
            m=os.fstat(fd);need(stamp(m)==self.marker_stamp and bounded_read(fd,MAX_REQUEST,self.end)==self.accepted)
        finally:os.close(fd)
    def collect(self):
        self.check();self.check_marker();need(set(os.listdir(self.original.fd))<=ORIGINALS)
        raws={};holders=[]
        try:
            for name in sorted(os.listdir(self.original.fd)):
                item=Held(self.original.path+"/"+name,maximum=MAX_REPORT,end=self.effect_end);holders.append(item)
                need(item.before["mode"]==0o400);raws[name]=item.raw
            total=sum(len(x) for x in raws.values());need(total<=MAX_REPORT+4*MAX_REQUEST)
            values=validate_collected(raws,self.p["definition"],self.secrets)
            if "ACCEPTED.json" in raws and "PRIVATE_REPORT.json" in raws:
                r=decode(raws["PRIVATE_REPORT.json"],MAX_REPORT).get("accepted_release")
                if r is not None:
                    a=next(x for x in holders if x.leaf=="ACCEPTED.json");need((r.get("dev"),r.get("ino"))==(a.before["dev"],a.before["ino"]))
            for item in holders:item.check()
            self.original.check();self.check();return {"kind":"collect_originals","originals":values,"missing":sorted(ORIGINALS-set(raws)),"http_requests":0}
        finally:
            while holders:holders.pop().close()
    def read(self,request):
        self.check();need(not self.used and self.prepared is not None and time.monotonic()<self.preparation_end and time.time()<self.p["window"]["read_before_unix_seconds"])
        fields(request,{"schema_version","profile","kind","challenge","selection_sha256","preparation_sha256","definition_sha256","read_id","admission"})
        need(type(request["schema_version"]) is int and all(request[k]==v for k,v in {"schema_version":1,"profile":PROFILE,"kind":"read","challenge":self.challenge,"selection_sha256":self.selection_sha,
            "preparation_sha256":self.preparation_sha,"definition_sha256":self.p["read_id"],"read_id":self.p["read_id"]}.items()))
        consumption(request["admission"])
        self.effect_end=min(self.end,time.monotonic()+self.p["definition"]["bounds"]["timeout_seconds"])
        with phase_deadline(self.effect_end):return self.accept_once(request)
    def accept_once(self,request):
        need(not self.used)
        # Untrusted receipt comparison bytes arrive only over the source-qualified
        # peer's actual owned channel. Native must mint them from its fresh permit.
        self.used=True;self.accepted=record(request,MAX_REQUEST)
        accepted_ref=write_original(self.operation,"READ_ACCEPTED.json",self.accepted)
        self.marker_stamp=stamp(os.stat("READ_ACCEPTED.json",dir_fd=self.operation.fd,follow_symlinks=False))
        result=None;failure=None
        try:
            self.check_marker()
            result=self.collect() if self.p["definition"]["kind"]=="collect_originals" else read_http(self)
        except BaseException:failure="read_refused_or_unknown"
        need(time.monotonic()<self.effect_end);self.check();self.check_marker()
        outcome="digest_manifest_available" if failure is None and self.p["definition"]["kind"]=="read_image" else "unknown"
        value={"schema_version":1,"profile":"owned_registry_read_report_v1","read_id":self.p["read_id"],"kind":self.p["definition"]["kind"],
            "selection_sha256":self.selection_sha,"definition_sha256":self.p["read_id"],"preparation_sha256":self.preparation_sha,"admission":request["admission"],
            "actor":self.identity,"source":self.p["source"],"accepted":accepted_ref,"original_operation_id":self.p["definition"]["original_operation_id"],
            "original_selection_sha256":self.p["definition"]["original_selection_sha256"],"original_preparation_sha256":self.p["definition"]["preparation_sha256"],
            "target":self.p["definition"]["target"],"outcome":outcome,"result":result,"failure_code":failure,"http_request_attempts":self.http_attempts,
            "http_original":self.http_original,"cleanup_scope":"owned_connection_only_no_remote_cancellation","publication_tag_verified":False,
            "blob_availability_verified":False,"runtime_verified":False,"financial_authority":False,"automatic_retry":False}
        try:wire=record(value,self.response_limit-4);need(no_secret([wire],self.secrets))
        except BaseException:
            value.update(outcome="unknown",result=None,failure_code="response_withheld_or_over_bound");wire=record(value,self.response_limit-4)
        write_original(self.operation,"READ_PRIVATE_REPORT.json",wire);need(time.monotonic()<self.effect_end);return value
    def deliver_final(self,final):
        # Delivery is part of the original selected read bound, not a new tail.
        # A retained private report remains unchanged if final delivery is lost.
        with phase_deadline(self.effect_end):
            send(self.connection,final,self.effect_end,self.response_limit)
            need(time.monotonic()<self.effect_end);self.connection.shutdown(socket.SHUT_WR)
    def serve_once(self):
        listener=None
        try:
            self.check();listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM|socket.SOCK_CLOEXEC)
            listener.bind(self.socket_path);os.chown(self.socket_path,0,11001);os.chmod(self.socket_path,0o660);self.socket_stamp=stamp(os.lstat(self.socket_path))
            listener.listen(1)
            with phase_deadline(self.preparation_end):self.publish_launch(listener)
            need(self.launch_published);listener.settimeout(max(.001,self.preparation_end-time.monotonic()));self.connection,_=listener.accept();listener.close();listener=None
            self.peer_check(self.connection)
            send(self.connection,{"schema_version":1,"profile":PROFILE,"kind":"hello","challenge":self.challenge,"selection_sha256":self.selection_sha,
                "read_id":self.p["read_id"],"actor":self.identity},self.preparation_end,MAX_REQUEST)
            send(self.connection,self.prepare(receive(self.connection,self.preparation_end)),self.preparation_end,MAX_REQUEST)
            final=self.read(receive(self.connection,self.preparation_end));self.deliver_final(final)
        except BaseException:
            try:write_original(self.operation,"READ_FAILURE.json",record({"schema_version":1,"profile":"registry_read_failure_v1","read_id":self.p["read_id"],
                "accepted_marker_attempted":self.used,"outcome":"unknown","http_request_attempts":self.http_attempts,"automatic_retry":False}))
            except BaseException:pass
            raise
        finally:
            if listener is not None:listener.close()
            self.close()
    def close(self):
        if self.connection is not None:self.connection.close();self.connection=None
        if self.socket_stamp is not None:
            need(stamp(os.lstat(self.socket_path))==self.socket_stamp);os.unlink(self.socket_path);os.fsync(self.channel.fd);self.socket_stamp=None
        if self.owner_life is not None:self.owner_life.close();self.owner_life=None
        while self.held:self.held.pop().close()
        if self.credential_fd is not None:os.close(self.credential_fd);self.credential_fd=None


def inspect_selected():
    global USED
    need(not USED);USED=True;started_ns=time.monotonic_ns();started=started_ns/1000000000
    need(sys.platform=="linux" and os.getresuid()==os.getresgid()==(0,0,0) and sys.version_info[:2]==(3,12)
        and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL
        and sys.argv==[str(Path(__file__).absolute())] and not any(k in os.environ for k in ("LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES","NOTIFY_SOCKET")))
    initial=set()
    for name in os.listdir("/proc/self/fd"):
        try:os.fstat(int(name));initial.add(int(name))
        except OSError:pass
    need(initial<={0,1,2,3})
    actor=object.__new__(RootReadActor);actor.held=[];actor.connection=actor.socket_stamp=actor.owner_life=actor.credential_fd=None
    actor.used=False;actor.prepared=actor.accepted=None;actor.http_attempts=0;actor.http_original=None;actor.secrets=();actor.password=None;actor.pid=os.getpid()
    actor.launch_attempted=actor.launch_published=False
    try:
        selected=Held(SELECTION,maximum=1024**2,end=started+120);actor.held.append(selected);need(selected.before["mode"]==0o444)
        p=validate_selection(decode(selected.raw,1024**2));actor.p=p;actor.selection_sha=sha(selected.raw)
        need(p["profile"]==SELECTION_PROFILE);actor.selected=selected
        actor.end=started+p["window"]["preparation_seconds"]+p["definition"]["bounds"]["timeout_seconds"]+5
        # The fixed120s bound protects bootstrap before the selection validates.
        # The same held selection must survive the now-selected complete lifetime.
        selected.end=actor.end
        actor.preparation_end=started+p["window"]["preparation_seconds"];actor.response_limit=p["definition"]["bounds"]["maximum_response_bytes"]
        actor.preparation_deadline_ns=started_ns+p["window"]["preparation_seconds"]*1000000000
        actor.cmdline=b"\0".join(x.encode() for x in [p["interpreter"]["path"],"-I","-S","-B",p["source"]["path"]])+b"\0"
        need(str(Path(__file__).absolute())==p["source"]["path"] and kernel("/proc/self/cmdline")==actor.cmdline and os.readlink("/proc/self/exe")==p["interpreter"]["path"])
        for name in ("source","interpreter"):
            item=Held(p[name]["path"],p[name],maximum=128*1024 if name=="source" else 128*1024**2,end=actor.end);actor.held.append(item);setattr(actor,name,item)
        for value in [p["owner"]["executable"],*p["owner"]["unit_files"]]:actor.held.append(Held(value["path"],value,end=actor.end))
        original_selection=Held(p["original"]["selection"]["path"],p["original"]["selection"],maximum=1024**2,end=actor.end);actor.held.append(original_selection)
        actor.original_selection=original_selection
        original=decode(original_selection.raw,1024**2);need(original.get("profile")=="rust_registry_publication_worker_v1" and original.get("operation_id")==p["definition"]["original_operation_id"]
            and original.get("generation")==p["definition"]["generation"] and original.get("sources",{}).get("rust_registry_publication_worker_v1.py",{}).get("sha256")==V3_SHA)
        need(original.get("target",{}).get("manifest_digest")==p["definition"]["target"]["manifest_digest"] and original["target"].get("config_digest")==p["definition"]["target"]["config_digest"])
        for role,path,expected in (("operation",PRIVATE+"/admin-registry-read-"+p["read_id"],p["directories"]["operation"]),
            ("channel","/run/research-lab-registry-read-"+p["read_id"],p["directories"]["socket"]),
            ("launch_parent",LAUNCH_PARENT,p["directories"]["launch_parent"]),
            ("original",PRIVATE+"/admin-registry-worker-"+p["definition"]["original_operation_id"],p["original"]["directory"])):
            item=Held(path,expected,directory=True,end=actor.end);actor.held.append(item);setattr(actor,role,item)
        need(not os.listdir(actor.operation.fd) and not os.listdir(actor.channel.fd));actor.socket_path=actor.channel.path+"/r.sock";need(len(actor.socket_path.encode())<108)
        if p["credential"] is None:need(3 not in initial)
        else:
            need(3 in initial);cold_descriptor(3,p["credential"]["file"])
            actor.credential_fd=3;os.set_inheritable(3,False);os.lseek(3,0,os.SEEK_SET);raw=bounded_read(3,32768,actor.preparation_end)
            need(sha(raw)==p["credential"]["file"]["sha256"]);holder=decode(raw,32768);fields(holder,{"selected","password"})
            need(holder["selected"]==p["credential"]["selected"] and type(holder["password"]) is str);actor.password=holder["password"].encode("ascii")
            need(16<=len(actor.password)<=16384 and all(33<=x<=126 for x in actor.password) and sha(actor.password)==holder["selected"]["credential_sha256"])
            actor.secrets=(actor.password,base64.b64encode(actor.password),base64.b64encode(b"AWS:"+actor.password),raw)
            actor.held.append(Held(p["credential"]["file"]["path"],p["credential"]["file"],metadata_only=True,maximum=32768,end=actor.end))
            if p["definition"]["kind"]=="collect_originals":need(p["credential"]["file"]==original.get("credential",{}).get("file") and p["credential"]["selected"]==original["credential"].get("selected"))
        if p["ca_bundle"] is not None:actor.ca=Held(p["ca_bundle"]["path"],p["ca_bundle"],maximum=1024**2,end=actor.end);actor.held.append(actor.ca)
        actor.owner_life=Lifetime(p["owner"]["pid"]);actor.challenge=os.urandom(32).hex();actor.last_wall=time.time()
        actor.identity={"pid":actor.pid,"start_ticks":int(kernel("/proc/self/stat").rsplit(b")",1)[1].split()[19]),"worker_source_sha256":p["source"]["sha256"],
            "python_sha256":p["interpreter"]["sha256"],"argv_sha256":sha(actor.cmdline),"uid":0,"gid":0,"boot_id":p["boot_id"],
            "cgroup":kernel("/proc/self/cgroup").decode(),"namespaces":{k:os.readlink("/proc/self/ns/"+k) for k in ("mnt","pid","net","user")}}
        need(time.monotonic()<actor.preparation_end and p["window"]["not_before_unix_seconds"]<=time.time()
            and time.time()+max(0,actor.preparation_end-time.monotonic())<p["window"]["read_before_unix_seconds"])
        actor.check();write_original(actor.operation,"READ_INTENT.json",record({"schema_version":1,"profile":PROFILE,"read_id":p["read_id"],"selection_sha256":actor.selection_sha,
            "actor":actor.identity,"credential_body_exported":False,"financial_authority":False,"automatic_retry":False}));return actor
    except BaseException:actor.close();raise


def main():
    def timeout(_signum,_frame):raise ReadRefused()
    old=signal.signal(signal.SIGALRM,timeout);signal.setitimer(signal.ITIMER_REAL,250)
    try:inspect_selected().serve_once();return 0
    except BaseException:sys.stderr.write("Fixed registry read incomplete; no retry or acceptance claim.\n");return 2
    finally:signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)
if __name__=="__main__":raise SystemExit(main())
