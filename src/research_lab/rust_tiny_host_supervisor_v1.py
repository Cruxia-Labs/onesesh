"""One accepted Unix socket per process; the worker never sees the socket.

Linux systemd Accept=yes, StandardInput=socket on /run/onesesh-tiny-host-v1.sock.
The separately trusted host service owns access to the local Docker daemon. It
must have the fixed installed code, protected config/journal and adequate disk
allocation. Nothing here installs a unit, enrolls a target, proves cloud cost,
or owns a lab database. The config digest covers exact file bytes.

Wire: ASCII '1sesh-tiny-host-v1 <start|collect> <config-sha> <deadline-ns>\n'
followed by one document and write EOF. Start carries the bridge-v1 input.
Collect carries only canonical JSON {schema_version, execution_binding,
input_packet_sha256}; it never sends the original scientific inputs. Start
deadlines use the same host's CLOCK_MONOTONIC; collect requires zero. The reply is the
complete bridge-v1 result through EOF, or empty/partial on failure. The Rust
caller must independently verify it. A missing reply never permits a resend.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import socket
import stat
import struct
import subprocess
import sys
import time

from . import rust_tiny_bridge_v1 as bridge
from .contracts import canonical_json

CONFIG = Path("/etc/onesesh-tiny-host-v1.json")
JOURNAL = Path("/var/lib/onesesh-tiny-host-v1")
DOCKER = Path("/usr/bin/docker")
ENGINE = "/run/docker.sock"
ENTRY = ["/usr/local/bin/python3.12", "-I", "-B", "/opt/onesesh-tiny-stdio/worker.py"]
TMPFS = "rw,nosuid,nodev,noexec,size=64m,nr_inodes=1024,mode=1777"
LIMIT = bridge.MAX_DOCUMENT_BYTES
COLLECT_LIMIT = 2048
HEADER = re.compile(rb"1sesh-tiny-host-v1 (start|collect) ([0-9a-f]{64}) (0|[1-9][0-9]{0,18})")
HEX = re.compile(r"[0-9a-f]{64}")
MAX_JOBS = 16
MIB = 1024*1024


class Refusal(ValueError):
    pass


def require(condition):
    if not condition:
        raise Refusal("supervisor refused")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        data = stream.read(limit + 1)
        require(len(data) == info.st_size)
        return data


def directory_sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retain(path, raw):
    # Every journal file is write-once. Readers require the final manifest
    # and verify its result hash, so crashes cannot publish a partial result.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(fd)
    directory_sync(path.parent)


def protected(path, *, service_directory=False):
    for parent in path.parents:
        item = parent.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid == 0 and not item.st_mode & 0o022)
    item = path.lstat()
    if service_directory:
        require(stat.S_ISDIR(item.st_mode) and item.st_uid == os.geteuid() and stat.S_IMODE(item.st_mode) == 0o700)
    else:
        require(stat.S_ISREG(item.st_mode) and item.st_uid == 0 and not item.st_mode & 0o022)


def configuration(raw):
    value = bridge._decode_json(raw)
    require(type(value) is dict and set(value) == {"schema_version","profile","peer_uid","image_id",
                                                   "adapter_release_sha256","docker_client_sha256"})
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and value["profile"] == "fixed_tiny_host_supervisor_v1"
            and type(value["peer_uid"]) is int and 0 < value["peer_uid"] < 2**32 - 1
            and re.fullmatch(r"sha256:[0-9a-f]{64}", value["image_id"])
            and all(HEX.fullmatch(value[k]) for k in ("adapter_release_sha256","docker_client_sha256")))
    return value


def receive(conn):
    deadline = time.monotonic() + 30
    def take(size):
        remaining = deadline - time.monotonic()
        require(remaining > 0)
        conn.settimeout(remaining)
        return conn.recv(size)
    # Select the operation before reading its body. Collection must never
    # buffer a start-sized document, even from an out-of-date client.
    line = bytearray()
    while True:
        byte = take(1)
        require(byte)
        if byte == b"\n":
            break
        line.extend(byte)
        require(len(line) <= 128)
    head = HEADER.fullmatch(line)
    require(head)
    mode, config_sha, deadline_ns = (v.decode("ascii") for v in head.groups())
    require((mode == "collect") == (deadline_ns == "0"))
    maximum = COLLECT_LIMIT if mode == "collect" else LIMIT
    data = bytearray()
    while True:
        part = take(min(maximum + 1 - len(data),65536))
        if not part:
            break
        data.extend(part)
        require(len(data) <= maximum)
    require(data)
    return mode, config_sha, int(deadline_ns), bytes(data)


def fresh(deadline_ns):
    require(0 < deadline_ns - time.monotonic_ns() <= 30_000_000_000)


def run_docker(args, payload, *, timeout, limit, start_deadline=None):
    """Bound both pipes independently and never retry any Docker operation."""
    end = time.monotonic() + timeout
    env = {"PATH":"/usr/bin:/bin", "HOME":"/nonexistent", "DOCKER_CONFIG":"/nonexistent"}
    if start_deadline is not None:
        fresh(start_deadline)
    proc = subprocess.Popen([str(DOCKER),"--host=unix://" + ENGINE,*args], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, cwd="/", env=env, bufsize=0)
    retained = {"out":bytearray(), "err":bytearray()}
    try:
        with selectors.DefaultSelector() as poll:
            for stream,tag in ((proc.stdout,"out"),(proc.stderr,"err")):
                os.set_blocking(stream.fileno(),False)
                poll.register(stream,selectors.EVENT_READ,tag)
            pending = memoryview(payload)
            if pending:
                os.set_blocking(proc.stdin.fileno(),False)
                poll.register(proc.stdin,selectors.EVENT_WRITE,"in")
            else:
                proc.stdin.close()
            while poll.get_map():
                remaining = end - time.monotonic()
                require(remaining > 0)
                for key,_ in poll.select(remaining):
                    if key.data == "in":
                        n = os.write(key.fd,pending[:16384])
                        require(n > 0)
                        pending = pending[n:]
                        if pending:
                            continue
                    else:
                        chunk = os.read(key.fd,65536)
                        if chunk:
                            target = retained[key.data]
                            require(len(target)+len(chunk) <= (limit if key.data == "out" else 65536))
                            target.extend(chunk)
                            continue
                    poll.unregister(key.fileobj)
                    key.fileobj.close()
        require(proc.wait(timeout=max(0.001,end-time.monotonic())) == 0 and not retained["err"])
        return bytes(retained["out"])
    finally:
        # Killing only this client cannot establish a container's terminal
        # state. Preserve the durable hold unless the independent inspect joins.
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for stream in (proc.stdin,proc.stdout,proc.stderr):
            stream.close()


def worker_command(timeout):
    return ["-k","5",str(timeout+15),*ENTRY]


def create_args(image_id, name, timeout):
    return ["create","--interactive","--pull=never","--platform=linux/amd64","--name="+name,
        "--network=none","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
        "--user=10001:10001","--memory=2g","--memory-swap=2g","--cpus=2","--pids-limit=128",
        "--shm-size=16m","--tmpfs=/tmp:"+TMPFS,"--ipc=private","--cgroupns=private",
        "--ulimit=core=0:0","--log-driver=none","--restart=no","--no-healthcheck","--workdir=/tmp",
        "--env=HOME=/tmp","--env=TMPDIR=/tmp","--env=LANG=C","--entrypoint=/usr/bin/timeout",
        image_id,*worker_command(timeout)]


def checked_container(raw, cid, name, image_id, timeout, phase):
    rows = bridge._decode_json(raw)
    require(type(rows) is list and len(rows) == 1)
    row = rows[0]
    h, cfg, state = row["HostConfig"], row["Config"], row["State"]
    require(row["Id"] == cid and row["Name"] == "/" + name and row["Image"] == image_id
            and cfg["Image"] == image_id and row["RestartCount"] == 0
            and cfg["User"] == "10001:10001" and cfg["Entrypoint"] == ["/usr/bin/timeout"]
            and cfg["Cmd"] == worker_command(timeout) and cfg["Tty"] is False and cfg["OpenStdin"] is True)
    fixed = {"NetworkMode":"none","ReadonlyRootfs":True,"Privileged":False,"NanoCpus":2_000_000_000,
        "Memory":2*1024*MIB,"MemorySwap":2*1024*MIB,"PidsLimit":128,"ShmSize":16*MIB,
        "IpcMode":"private","CgroupnsMode":"private","CapDrop":["ALL"],
        "SecurityOpt":["no-new-privileges"],"Tmpfs":{"/tmp":TMPFS},
        "LogConfig":{"Type":"none","Config":{}},"RestartPolicy":{"Name":"no","MaximumRetryCount":0}}
    require(all(type(h.get(k)) is type(v) and h[k] == v for k,v in fixed.items()))
    require(not row["Mounts"] and not cfg.get("Volumes")
            and not any(h.get(k) for k in ("Binds","Mounts","VolumesFrom","Devices","DeviceRequests","CapAdd",
                                            "GroupAdd","ExtraHosts","PortBindings","PidMode","UTSMode")))
    require(state["Status"] == phase and state["Running"] is False and not state["Error"]
            and not state["OOMKilled"] and not state["Dead"] and state["ExitCode"] == 0)


def result_matches(raw, request_sha, release_sha, binding):
    result = bridge._decode_json(raw)
    require(type(result) is dict and set(result) == bridge._RESULT_FIELDS
            and result["execution_binding"] == binding and result["request_sha256"] == request_sha
            and result["release_sha256"] == release_sha
            and result["outcome"] in ("completed","refused","failed","uncertain"))
    # Rust independently validates artifacts and the entire report before using
    # any candidate. A worker-reported cost/identity is never issuer evidence.


def retained(job, packet_sha, config_sha, binding):
    claim = bridge._decode_json(read(job/"claim.json",COLLECT_LIMIT))
    require(claim == {"packet_sha256":packet_sha,"config_sha256":config_sha,"binding":binding})
    terminal = bridge._decode_json(read(job/"complete.json",2048))
    require(set(terminal) == {"packet_sha256","config_sha256","result_sha256","cid"}
            and terminal["packet_sha256"] == packet_sha and terminal["config_sha256"] == config_sha
            and HEX.fullmatch(terminal["cid"]))
    result = read(job/"result.json",LIMIT)
    require(sha(result) == terminal["result_sha256"])
    return result


def exchange(root, config, config_sha, mode, deadline_ns, packet, docker=run_docker):
    if mode == "collect":
        require(deadline_ns == 0 and len(packet) <= COLLECT_LIMIT)
        query = bridge._decode_json(packet)
        require(type(query) is dict and set(query) == {"schema_version","execution_binding","input_packet_sha256"}
                and type(query["schema_version"]) is int and query["schema_version"] == 1
                and type(query["input_packet_sha256"]) is str and HEX.fullmatch(query["input_packet_sha256"])
                and canonical_json(query) == packet)
        binding = bridge._execution_binding(query["execution_binding"])
        key = sha(canonical_json([binding["authority_generation"],binding["attempt_id"]]))
        return retained(root/("job-"+key),query["input_packet_sha256"],config_sha,binding)
    require(mode == "start")
    release, _, request_sha, _, timeout, binding = bridge._parse_input(packet)
    require(release.release_sha256 == config["adapter_release_sha256"] and timeout <= 3600)
    key = sha(canonical_json([binding["authority_generation"],binding["attempt_id"]]))
    job = root / ("job-"+key)
    packet_sha = sha(packet)
    fresh(deadline_ns)
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not (root/"slot").exists() and not job.exists()
                and sum(p.name.startswith("job-") for p in root.iterdir()) < MAX_JOBS)
        image_id = config["image_id"]
        image_rows = bridge._decode_json(docker(["image","inspect",image_id],b"",timeout=5,limit=128*1024))
        require(len(image_rows) == 1 and image_rows[0]["Id"] == image_id
                and image_rows[0]["Architecture"] == "amd64" and image_rows[0]["Os"] == "linux"
                and image_rows[0]["Config"]["Entrypoint"] == ENTRY and not image_rows[0]["Config"].get("Cmd")
                and not image_rows[0]["Config"].get("Volumes"))
        fresh(deadline_ns)
        job.mkdir(mode=0o700)
        directory_sync(root)
        retain(job/"claim.json",canonical_json({"packet_sha256":packet_sha,"config_sha256":config_sha,"binding":binding}))
        # This slot survives supervisor death. Ambiguous creation/start/cleanup
        # blocks further work pending independent reconciliation. Never repair.
        retain(root/"slot",key.encode())
        name = "onesesh-tiny-"+key
        created = docker(create_args(image_id,name,timeout),b"",timeout=10,limit=65)
        require(re.fullmatch(rb"[0-9a-f]{64}\n",created))
        cid = created[:-1].decode("ascii")
        retain(job/"cid",created)
        inspect = ["container","inspect",cid]
        checked_container(docker(inspect,b"",timeout=5,limit=128*1024),cid,name,image_id,timeout,"created")
        retain(job/"start-intent",canonical_json({"cid":cid,"deadline_ns":deadline_ns}))
        fresh(deadline_ns)
        output = docker(["start","--attach","--interactive",cid],packet,timeout=timeout+45,
                        limit=LIMIT,start_deadline=deadline_ns)
        result_matches(output,request_sha,release.release_sha256,binding)
        terminal = docker(inspect,b"",timeout=5,limit=128*1024)
        checked_container(terminal,cid,name,image_id,timeout,"exited")
        retain(job/"terminal-inspect.json",terminal)
        retain(job/"result.json",output)
        require(docker(["rm",cid],b"",timeout=10,limit=65) == created)
        retain(job/"complete.json",canonical_json({"packet_sha256":packet_sha,"config_sha256":config_sha,
                                                 "result_sha256":sha(output),"cid":cid}))
        (root/"slot").unlink()
        directory_sync(root)
        return output
    finally:
        os.close(lock)


def serve(conn):
    require(conn.family == socket.AF_UNIX and conn.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE) == socket.SOCK_STREAM)
    _,uid,_ = struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
    protected(CONFIG)
    config_bytes = read(CONFIG,4096)
    config = configuration(config_bytes)
    require(uid == config["peer_uid"])
    mode, config_sha, deadline_ns, packet = receive(conn)
    require(config_sha == sha(config_bytes))
    protected(JOURNAL,service_directory=True)
    if mode == "start":
        protected(DOCKER)
        require(sha(read(DOCKER,128*MIB)) == config["docker_client_sha256"])
        engine = Path(ENGINE).lstat()
        require(stat.S_ISSOCK(engine.st_mode) and engine.st_uid == 0 and not engine.st_mode & 0o002)
    result = exchange(JOURNAL,config,config_sha,mode,deadline_ns,packet)
    conn.settimeout(30)
    conn.sendall(result)


def main():
    if sys.platform != "linux" or sys.argv[1:]:
        return 2
    try:
        with socket.socket(fileno=os.dup(0)) as conn:
            serve(conn)
    except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError,RecursionError,subprocess.SubprocessError):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
