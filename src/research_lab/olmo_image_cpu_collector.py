"""One CPU sandbox executing the retained OLMo image, after native one-use admission."""
import asyncio
import contextlib
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time
import types

INSTALL = Path("/opt/research-lab-olmo-image-cpu")
JOURNAL = Path("/srv/research-lab-private/journals/olmo-image-cpu-01")
ARCHIVE_SHA = "0a31d9a4f038710acb8b7fd02554adb805cf1bfac9efed0aa2a6df6ad0bc6d40"
ARCHIVE = Path("/opt/research-lab-olmo-image-archive") / ("sha256-" + ARCHIVE_SHA) / "olmo_image_archive_collector.py"
GUEST = "a3374b5258426c11514e69a1fda1d142a4b998a82599cb265eeb6e22278861e1"
RELEASE = "4d5a0b40353128cdee56952b49b18a4228d7ab9c8df08d1aa5ed7c5ecefdb2ef"
ENTRY = "f097c44f545770464af0b426bba823413b7529a0d45936f00ba60b02f75bb7ec"
PLAN = "970de8204654e52eb6d5873a200b0524b2778abf3ed8d3d8a6f6998c4f21f746"
IMAGE = "im-zeAJkAAdoEOMkx3M56Pc0j"
APP = "ap-pcH2icmrbpDyehSFPv7l41"
ORIGINAL = "provobs-79346eec86452ffdc738032e5f58a905841760cea25edb66a8cee9c08fede0b4"
PRIOR = "provobs-e69bf89dd0d1cc9c32a78a8cb1c817faf504ed3a1cd316b64a6ecbc9f89ebae0"
PREVIOUS = "2f73a4bb8b65b0398a46d0baa2716572845b85a5b54d02d0974960946bf43068"
COMMAND = "olmo-image-original-cpu-consume-01"
METHODS = ("TokenInfoGet", "SandboxCreate", "SandboxGetTaskId", "SandboxWait", "SandboxGetLogs")
CALL = ContextVar("selected_olmo_cpu_call", default=None)
WIRE_LIMIT = 256 << 10
CAPTURE_LIMIT = 512 << 10


def need(v):
    if not v:
        raise ValueError("CPU observation differs")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def approved_helpers():
    for path in ARCHIVE.parents:
        st = path.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)
    with os.fdopen(os.open(ARCHIVE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode) == 0o444 and 0 < st.st_size < 65536)
        data = f.read(65536)
    need(sha(data) == ARCHIVE_SHA)
    mod = types.ModuleType("selected_archive_implementation")
    mod.__file__ = str(ARCHIVE)
    exec(compile(data, str(ARCHIVE), "exec"), mod.__dict__)
    return mod.legacy()


def handoff(raw, source):
    x = json.loads(raw)
    need(encode(x) == raw and set(x) == {"schema","consumption_command_id","consumption_sequence","consumption_head",
         "image_id","app_id","original_observation_id","prior_archive_observation_id","collector_sha256","challenge"})
    need(x["schema"] == "olmo-image-cpu-handoff/1" and x["consumption_command_id"] == COMMAND
         and type(x["consumption_sequence"]) is int and x["consumption_sequence"] == 1382
         and x["image_id"] == IMAGE and x["app_id"] == APP and x["original_observation_id"] == ORIGINAL
         and x["prior_archive_observation_id"] == PRIOR and x["collector_sha256"] == source
         and all(re.fullmatch("[a-f0-9]{64}", x[k]) for k in ("collector_sha256","consumption_head","challenge")))
    need(x["challenge"] == sha(encode(["olmo-image-cpu-challenge/1", COMMAND, 1382,
                                         x["consumption_head"], IMAGE, PRIOR])))
    return x


def native_receipt(old, x):
    with contextlib.closing(sqlite3.connect(old.STORE.as_uri()+"?mode=ro", uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        head = x["consumption_head"]
        tip = db.execute("SELECT generation,sequence,head FROM store_meta WHERE singleton=1").fetchone()
        previous = db.execute("SELECT sequence,head FROM command_receipts WHERE command_id=?",
                              ("olmo-import-original-archive-observe-01",)).fetchone()
        used = db.execute("SELECT r.sequence,r.head,e.previous_head FROM command_receipts r JOIN events e ON "
                          "r.command_id=e.command_id AND r.sequence=e.sequence AND r.head=e.head WHERE r.command_id=?",
                          (COMMAND,)).fetchone()
        state = db.execute("SELECT version,data_json FROM entities WHERE key=?", ("olmo_image_cpu:original",)).fetchone()
        need(state and state[0] == 1)
        admitted = json.loads(state[1])
        need(admitted["collector_sha256"] == x["collector_sha256"] and admitted["observation"] is None
             and int(admitted["ledger"]["nominal_reservation_nano_usd"]) == 5000000)
        need(tip == (old.GENERATION,1382,head) and used == (1382,head,PREVIOUS) and previous == (1381,PREVIOUS)
             and db.execute("SELECT paused FROM lab_control WHERE singleton=1").fetchone() == (1,))



def request(api, challenge, guest):
    need(re.fullmatch("[0-9a-f]{64}", challenge) and sha(guest) == GUEST)
    return api.SandboxCreateRequest(app_id=APP, definition=api.Sandbox(
        name="olmo-image-cpu-" + challenge[:32], image_id=IMAGE, runtime="gvisor", timeout_secs=120,
        entrypoint_args=["/usr/bin/setpriv","--reuid=10001","--regid=10001","--clear-groups","--no-new-privs",
                         "/opt/venv/bin/python","-I","-B","-c",guest.decode(),challenge],
        resources=api.Resources(milli_cpu=125,milli_cpu_max=125,memory_mb=256,memory_mb_max=256),
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.BLOCKED),
        include_oidc_identity_token=False))


def witness(challenge):
    return encode(dict(schema="olmo-image-cpu-witness/1", challenge=challenge, release_sha256=RELEASE,
                       source_count=155, worker_entry_sha256=ENTRY, plan_sha256=PLAN, uid=10001, gid=10001)) + b"\n"


def selected_client(base, prefix):
    class Fixed(base):
        async def _call_unary(self, method, r, *, timeout=None, metadata=None):
            name, dst = CALL.get()
            need(name in METHODS[:-1] and method.name == prefix+name and metadata is None and 0 < timeout <= 180)
            dst["rpc_entered"] = True
            return await self._call_safely(method(r, timeout=timeout, metadata=None), method.name)
    return Fixed


class Wire:
    def __init__(self, api, fd=None):
        self.fd = fd
        self.types = {(api.TaskLogsBatch if n == "SandboxGetLogs" else getattr(api, n+"Response")): (i,n) for i,n in enumerate(METHODS)}
        self.counts = {}
        self.last = {}
        self.total = 0

    async def receive(self, stream, codec, msg):
        index, name = self.types[msg]
        need(CALL.get() is not None and CALL.get()[0] == name)
        header = await stream.recv_data(5)
        if not header:
            return None
        need(len(header) == 5 and header[0] == 0)
        n = int.from_bytes(header[1:], "big")
        self.total += 5+n
        self.counts[name] = self.counts.get(name,0)+1
        need(self.total <= WIRE_LIMIT and n <= 65536 and self.counts[name] <= (32 if name == METHODS[-1] else 1))
        data = await stream.recv_data(n)
        need(len(data) == n and msg not in self.last)
        if self.fd is not None:
            # The one append-only private FD uses O_DSYNC. ACK bytes survive loss before task or final attachment.
            view = memoryview(bytes([index]) + header[1:] + data)
            while view:
                written = os.write(self.fd,view)
                need(written > 0)
                view = view[written:]
        self.last[msg] = data
        return codec.decode(data,msg)


async def unary(rpc, api, client, name, req, dst, wire, deadline):
    need(name in METHODS[:-1] and type(req) is getattr(api,name+"Request"))
    rpc._check_client(client,api)
    method = getattr(client.stub,name)
    need(method.client is client and method.server_url == rpc.ENDPOINT and method.name == rpc.PREFIX+name)
    dst.update(method=name, request=rpc.raw_object(req.SerializeToString(deterministic=True)),
               rpc_entered=False, response=None)
    token = CALL.set((name,dst))
    try:
        left = (deadline-time.monotonic_ns())/1e9
        need(0 < left <= 180)
        response = await method(req,retry=None,timeout=left)
        kind = getattr(api,name+"Response")
        need(type(response) is kind)
        data = wire.last.pop(kind)
        dst["response"] = rpc.raw_object(data)
        need(response == kind.FromString(data) and time.monotonic_ns() <= deadline)
        return response
    finally:
        CALL.reset(token)


async def stdout(rpc, api, client, sb, task, dst, wire, deadline):
    req = api.SandboxGetLogsRequest(sandbox_id=sb,file_descriptor=api.FILE_DESCRIPTOR_STDOUT,timeout=5)
    dst.update(method="SandboxGetLogs",request=rpc.raw_object(req.SerializeToString(deterministic=True)),
               rpc_entered=False,responses=[],stream_complete=False,eof_observed=False)
    rpc._check_client(client,api)
    method = client.stub.SandboxGetLogs
    need(method.client is client and method.server_url == rpc.ENDPOINT and method.name == rpc.PREFIX+"SandboxGetLogs")
    # The installed streaming wrapper has no retry control. Use its same authenticated channel and one owned stream.
    raw = method.wrapped_method
    raw.channel = await client._get_channel(method.server_url)
    left = (deadline-time.monotonic_ns())/1e9
    need(0 < left <= 180)
    token = CALL.set(("SandboxGetLogs",dst))
    text = bytearray()
    try:
        dst["rpc_entered"] = True
        async with raw.open(timeout=left,metadata=None) as stream:
            await stream.send_message(req,end=True)
            async for batch in stream:
                data = wire.last.pop(api.TaskLogsBatch)
                dst["responses"].append(rpc.raw_object(data))
                need(type(batch) is api.TaskLogsBatch and batch == api.TaskLogsBatch.FromString(data)
                     and not dst["eof_observed"] and batch.task_id in ("",task))
                for item in batch.items:
                    need(item.file_descriptor in (0,1))
                    text.extend(item.data.encode())
                    need(len(text) <= 2048)
                dst["eof_observed"] = bool(batch.eof)
        dst["stream_complete"] = True
        need(dst["eof_observed"])
        return bytes(text)
    finally:
        CALL.reset(token)


async def collect(rpc, factory, selection, x, guest, wire, deadline):
    beginning = time.monotonic_ns()
    out = {k:{} for k in ("token_info","create","task","wait","stdout")}
    out.update(schema="olmo-image-cpu-capture/1",handoff=x,sdk_version=rpc.SDK_VERSION,
               proto_sha256=rpc.PROTO_SHA256,elapsed_ms=0,stop_reason="unresolved")
    client = None
    try:
        selected = request(factory.api,x["challenge"],guest)
        need(rpc.client_reference(factory.token_id) == selection["expected_client_reference_sha256"])
        async with asyncio.timeout_at(deadline/1e9):
            client, api = await factory.open()
            async def call(name,req,dst,seconds):
                end = min(deadline,time.monotonic_ns()+int(seconds*1_000_000_000))
                async with asyncio.timeout_at(end/1e9):
                    return await unary(rpc,api,client,name,req,dst,wire,end)
            t = await call("TokenInfoGet",api.TokenInfoGetRequest(),out["token_info"],10)
            kind = t.WhichOneof("identity")
            need(t.token_id == factory.token_id and t.workspace_name == selection["expected_workspace_name"]
                 and t.workspace_id == selection["expected_workspace_id"] and kind in ("user_identity","service_user_identity")
                 and rpc.identifier(getattr(t,kind).user_id if kind=="user_identity" else getattr(t,kind).service_user_id)
                 and (not t.HasField("expires_at") or not t.expires_at.seconds or t.expires_at.seconds > time.time()))
            ack = await call("SandboxCreate",selected,out["create"],35)
            sb = ack.sandbox_id
            need(re.fullmatch("sb-[A-Za-z0-9_-]{1,96}",sb))
            remaining = (deadline-time.monotonic_ns())/1e9 - 21
            need(remaining > 0)
            task = await call("SandboxGetTaskId",api.SandboxGetTaskIdRequest(sandbox_id=sb,wait_until_ready=True,timeout=120),
                              out["task"],min(122,remaining))
            ta = task.task_id
            need(re.fullmatch("ta-[A-Za-z0-9_-]{1,96}",ta))
            # Preserve time for the single scoped stdout query after the terminal read.
            remaining = (deadline-time.monotonic_ns())/1e9 - 11
            need(remaining > 0)
            wait = await call("SandboxWait",api.SandboxWaitRequest(sandbox_id=sb,timeout=120),out["wait"],min(122,remaining))
            need(wait.HasField("result"))
            if wait.result.status in (2,3,4) or (wait.result.status == 1 and wait.result.exitcode != 0):
                out["stop_reason"] = "terminal_failure"
            else:
                need(wait.result.status == 1 and wait.result.exitcode == 0)
                end = min(deadline,time.monotonic_ns()+10_000_000_000)
                async with asyncio.timeout_at(end/1e9):
                    body = await stdout(rpc,api,client,sb,ta,out["stdout"],wire,end)
                need(body == witness(x["challenge"]))
                out["stop_reason"] = "completed"
    except Exception:
        pass  # Original bytes/phase survive errors and no provider call is repeated.
    finally:
        out["elapsed_ms"] = (time.monotonic_ns()-beginning)//1_000_000
        if out["elapsed_ms"] > 180000:
            out["stop_reason"] = "unresolved"
        if client is not None:
            try:
                async with asyncio.timeout(1):
                    await rpc._close_client(client)
            except Exception:
                pass
    return out


def child(old, source, data, guest, credential_fd, journal_fd, deadline):
    need(os.getresuid() == (11002,)*3 and os.getresgid() == (11001,)*3 and not os.getgroups())
    x = handoff(data,source)
    cfg = old.selected_sdk()
    old.verify_sources(cfg)
    sys.path[:0] = [str(old.APP.parent),str(old.DEPS)]
    from research_lab import rust_modal_provisioning_rpc_v1 as rpc
    need(rpc.source_hashes() == cfg["rpc"]["source_sha256"])
    with os.fdopen(credential_fd,"rb") as f:
        st = os.fstat(f.fileno())
        need(st.st_uid == 0 and st.st_nlink == 1 and stat.S_ISREG(st.st_mode)
             and stat.S_IMODE(st.st_mode) in (0o400,0o600) and 0 < st.st_size <= 4096)
        raw = f.read(4097)
    need(sha(raw) == cfg["credentials_sha256"])
    factory = rpc.ProductionFactory(json.loads(raw))
    del raw
    from modal.client import _Client
    import grpclib.client
    import grpclib.stream
    # ProductionFactory supplies only the selected SDK, explicit credential and fixed endpoint.
    # This child substitutes the five-method sandbox client before opening any connection.
    factory._type = selected_client(_Client,rpc.PREFIX)
    st = os.fstat(journal_fd)
    need(stat.S_ISREG(st.st_mode) and st.st_uid == st.st_gid == 0 and st.st_nlink == 1
         and stat.S_IMODE(st.st_mode) == 0o400 and st.st_size == 0)
    wire = Wire(factory.api,journal_fd)
    need(grpclib.client.recv_message is grpclib.stream.recv_message)
    grpclib.client.recv_message = wire.receive
    doc = asyncio.run(collect(rpc,factory,cfg["rpc"],x,guest,wire,deadline))
    raw = encode(doc)
    need(len(raw) <= CAPTURE_LIMIT)
    sys.stdout.buffer.write(raw)


def main():
    old = approved_helpers()
    need(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and sys.executable == old.BIN)
    path = Path(__file__)
    source = sha(old.file_bytes(path,65536,exact_mode=0o444,gid=0))
    need(path == INSTALL / ("sha256-"+source) / "olmo_image_cpu_collector.py")
    guest = old.file_bytes(path.with_name("olmo_image_cpu_guest.py"),8192,exact_mode=0o444,gid=0)
    need(sha(guest) == GUEST)
    if len(sys.argv) == 5 and sys.argv[1] == "_child":
        fd,wire_fd,end = map(int,sys.argv[2:])
        need(3 <= fd < 65536 and 3 <= wire_fd < 65536 and fd != wire_fd and stat.S_ISFIFO(os.fstat(0).st_mode)
             and 0 < end-time.monotonic_ns() <= 180_000_000_000)
        child(old,source,sys.stdin.buffer.read(8193),guest,fd,wire_fd,end)
        return
    need(os.getresuid() == os.getresgid() == (0,)*3)
    old.directory(JOURNAL)
    st = JOURNAL.lstat()
    need((st.st_gid,stat.S_IMODE(st.st_mode)) == (11001,0o750) and os.path.ismount("/srv/research-lab-private")
         and st.st_dev == Path("/srv/research-lab-private").stat().st_dev)
    if sys.argv[1:] == ["capture"]:
        need(stat.S_ISFIFO(os.fstat(0).st_mode) and os.readlink("/proc/self/fd/0").startswith("pipe:["))
        data = sys.stdin.buffer.read(8193)
        x = handoff(data,source)
        native_receipt(old,x)
        cfg = old.selected_sdk()
        old.verify_sources(cfg)
        old.directory(old.CREDENTIAL.parent)
        old.journal_file(JOURNAL/"entered.json",data,0o400,0)
        fd = os.open(old.CREDENTIAL,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            wire_fd = os.open(JOURNAL/"wire-frames.bin",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_APPEND|os.O_DSYNC|os.O_NOFOLLOW,0o400)
            try:
                old.sync_directory(JOURNAL)
                end = time.monotonic_ns()+180_000_000_000
                proc = subprocess.run([old.BIN,"-I","-S","-B",str(path),"_child",str(fd),str(wire_fd),str(end)],
                         input=data,cwd="/",user=11002,group=11001,extra_groups=[],pass_fds=(fd,wire_fd),
                         env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8"},stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=185,check=True)
            finally:
                os.close(wire_fd)
        finally:
            os.close(fd)
        raw = proc.stdout
        need(0 < len(raw) <= CAPTURE_LIMIT)
        capture = json.loads(raw)
        need(encode(capture) == raw and capture["handoff"] == x and capture["schema"] == "olmo-image-cpu-capture/1")
        old.journal_file(JOURNAL/"capture.json",raw,0o440,11001,publish=True)
    else:
        need(sys.argv[1:] == ["readback"])
        raw = old.file_bytes(JOURNAL/"capture.json",CAPTURE_LIMIT,exact_mode=0o440,gid=11001)
    print(encode(dict(sha256=sha(raw),size_bytes=len(raw))).decode())


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("OLMo CPU image observation unavailable")
