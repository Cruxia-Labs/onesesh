"""One bounded archive read of the acknowledged image, under its own native consumption."""
import asyncio
import contextlib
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

INSTALL = Path("/opt/research-lab-olmo-image-archive")
JOURNAL = Path("/srv/research-lab-private/journals/olmo-import-archive-01")
LEGACY_SHA = "1984db5d7ab955c52669ba4a4aeb8c0206106669b621a0239dd89aa834f322ab"
LEGACY = Path("/opt/research-lab-olmo-image-status") / ("sha256-" + LEGACY_SHA) / "olmo_image_status_collector.py"
PREVIOUS = "209d8f4f656f5e1646d67a98e7ab52a5d822fe323aacdf196641a2236e0f0a79"
PRIOR_OBSERVATION = "provobs-3e04b68a3bbde3b7d8babac059baca84bc6a7dbf3e5acc79e2fe7f3f9c8f7410"
COMMAND = "olmo-import-original-archive-consume-01"
PAGE_TIMEOUT = 55
PAGE_FRAMES = 4096
PAGES = 4
LIMIT = 8 << 20
CAPTURE_LIMIT = 16 << 20


def need(ok):
    if not ok:
        raise ValueError("archive selection differs")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def legacy():
    for parent in LEGACY.parents:
        m = parent.lstat()
        need(stat.S_ISDIR(m.st_mode) and m.st_uid == 0 and not m.st_mode & 0o022)
    with os.fdopen(os.open(LEGACY, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        m = os.fstat(f.fileno())
        need(stat.S_ISREG(m.st_mode) and m.st_uid == m.st_gid == 0 and m.st_nlink == 1
             and stat.S_IMODE(m.st_mode) == 0o444 and 0 < m.st_size < 65536)
        raw = f.read(m.st_size + 1)
    need(sha(raw) == LEGACY_SHA)
    mod = types.ModuleType("selected_olmo_status_source")
    mod.__file__ = str(LEGACY)
    exec(compile(raw, str(LEGACY), "exec"), mod.__dict__)
    return mod


def cursor(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{1,17}-[0-9]{1,8}", value))
    return tuple(map(int, value.split("-")))


def handoff(old, data, source):
    x = json.loads(data)
    need(old.encode(x) == data and set(x) == {"schema","consumption_command_id","consumption_sequence",
         "consumption_head","original_observation_id","last_read_observation_id","prior_status_observation_id",
         "image_id","last_entry_id","collector_sha256"})
    need(x["schema"] == "olmo-image-archive-handoff/1" and x["consumption_command_id"] == COMMAND
         and x["consumption_sequence"] == 1380 and type(x["consumption_sequence"]) is int
         and old.SHA.fullmatch(x["consumption_head"]) and x["original_observation_id"] == old.ORIGINAL
         and x["prior_status_observation_id"] == PRIOR_OBSERVATION and x["last_read_observation_id"] == old.LAST
         and x["image_id"] == old.IMAGE and x["collector_sha256"] == source
         and cursor(x["last_entry_id"]) and sha(x["last_entry_id"].encode()) == old.CURSOR)
    return x


def native_receipt(old, x):
    with contextlib.closing(sqlite3.connect(old.STORE.as_uri()+"?mode=ro", uri=True,timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        tip = db.execute("SELECT generation,sequence,head FROM store_meta WHERE singleton=1").fetchone()
        prior = db.execute("SELECT sequence,head FROM command_receipts WHERE command_id=?",(old.COMMAND.replace("consume","observe"),)).fetchone()
        receipt = db.execute("SELECT r.sequence,r.head,e.previous_head FROM command_receipts r JOIN events e"
                             " ON e.command_id=r.command_id AND e.sequence=r.sequence AND e.head=r.head WHERE r.command_id=?",(COMMAND,)).fetchone()
        need(tip==(old.GENERATION,1380,x["consumption_head"]) and prior==(1379,PREVIOUS)
             and receipt==(1380,tip[2],PREVIOUS) and db.execute("SELECT paused FROM lab_control WHERE singleton=1").fetchone()==(1,))


class BudgetReached(Exception):
    pass


class ResponseBudget:
    def __init__(self, journal_fd=None):
        self.journal_fd = journal_fd
        self.last = {}
        self.page = 0
        self.bytes = 0
        self.token_count = 0

    def receiver(self, api):
        async def receive(stream, codec, message_type):
            need(message_type in (api.TokenInfoGetResponse,api.ImageJoinStreamingResponse))
            if self.bytes + 5 > LIMIT:
                raise BudgetReached()
            header = await stream.recv_data(5)
            if not header:
                return None
            need(len(header)==5 and header[0]==0)
            self.bytes += 5
            size = int.from_bytes(header[1:],"big")
            if self.bytes + size > LIMIT:
                raise BudgetReached()
            if message_type is api.TokenInfoGetResponse:
                self.token_count += 1
                need(self.token_count == 1)
            buf = await stream.recv_data(size)
            self.bytes += len(buf)
            need(len(buf)==size)
            if self.journal_fd is not None:
                tag = 0 if message_type is api.TokenInfoGetResponse else self.page
                need(0 <= tag <= PAGES)
                item = memoryview(bytes([tag])+header[1:]+buf)
                while item:
                    written = os.write(self.journal_fd, item)
                    need(written > 0)
                    item = item[written:]
            need(message_type not in self.last)
            result = codec.decode(buf,message_type)
            self.last[message_type] = buf
            return result
        return receive


async def read_page(rpc, api, client, x, start, page, deadline, budget, terminal_at):
    request = api.ImageJoinStreamingRequest(image_id=x["image_id"],last_entry_id=start,timeout=50,include_logs_for_finished=True)
    page.update(method="ImageJoinStreaming",request=rpc.raw_object(request.SerializeToString(deterministic=True)),responses=[],
                rpc_entered=False,stream_complete=False,explicit_eof=False,input_cursor=start,last_cursor=start)
    rpc._check_client(client,api)
    method = client.stub.ImageJoinStreaming
    need(method.client is client and method.server_url==rpc.ENDPOINT and method.name==rpc.PREFIX+"ImageJoinStreaming")
    owned = []
    token = rpc._CALL.set((deadline,"ImageJoinStreaming",page,None,owned))
    stream = None
    try:
        stream = method.unary_stream(request)
        async for response in stream:
            need(type(response) is api.ImageJoinStreamingResponse)
            wire = budget.last.pop(api.ImageJoinStreamingResponse)
            page["responses"].append(rpc.raw_object(wire))
            page["explicit_eof"] |= bool(response.eof)
            if response.entry_id and cursor(response.entry_id) > cursor(page["last_cursor"]):
                page["last_cursor"] = response.entry_id
            observed_at = time.monotonic_ns()
            if observed_at > deadline:
                raise TimeoutError()
            if rpc._build_result(response,api,"2025.06"):
                terminal_at.append(observed_at)
                return "terminal"
            if len(page["responses"]) == PAGE_FRAMES:
                break
        else:
            page["stream_complete"] = True
        return "advanced" if cursor(page["last_cursor"]) > cursor(start) else "no_progress"
    finally:
        try:
            # Closing an owned successful read is cleanup. A known terminal frame survives it.
            for current in ([stream] if stream is not None else []) + owned:
                try:
                    async with asyncio.timeout(1):
                        await current.aclose()
                except Exception:
                    pass
        finally:
            rpc._CALL.reset(token)


async def collect(rpc, factory, selection, x, absolute_deadline, budget):
    began = time.monotonic_ns()
    out = {"schema":"olmo-image-archive-capture/1","handoff":x,"sdk_version":rpc.SDK_VERSION,
           "proto_sha256":rpc.PROTO_SHA256,"token_info":{},"pages":[],"elapsed_ms":0,"stop_reason":"transport_error"}
    client = None
    terminal_at = []
    try:
        if began >= absolute_deadline:
            raise TimeoutError()
        need(rpc.client_reference(factory.token_id) == selection["expected_client_reference_sha256"])
        async with asyncio.timeout_at(absolute_deadline/1e9):
            client, api = await factory.open()
            identity_deadline = min(absolute_deadline,time.monotonic_ns()+55_000_000_000)
            async with asyncio.timeout_at(identity_deadline/1e9):
                token = await rpc._one(client, api, "TokenInfoGet",api.TokenInfoGetRequest(),identity_deadline,
                                       out["token_info"],LIMIT)
            out["token_info"]["response"] = rpc.raw_object(budget.last.pop(api.TokenInfoGetResponse))
            kind = token.WhichOneof("identity")
            need(token.token_id==factory.token_id and token.workspace_name==selection["expected_workspace_name"]
                 and token.workspace_id==selection["expected_workspace_id"] and kind in ("user_identity","service_user_identity")
                 and rpc.identifier(token.user_identity.user_id if kind=="user_identity" else token.service_user_identity.service_user_id)
                 and (not token.HasField("expires_at") or token.expires_at.seconds==0 or token.expires_at.seconds>time.time()))
            start = x["last_entry_id"]
            for index in range(PAGES):
                budget.page = index + 1
                deadline = min(absolute_deadline,time.monotonic_ns()+PAGE_TIMEOUT*1_000_000_000)
                page = {}
                out["pages"].append(page)
                async with asyncio.timeout_at(deadline/1e9):
                    reason = await read_page(rpc,api,client,x,start,page,deadline,budget,terminal_at)
                if reason != "advanced":
                    out["stop_reason"]=reason
                    break
                start = page["last_cursor"]
            else:
                out["stop_reason"]="page_limit"
    except BudgetReached:
        out["stop_reason"]="byte_limit"
    except TimeoutError:
        out["stop_reason"]="deadline"
    except (ValueError,TypeError,ArithmeticError,rpc.ProvisioningRefusal):
        out["stop_reason"]="invalid_response"
    except Exception:
        out["stop_reason"]="transport_error"
    finally:
        finished = time.monotonic_ns()
        if terminal_at:
            out["stop_reason"] = "terminal"
            finished = terminal_at[0]
        out["elapsed_ms"]=(finished-began)//1_000_000
        if client is not None:
            try:
                async with asyncio.timeout(1):
                    await rpc._close_client(client)
            except Exception:
                pass
    return out


def child(old,fd,journal_fd,data,source,end):
    need(os.getresuid()==(11002,)*3 and os.getresgid()==(11001,)*3 and not os.getgroups())
    x=handoff(old,data,source)
    cfg=old.selected_sdk()
    old.verify_sources(cfg)
    sys.path[:0]=[str(old.APP.parent),str(old.DEPS)]
    from research_lab import rust_modal_provisioning_rpc_v1 as rpc
    need(rpc.source_hashes()==cfg["rpc"]["source_sha256"])
    with os.fdopen(fd,"rb") as f:
        m=os.fstat(f.fileno())
        need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode) in (0o400,0o600) and 0<m.st_size<=4096)
        private=f.read(4097)
    need(sha(private)==cfg["credentials_sha256"])
    factory=rpc.ProductionFactory(json.loads(private))
    del private
    import grpclib.client
    import grpclib.stream
    need(grpclib.client.recv_message is grpclib.stream.recv_message)
    jm=os.fstat(journal_fd)
    need(stat.S_ISREG(jm.st_mode) and jm.st_uid==jm.st_gid==0 and jm.st_nlink==1 and jm.st_size==0
         and stat.S_IMODE(jm.st_mode)==0o400)
    budget=ResponseBudget(journal_fd)
    grpclib.client.recv_message=budget.receiver(factory.api)
    result=asyncio.run(collect(rpc,factory,cfg["rpc"],x,end,budget))
    raw=old.encode(result)
    need(len(raw)<=CAPTURE_LIMIT)
    sys.stdout.buffer.write(raw)


def main():
    old=legacy()
    need(sys.platform=="linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and sys.executable==old.BIN)
    here=Path(__file__)
    source=sha(old.file_bytes(here,65536,exact_mode=0o444,gid=0))
    need(here==INSTALL/("sha256-"+source)/"olmo_image_archive_collector.py")
    if len(sys.argv)==5 and sys.argv[1]=="_child":
        fd,journal_fd,end=map(int,sys.argv[2:])
        need(3<=fd<65536 and 3<=journal_fd<65536 and fd!=journal_fd and stat.S_ISFIFO(os.fstat(0).st_mode) and time.monotonic_ns()<end<=time.monotonic_ns()+300_000_000_000)
        child(old,fd,journal_fd,sys.stdin.buffer.read(8193),source,end)
        return
    need(os.getresuid()==(0,)*3 and os.getresgid()==(0,)*3)
    old.directory(JOURNAL)
    m=JOURNAL.lstat()
    need((m.st_gid,stat.S_IMODE(m.st_mode))==(11001,0o750)
         and os.path.ismount("/srv/research-lab-private") and m.st_dev==Path("/srv/research-lab-private").stat().st_dev)
    if sys.argv[1:]==["capture"]:
        need(stat.S_ISFIFO(os.fstat(0).st_mode) and os.readlink("/proc/self/fd/0").startswith("pipe:["))
        data=sys.stdin.buffer.read(8193)
        x=handoff(old,data,source)
        native_receipt(old,x)
        cfg=old.selected_sdk()
        old.verify_sources(cfg)
        old.journal_file(JOURNAL/"entered.json",data,0o400,0)
        old.directory(old.CREDENTIAL.parent)
        end=time.monotonic_ns()+300_000_000_000
        fd=os.open(old.CREDENTIAL,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        wire_fd = os.open(JOURNAL/"wire-frames.bin",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_APPEND|os.O_DSYNC|os.O_NOFOLLOW,0o400)
        old.sync_directory(JOURNAL)
        try:
            proc=subprocess.run([old.BIN,"-I","-S","-B",str(here),"_child",str(fd),str(wire_fd),str(end)], input=data,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=305,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8"},
                cwd="/",user=11002,group=11001,extra_groups=[],pass_fds=(fd,wire_fd),check=True)
        finally:
            os.close(wire_fd)
            os.close(fd)
        raw=proc.stdout
        need(0<len(raw)<=CAPTURE_LIMIT)
        doc=json.loads(raw)
        need(old.encode(doc)==raw and doc["handoff"]==x and doc["schema"]=="olmo-image-archive-capture/1")
        old.journal_file(JOURNAL/"capture.json",raw,0o440,11001,publish=True)
    else:
        need(sys.argv[1:]==["readback"])
        raw=old.file_bytes(JOURNAL/"capture.json",CAPTURE_LIMIT,exact_mode=0o440,gid=11001)
    print(old.encode({"sha256":sha(raw),"size_bytes":len(raw)}).decode())


if __name__=="__main__":
    try: main()
    except Exception: sys.exit("OLMo archive status read unavailable")
