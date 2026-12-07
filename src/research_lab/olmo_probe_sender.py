"""Single-use Linux sidecar for a Rust-consumed OLMo GPU inspection.

The service accepts one fixed request from its kernel-identified coordinator.
The installed release and resource policy select the config, image and exact
wire before startup. The only provider mutation is the bounded SandboxCreate.
"""
import asyncio
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import os
from pathlib import Path
import select
import signal
import stat
import sys
import time

from . import rust_modal_sandbox_rpc_v1 as rpc, rust_modal_sidecar_v1 as custody
from .native_checkpoint_frames import check_client_selection, check_workspace, verify_consumption
from .native_checkpoint_service import SOURCES, _start_ticks
from .olmo_native_readback import read_terminal
from .olmo_numerical_bootstrap import Original, StdinReceiver, read_task
from .olmo_numerical_wire import create as create_numerical
from .olmo_probe_wire import PARENT, PROBE, create as create_probe, validate_deployment
from .rust_modal_sandbox_sidecar_v1 import _root_descriptor

PROFILE = "olmo-gpu-probe-sidecar/2"
RELEASE = "olmo-gpu-probe-sender-release/1"
PUBLIC_RELEASE = "olmo-gpu-probe-sender-release/2"
REQUEST = "450f3416298f79e50b66a90ae959a6898ddfabbcb8154faa36c0102ecabf7e6d"


@dataclass(frozen=True)
class Selection:
    interpreter_path: str
    interpreter_sha256: str
    socket_path: str
    daemon_peer: tuple
    daemon_start_ticks: int
    expected_workspace_id: str
    expected_workspace_name: str
    expected_client_reference_sha256: str
    deployment_sha256: str
    generation: str
    deployment_raw: bytes
    reservation_nano_usd: int
    source_pins: tuple
    public_inspector_markers: tuple[str, str] | None = None

    @property
    def source_sha256(self):
        return {k: dict(self.source_pins)[k] for k in rpc.SOURCE_FILES}

    def validate(self):
        rpc.need(dict(self.source_pins) == source_hashes(public_inspector=self.public_inspector_markers is not None),
                 "source_mismatch")


def source_hashes(*, public_inspector=False):
    root = Path(__file__).parent
    names = SOURCES | {"olmo_probe_sender.py", "olmo_probe_wire.py", "olmo_guest_identity.py", "olmo_native_readback.py", "olmo_parent_anchor.py", "olmo_numerical_wire.py", "olmo_numerical_guest.py", "olmo_reader_workspace.py", "olmo_numerical_bootstrap.py", "native_checkpoint_service.py",
                       "rust_modal_sandbox_sidecar_v1.py"}
    if public_inspector:
        names |= {"olmo_public_inspector.py", "olmo_public_inspector_guest.py"}
    return {name: rpc.sha((root / name).read_bytes()) for name in sorted(names)}


def select_config(raw):
    c = rpc.decode(raw, rpc.MAX_CONFIG)
    rpc.need(rpc.record(c) == raw and set(c) == {"schema", "daemon_peer", "daemon_start_ticks", "socket_path", "release"}
             and c["schema"] == PROFILE)
    rel = c["release"]
    fields = {"schema","generation","deployment","deployment_sha256","expected_workspace_id",
              "expected_workspace_name","expected_client_reference_sha256","sender_sources","interpreter_path","interpreter_sha256"}
    public = rel["schema"] == PUBLIC_RELEASE
    if public:
        fields |= {"public_inspector_receipt", "public_inspector_marker_sha256s"}
    expected_schemas = (RELEASE, PUBLIC_RELEASE) if rel["deployment"].get("request_sha256") == PROBE else ("olmo-gpu-role-sender-release/1",)
    rpc.need(set(rel) == fields and rel["schema"] in expected_schemas and rpc.identifier(rel["generation"])
             and Path(rel["interpreter_path"]).is_absolute() and rpc.digest(rel["interpreter_sha256"]))
    peer, path = c["daemon_peer"], Path(c["socket_path"])
    rpc.need(type(peer) is list and len(peer) == 3 and all(type(i) is int and 0 < i < 2**31 for i in peer)
             and type(c["daemon_start_ticks"]) is int and c["daemon_start_ticks"] > 0
             and path.is_absolute() and str(path) == c["socket_path"] and ".." not in path.parts
             and len(os.fsencode(path)) < 100 and rpc.identifier(rel["expected_workspace_id"], "ac")
             and rpc.identifier(rel["expected_workspace_name"]) and rpc.digest(rel["expected_client_reference_sha256"]))
    deployment = rel["deployment"]
    reservation = deployment["reservation_nano_usd"]
    if deployment["schema"]=="olmo-gpu-stage-deployment/1":
        rpc.need(deployment["role"] in ("writer","read_update2","read_update3")
                 and "request_sha256" not in deployment and type(reservation) is int and reservation>0)
    else:
        validate_deployment(deployment, deployment["request_sha256"], reservation)
    rpc.need(deployment["workspace_id"] == rel["expected_workspace_id"]
             and rpc.sha(rpc.record(deployment)) == rel["deployment_sha256"])
    rpc.need(rel["sender_sources"] == source_hashes(public_inspector=public), "source_mismatch")
    markers = None
    if public:
        from .olmo_public_inspector import selected_markers
        markers = selected_markers(rel)
    return Selection(rel["interpreter_path"],rel["interpreter_sha256"],str(path), tuple(peer), c["daemon_start_ticks"], rel["expected_workspace_id"],
                     rel["expected_workspace_name"], rel["expected_client_reference_sha256"], rel["deployment_sha256"],
                     rel["generation"], rpc.record(deployment), reservation, tuple(rel["sender_sources"].items()), markers)


class ProbeReceiver:
    def __init__(self, selected, factory, current):
        self.selected = selected
        self.factory = factory
        self.current = current
        self.used = False
        self.created = None
        self.observed = None
        self.stdin = StdinReceiver(selected,factory,current)

    async def receive(self, raw, peer):
        s = self.selected
        self.current()
        rpc.need(peer == s.daemon_peer and not self.used, "duplicate_consumption")
        deployment = rpc.decode(s.deployment_raw)
        public = s.public_inspector_markers is not None
        max_create_bytes = 32768 if public else 16384
        if deployment["schema"] == "olmo-gpu-stage-deployment/1":
            max_create_bytes = 65536
        outer = rpc.decode(raw, max_create_bytes)
        rpc.need(rpc.record(outer) == raw and set(outer) == {"schema", "frame_base64", "ticket", "consumption",
                                                            "create", "task"}

                 and outer["create"] is None and outer["task"] is None)
        inner = rpc.unbase64(outer["frame_base64"], 24576 if public else 12288)
        frame, wire = rpc.request(inner)
        if public:
            rpc.need(len(wire) <= 12 * 1024)
        ticket = outer["ticket"]
        fields = {"authority_generation","execution_id","attempt_id","worker_id","claim_command_id","claim_head",
                  "consumption_command_id"}
        dep = deployment
        numerical=dep["schema"]=="olmo-gpu-stage-deployment/1"
        request_pin=ticket["request_sha256"] if numerical else dep["request_sha256"]
        resources={"deployment_sha256":s.deployment_sha256,"workspace_id":s.expected_workspace_id,
                   "request_sha256":request_pin,"reservation_nano_usd":s.reservation_nano_usd}
        effect={k:ticket[k] for k in fields}
        if numerical:
            rpc.need(outer["schema"]=="olmo-gpu-numerical-sidecar-request/1" and ticket["role"]==dep["role"]
                     and (ticket["role"]!="writer" or request_pin=="e2d58baaba67abe89f3c73d96a76bc3bbb4abeb8c573e4a5a21b11a9b771492d")
                     and all(rpc.digest(ticket[k]) for k in ("instrument_sha256","request_sha256","parent_tensor_sha256","runtime_sha256","publication_endpoint_sha256"))
                     and ticket["publication_endpoint_sha256"]==rpc.sha(rpc.record(dep["publication_endpoint"])))
            for k in ("role","instrument_sha256","parent_tensor_sha256","runtime_sha256","publication_endpoint_sha256"):resources[k]=ticket[k]
            prefix="olmo-"+ticket["role"]+"-start-"
            expected=create_numerical(dep,ticket["role"],effect,request_pin,ticket["parent_tensor_sha256"],ticket["runtime_sha256"])
        else:
            rpc.need(outer["schema"]=="olmo-gpu-probe-sidecar-request/1")
            prefix="olmo-parent-start-" if request_pin==PARENT else "olmo-probe-start-"
            if public:
                from .olmo_public_inspector import CONTRACT, create_public_probe
                resources["public_inspector_receipt"] = CONTRACT
                expected = create_public_probe(dep, effect, s.reservation_nano_usd, s.public_inspector_markers)
            else:
                expected=create_probe(dep,request_pin,effect,s.reservation_nano_usd)
        rpc.need(type(ticket) is dict and set(ticket)==fields|resources.keys() and all(ticket[k]==v for k,v in resources.items())
                 and effect["authority_generation"]==s.generation and rpc.digest(effect["claim_head"])
                 and all(rpc.identifier(v) for k,v in effect.items() if k!="claim_head")
                 and effect["consumption_command_id"]==prefix+effect["attempt_id"] and frame["phase"]=="create"
                 and all(frame[k]==effect[k] for k in ("authority_generation","attempt_id","worker_id","consumption_command_id"))
                 and wire==expected)
        consumption = outer["consumption"]
        receipt = consumption["receipt"]
        outcome = dict(receipt["outcome"])
        policy = outcome.pop("operating_policy_use", None)
        rpc.need(type(policy) is dict and set(policy) == {
            "schema_version","policy_id","policy_sha256","policy_current_version","execution_id","attempt_id",
            "worker_id","consumption_command_id"}
            and type(policy["schema_version"]) is int and policy["schema_version"] == 1
            and rpc.identifier(policy["policy_id"]) and rpc.digest(policy["policy_sha256"])
            and type(policy["policy_current_version"]) is int and policy["policy_current_version"] > 0
            and all(policy[k] == ticket[k] for k in ("execution_id","attempt_id","worker_id","consumption_command_id")))
        verify_consumption(consumption | {"receipt":receipt | {"outcome":outcome}}, "create", ticket, wire)
        rpc.need(frame["consumption_sequence"] == receipt["sequence"]
                 and frame["consumption_command_id"] == receipt["command_id"])
        deadline = frame["deadline_monotonic_ns"]
        check_client_selection(s, self.factory, deadline)
        # Coroutines cannot yield before setting this flag. Even an unknown or
        # lost provider response consumes the receiver for this effect.
        self.used = True
        account, original, client = {}, {}, None
        state, reason, sandbox = "unknown", "rpc_unknown", None
        try:
            async with asyncio.timeout_at(deadline / 1e9):
                client, api = await self.factory.open()
                msg = api.SandboxCreateRequest.FromString(wire)
                rpc.need(msg.SerializeToString(deterministic=True) == wire)
                await check_workspace(s, self.factory, client, api, deadline, account)
                self.current()
                answer = await rpc._one(client, api, "SandboxCreate", msg, deadline, original)
                state, sandbox, _, _, _ = rpc._projection("create", answer, msg, api)
                reason = state
        except rpc.SandboxRefusal as exc:
            if str(exc) in rpc.REASONS:
                reason = str(exc)
        except (Exception, asyncio.CancelledError):
            pass
        finally:
            if client is not None and not await custody._close_client(client):
                state, reason = "unknown", "cleanup_unknown"
        if time.monotonic_ns() >= deadline:
            state, reason = "unknown", "expired"
        if numerical and state=="created":
            self.created=(effect,receipt["sequence"],sandbox,original["response"]["sha256"])
        return {"schema":("olmo-gpu-numerical-create-original/1" if numerical else "olmo-gpu-probe-create-original/1"), "phase":"create", "frame_sha256":rpc.sha(inner),
                "deployment_sha256":s.deployment_sha256, "state":state, "reason":reason,
                "sandbox_id":sandbox if state == "created" else None, "task_id":None, "provider_status":None,
                "exit_code":None, "account":account, "operation":original}


    async def observe_task(self,query):
        result=await read_task(self.selected,self.factory,query,self.current)
        if result["ready"] and self.created is not None:
            effect,sequence,sandbox,ack=self.created
            rpc.need(query["sandbox_id"]==sandbox and query["create_reply_sha256"]==ack
                     and query["attempt_id"]==effect["attempt_id"] and query["consumption_sequence"]==sequence)
            from .modal_rpc import _sdk
            task=_sdk().SandboxGetTaskIdResponse.FromString(rpc.unbase64(result["task"]["response"]["raw_base64"],8192))
            original=Original(self.selected.generation,self.selected.deployment_sha256,effect["execution_id"],effect["attempt_id"],
                effect["worker_id"],effect["consumption_command_id"],sequence,sandbox,task.task_id,ack,result["task"]["response"]["sha256"])
            rpc.need(self.observed is None or self.observed==original)
            self.observed=original
        return result


async def serve(selected, factory):
    pid, daemon_uid, gid = selected.daemon_peer
    rpc.need(sys.platform == "linux" and os.getuid() == os.geteuid() != daemon_uid
             and os.getuid() > 0 and os.getgid() == os.getegid() == gid)
    selected.validate()
    binary = Path("/proc/self/exe").resolve(strict=True)
    rpc.need(str(binary) == selected.interpreter_path and rpc.sha(binary.read_bytes()) == selected.interpreter_sha256,
             "source_mismatch")
    rpc.need(rpc.client_reference(factory.token_id) == selected.expected_client_reference_sha256)
    loop, stopping = asyncio.get_running_loop(), asyncio.Event()
    pidfd = os.pidfd_open(pid)
    dfd = lock = sock = inode = server = None
    handlers = set()
    signals = []
    path = Path(selected.socket_path)
    try:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)

        def current():
            rpc.need(not stopping.is_set() and not poller.poll(0), "client_unavailable")

        current()
        rpc.need(_start_ticks(pid) == selected.daemon_start_ticks)
        loop.add_reader(pidfd, stopping.set)
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stopping.set)
            signals.append(sig)
        receiver = ProbeReceiver(selected, factory, current)

        async def handle(reader, writer):
            handler = asyncio.current_task()
            try:
                peer = custody.peer_credentials(writer.get_extra_info("socket"))
                current()
                rpc.need(peer == selected.daemon_peer and len(handlers) < 2)
                handlers.add(handler)
                async with asyncio.timeout(2):
                    size = int.from_bytes(await reader.readexactly(4), "big")
                    rpc.need(0 < size <= rpc.MAX_FRAME)
                    frame = await reader.readexactly(size)
                query = rpc.decode(frame,rpc.MAX_FRAME)
                if query.get("schema") == "olmo-native-readback-query/1":
                    rpc.need(frame == rpc.record(query))
                    result = rpc.record(await read_terminal(selected,factory,query,current))
                elif query.get("schema")=="olmo-native-task-query/1":
                    rpc.need(len(frame)<=4096 and frame==rpc.record(query))
                    result=rpc.record(await receiver.observe_task(query))
                elif query.get("schema")=="olmo-numerical-bootstrap-exchange/1":
                    rpc.need(receiver.observed is not None and frame==rpc.record(query))
                    result=rpc.record(await receiver.stdin.receive(query,receiver.observed))
                else:
                    result = rpc.record(await receiver.receive(frame, peer))
                writer.write(len(result).to_bytes(4, "big") + result)
                async with asyncio.timeout(2):
                    await writer.drain()
            except (Exception, asyncio.CancelledError):
                pass
            finally:
                try:
                    await custody._close_writer(writer)
                finally:
                    handlers.discard(handler)

        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        attrs = os.fstat(dfd)
        rpc.need(attrs.st_uid == os.geteuid() and attrs.st_gid == gid and stat.S_IMODE(attrs.st_mode) == 0o750
                 and os.readlink(f"/proc/self/fd/{dfd}") == str(path.parent))
        lock = custody._instance_lock(dfd, path.name)
        rpc.need(os.stat(path.parent, follow_symlinks=False) == os.fstat(dfd))
        sock, inode = custody._bind_socket(dfd, path.name)
        rpc.need(inode.st_gid == gid)
        server = await asyncio.start_unix_server(handle, sock=sock, limit=16384, backlog=2)
        sock = None
        current()
        await stopping.wait()
    finally:
        if server is not None:
            server.close()
        pending = tuple(handlers)
        for task in pending:
            task.cancel()
        try:
            if pending:
                async with asyncio.timeout(2):
                    await asyncio.gather(*pending, return_exceptions=True)
        finally:
            try:
                if dfd is not None:
                    await custody._cleanup_resources(server, None, dfd, inode, path.name)
            finally:
                if sock is not None:
                    sock.close()
                if lock is not None:
                    os.close(lock)
                for sig in signals:
                    loop.remove_signal_handler(sig)
                loop.remove_reader(pidfd)
                os.close(pidfd)


def main():
    rpc.need(sys.platform == "linux" and sys.flags.isolated and sys.flags.dont_write_bytecode
             and not sys.flags.optimize and len(sys.argv) == 4 and sys.argv[1:3] == ["3", "4"]
             and rpc.digest(sys.argv[3]))
    raw = _root_descriptor(3, rpc.MAX_CONFIG)
    rpc.need(rpc.sha(raw) == sys.argv[3])
    selected = select_config(raw)
    credentials = rpc.decode(_root_descriptor(4, 4096), 4096)
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8", PYTHONDONTWRITEBYTECODE="1")
    with redirect_stdout(custody._Quiet()), redirect_stderr(custody._Quiet()):
        try:
            factory = rpc.ProductionFactory(credentials)
        finally:
            credentials.clear()
        asyncio.run(serve(selected, factory))


if __name__ == "__main__":
    main()
