"""One original task lookup and a separately consumed, one-use numerical stdin write.

The selected Rust process owns the authenticated Unix connection. Only Rust can
issue the immutable bootstrap receipt after obtaining the publication scope.
"""
import asyncio
from dataclasses import dataclass
import time

from . import rust_modal_sandbox_rpc_v1 as rpc
from .native_checkpoint_frames import check_client_selection, check_workspace, verify_consumption
from .rust_modal_sidecar_v1 import _close_client


async def read_task(selected, factory, query, current):
    fields = {"schema","deployment_sha256","generation","attempt_id","consumption_sequence",
              "sandbox_id","create_reply_sha256","deadline_monotonic_ns"}
    rpc.need(set(query) == fields and query["schema"] == "olmo-native-task-query/1"
             and query["generation"] == selected.generation and query["deployment_sha256"] == selected.deployment_sha256
             and rpc.identifier(query["attempt_id"]) and rpc.identifier(query["sandbox_id"],"sb")
             and rpc.digest(query["create_reply_sha256"]) and type(query["consumption_sequence"]) is int
             and query["consumption_sequence"] > 0)
    deadline = query["deadline_monotonic_ns"]
    check_client_selection(selected,factory,deadline)
    current()
    account, task, client = {}, {}, None
    result = {"schema":"olmo-native-task-original/1","query_sha256":rpc.sha(rpc.record(query)),
              "account":account,"task":task,"ready":False}
    try:
        async with asyncio.timeout_at(deadline/1e9):
            client, api = await factory.open()
            await check_workspace(selected,factory,client,api,deadline,account)
            current()
            request = api.SandboxGetTaskIdRequest.FromString(rpc.prepare_read("task",query["sandbox_id"],api=api))
            observed = await rpc._one(client,api,"SandboxGetTaskId",request,deadline,task)
            rpc.need(observed.HasField("task_id") and rpc.identifier(observed.task_id,"ta")
                     and (not observed.HasField("task_result") or observed.task_result.status == 0))
            result["ready"] = True
    except (Exception,asyncio.CancelledError):
        pass
    finally:
        if client is not None and not await _close_client(client):
            result["ready"] = False
    if time.monotonic_ns() >= deadline:
        result["ready"] = False
    return result


@dataclass(frozen=True)
class Original:
    generation: str
    deployment_sha256: str
    execution_id: str
    attempt_id: str
    worker_id: str
    consumption_command_id: str
    consumption_sequence: int
    sandbox_id: str
    task_id: str
    create_reply_sha256: str
    task_response_sha256: str


class StdinReceiver:
    def __init__(self, selected, factory, current):
        self.selected, self.factory, self.current = selected, factory, current
        self.used = False

    async def receive(self, outer, original):
        """The caller derives Original from this peer's prior physical observations."""
        rpc.need(type(original) is Original and not self.used and set(outer)=={
            "schema","frame_base64","ticket","consumption","packet_base64","packet_sha256",
            "sandbox_id","task_id","create_reply_sha256","task_response_sha256"}
            and outer["schema"]=="olmo-numerical-bootstrap-exchange/1")
        self.current()
        s = self.selected
        rpc.need(original.generation==s.generation and original.deployment_sha256==s.deployment_sha256
                 and all(outer[k]==getattr(original,k) for k in ("sandbox_id","task_id","create_reply_sha256","task_response_sha256")))
        ticket = outer["ticket"]
        rpc.need(set(ticket)=={"authority_generation","execution_id","attempt_id","worker_id","consumption_command_id",
                              "consumption_sequence","deployment_sha256"}
                 and ticket["authority_generation"]==original.generation
                 and all(ticket[k]==getattr(original,k) for k in ticket if k!="authority_generation"))
        raw = rpc.unbase64(outer["packet_base64"],768*1024)
        rpc.need(rpc.sha(raw)==outer["packet_sha256"])
        # The Rust daemon retains the exact sealed secret-bearing packet privately.
        # Frame the bytes here once. The guest requires exactly one complete packet and EOF.
        payload=len(raw).to_bytes(4,"big")+raw
        inner=rpc.unbase64(outer["frame_base64"],rpc.MAX_FRAME)
        header,wire=rpc.request(inner)
        expected_command="olmo-stdin-"+original.attempt_id
        rpc.need(header["phase"]=="bootstrap" and header["authority_generation"]==original.generation
                 and header["attempt_id"]==original.attempt_id and header["worker_id"]==original.worker_id
                 and header["consumption_command_id"]==expected_command)
        cmd, receipt=outer["consumption"]["command"],outer["consumption"]["receipt"]
        verify_consumption(outer["consumption"],"bootstrap",ticket,wire,raw)
        rpc.need(cmd["command_id"]==expected_command and header["consumption_sequence"]==receipt["sequence"]>original.consumption_sequence)
        deadline=header["deadline_monotonic_ns"]
        check_client_selection(s,self.factory,deadline)
        from .modal_rpc import _sdk
        api=_sdk()
        msg=api.SandboxStdinWriteRequest(sandbox_id=original.sandbox_id,input=payload,index=1,eof=True)
        rpc.need(msg.SerializeToString(deterministic=True)==wire)
        self.used=True
        account, check, op, client = {}, {}, {}, None
        answer={"schema":"olmo-numerical-bootstrap-original/1","frame_sha256":rpc.sha(inner),"account":account,
                "task":check,"operation":op,"acknowledged":False}
        try:
            async with asyncio.timeout_at(deadline/1e9):
                client,api=await self.factory.open()
                await check_workspace(s,self.factory,client,api,deadline,account)
                query=api.SandboxGetTaskIdRequest.FromString(rpc.prepare_read("task",original.sandbox_id,api=api))
                observed=await rpc._one(client,api,"SandboxGetTaskId",query,deadline,check)
                rpc.need(observed.HasField("task_id") and observed.task_id==original.task_id
                         and (not observed.HasField("task_result") or observed.task_result.status==0))
                self.current()
                response=await rpc._one(client,api,"SandboxStdinWrite",msg,deadline,op)
                rpc.need(response.SerializeToString()==b"")
                answer["acknowledged"]=True
        except (Exception,asyncio.CancelledError):
            pass
        finally:
            if client is not None and not await _close_client(client):
                answer["acknowledged"]=False
        if time.monotonic_ns()>=deadline:
            answer["acknowledged"]=False
        return answer
