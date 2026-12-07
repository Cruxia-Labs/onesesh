"""Read-only observation of one sandbox selected by the native consumed start."""
import asyncio
from contextlib import aclosing
import time

from . import rust_modal_sandbox_rpc_v1 as rpc
from .native_checkpoint_frames import check_client_selection, check_workspace
from .native_checkpoint_sandbox import stdout_request
from .rust_modal_sidecar_v1 import _close_client


async def _logs(client, api, sandbox, task, fd, maximum, deadline):
    method = client.stub.SandboxGetLogs
    rpc.need(method.client is client and method.server_url == rpc.ENDPOINT
             and method.name == rpc.PREFIX + "SandboxGetLogs", "client_unavailable")
    msg = api.SandboxGetLogsRequest.FromString(stdout_request(sandbox))
    msg.file_descriptor = fd
    raw = msg.SerializeToString(deterministic=True)
    rows, size, output, eof = [], 0, 0, False
    async with aclosing(method.unary_stream(msg)) as stream:
        async for batch in stream:
            rpc.need(type(batch) is api.TaskLogsBatch and len(rows) < 256 and not eof
                     and time.monotonic_ns() < deadline)
            length = batch.ByteSize()
            rpc.need(0 < length <= maximum + 65536 - size and (not batch.task_id or batch.task_id == task))
            for item in batch.items:
                rpc.need(item.file_descriptor in (api.FILE_DESCRIPTOR_UNSPECIFIED, fd)
                         and (not item.data or batch.task_id == task))
                output += len(item.data.encode("utf-8"))
                rpc.need(output <= maximum)
            original = batch.SerializeToString()
            rpc.need(length == len(original))
            rows.append(rpc.raw_object(original))
            size += length
            eof = batch.eof
    rpc.need(rows and eof)
    return {"request":rpc.raw_object(raw), "frames":rows}


async def read_terminal(selection, factory, query, current):
    rpc.need(set(query) == {"schema","generation","attempt_id","consumption_sequence","deployment_sha256",
                            "create_reply_sha256","sandbox_id","deadline_monotonic_ns"}
             and query["schema"] == "olmo-native-readback-query/1" and query["generation"] == selection.generation
             and query["deployment_sha256"] == selection.deployment_sha256
             and rpc.digest(query["create_reply_sha256"]) and rpc.identifier(query["attempt_id"])
             and type(query["consumption_sequence"]) is int and query["consumption_sequence"] > 0
             and rpc.identifier(query["sandbox_id"],"sb"))
    sandbox, deadline = query["sandbox_id"], query["deadline_monotonic_ns"]
    check_client_selection(selection,factory,deadline)
    current()
    client, account, task_op, wait_op = None, {}, {}, {}
    data = {"schema":"olmo-native-readback-original/1","query_sha256":rpc.sha(rpc.record(query)),
            "account":account,"task":task_op,"wait":wait_op,"stdout":None,"stderr":None,"complete":False}
    phase = "open_client"
    try:
        async with asyncio.timeout_at(deadline / 1e9):
            client, api = await factory.open()
            phase = "account"
            await check_workspace(selection,factory,client,api,deadline,account)
            phase = "sender_check"
            current()
            phase = "task"
            get = api.SandboxGetTaskIdRequest.FromString(rpc.prepare_read("task",sandbox,api=api))
            task = await rpc._one(client,api,"SandboxGetTaskId",get,deadline,task_op)
            rpc.need(task.HasField("task_id") and rpc.identifier(task.task_id,"ta"))
            phase = "wait"
            wait = api.SandboxWaitRequest.FromString(rpc.prepare_read("status",sandbox,api=api))
            terminal = await rpc._one(client,api,"SandboxWait",wait,deadline,wait_op)
            rpc.need(terminal.HasField("result") and terminal.result.status == api.GenericResult.GENERIC_STATUS_SUCCESS
                     and terminal.result.exitcode == 0)
            phase = "stderr"
            data["stderr"] = await _logs(client,api,sandbox,task.task_id,api.FILE_DESCRIPTOR_STDERR,65536,deadline)
            phase = "stdout"
            data["stdout"] = await _logs(client,api,sandbox,task.task_id,api.FILE_DESCRIPTOR_STDOUT,1024*1024,deadline)
            phase = "sender_check"
            current()
            data["complete"] = True
    except (Exception,asyncio.CancelledError):
        # Retain only a fixed protocol phase. SDK exception text can include private inputs.
        data["failure_phase"] = phase
    finally:
        if client is not None and not await _close_client(client):
            data["complete"] = False
            data.setdefault("failure_phase", "close_client")
    if time.monotonic_ns() >= deadline:
        data["complete"] = False
        data.setdefault("failure_phase", "deadline")
    return data
