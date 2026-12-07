"""Read authenticated Modal observations for one Rust-consumed calibration.

Only the sandbox named by the successful create original in the held sender
journal is eligible. Rust owns phase acceptance, collection and settlement.
"""

import asyncio
import os
import stat
import time

from . import catechism_calibration_sender as sender
from . import catechism_result_stream as results
from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody
from .native_checkpoint_frames import check_client_selection, check_workspace
from .native_checkpoint_sandbox import stdout_request
from .rust_modal_sandbox_sidecar_v2 import MAX_READS

QUERY = "catechism-calibration-observer-query/1"
OBSERVATION = "catechism-calibration-observer-original/1"
MAX_FRAMES = 8192
MAX_WIRE = 2 * results.MAX_RESULT
MAX_REPLY = 32 * 1024**2
READS = {
    "task": ("SandboxGetTaskId", "SandboxGetTaskIdResponse"),
    "wait": ("SandboxWait", "SandboxWaitResponse"),
    "file_writer": ("ContainerExecWait", "ContainerExecWaitResponse"),
    "stdout": ("SandboxGetLogs", "TaskLogsBatch"),
}


def _original(value, maximum):
    data = rpc.unbase64(value["raw_base64"], maximum, empty=True)
    rpc.need(value == rpc.raw_object(data))
    return data


def _owner(selected, fd, raw):
    q = rpc.decode(raw, 65536)
    rpc.need(
        rpc.record(q) == raw
        and set(q)
        == {
            "schema",
            "ticket",
            "consumption",
            "create_original_sha256",
            "sandbox_id",
            "expected_task_id",
            "deadline_monotonic_ns",
        }
        and q["schema"] == QUERY
        and rpc.record(q["ticket"]) == selected.ticket_bytes
        and rpc.digest(q["create_original_sha256"])
        and rpc.identifier(q["sandbox_id"], "sb")
        and (q["expected_task_id"] is None or rpc.identifier(q["expected_task_id"], "ta"))
    )
    t = q["ticket"]
    receipt = sender._consumption(selected, q["consumption"], t)
    file_fd = os.open(
        t["attempt_id"] + ".result", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd
    )
    with os.fdopen(file_fd, "rb") as f:
        info = os.fstat(f.fileno())
        rpc.need(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_nlink == 1
            and 0 < info.st_size <= rpc.MAX_FRAME
        )
        original = f.read(info.st_size + 1)
    rpc.need(len(original) == info.st_size and rpc.sha(original) == q["create_original_sha256"])
    created = rpc.decode(original)
    bindings = dict(
        authority_generation=t["authority_generation"],
        execution_id=t["execution_id"],
        attempt_id=t["attempt_id"],
        calibration_ticket_sha256=t["calibration_ticket_sha256"],
        policy_sha256=receipt["outcome"]["operating_policy_use"]["policy_sha256"],
        policy_intent_sha256=selected.policy_intent_sha256,
        selection_sha256=t["request_sha256"],
        sender_selection_sha256=rpc.sha(selected.release),
        create_request_sha256=rpc.sha(selected.wire),
        consumption_command_id=receipt["command_id"],
        consumption_sequence=receipt["sequence"],
        consumption_request_hash=receipt["request_hash"],
        consumption_head=receipt["head"],
        sandbox_id=q["sandbox_id"],
    )
    rpc.need(
        created["schema"] == sender.RESULT
        and created["state"] == "created"
        and created["create_intent_recorded"] is True
        and created["verified_workspace_id"] == selected.expected_workspace_id
        and all(created[k] == v for k, v in bindings.items())
    )
    op = created["operation"]
    rpc.need(
        op["method"] == "SandboxCreate"
        and op["rpc_entered"] is True
        and _original(op["request"], rpc.MAX_PREPARED) == selected.wire
    )
    ack = _original(op["response"], rpc.MAX_RESPONSE)
    rpc.need(rpc._sdk().SandboxCreateResponse.FromString(ack).sandbox_id == q["sandbox_id"])
    bindings.update(
        create_original_sha256=rpc.sha(original),
        create_response_sha256=rpc.sha(ack),
        query_sha256=rpc.sha(raw),
    )
    return q, bindings


async def _read(client, api, phase, request, deadline, original, current, task_id=None):
    """A single bounded gRPC read on the SDK's authenticated channel, with original protobuf payloads."""
    method_name, kind = READS[phase]
    response_type = getattr(api, kind)
    message = getattr(api, method_name + "Request").FromString(request)
    rpc.need(message.SerializeToString(deterministic=True) == request)
    original.update(method=method_name, request=rpc.raw_object(request), stream_complete=False)
    is_logs = phase == "stdout"
    if is_logs:
        original.update(frames=[], eof=False)
    else:
        original["response"] = None
    rpc._check_client(client, api)
    current()
    wrapper = getattr(client.stub, method_name)
    rpc.need(
        wrapper.client is client
        and wrapper.server_url == rpc.ENDPOINT
        and wrapper.name == rpc.PREFIX + method_name
    )
    method = wrapper.wrapped_method
    rpc.need(
        method.name == wrapper.name
        and method.request_type is type(message)
        and method.reply_type is response_type
    )
    method.channel = await client._get_channel(wrapper.server_url)
    left = (deadline - time.monotonic_ns()) / 1e9
    rpc.need(0 < left <= rpc.MAX_LEASE_NS / 1e9, "expired")
    count, allowance, observed = 0, MAX_WIRE if is_logs else 8192, None
    async with method.open(timeout=left, metadata=None) as stream:
        current()
        await stream.send_message(message, end=True)
        await stream.recv_initial_metadata()
        # Use grpclib's own per-stream cancellation wrapper. The length prefix
        # lets us reject an excessive payload before asking the stream for it.
        with stream._wrapper:
            while True:
                header = await stream._stream.recv_data(5)
                if not header:
                    break
                rpc.need(len(header) == 5 and header[0] == 0)
                size = int.from_bytes(header[1:], "big")
                rpc.need(size <= allowance and count < (MAX_FRAMES if is_logs else 1))
                if is_logs:
                    rpc.need(size > 0 and not original["eof"])
                data = bytes(await stream._stream.recv_data(size))
                rpc.need(len(data) == size and time.monotonic_ns() < deadline)
                allowance -= size
                count += 1
                packet = rpc.raw_object(data)
                if is_logs:
                    original["frames"].append(packet)
                else:
                    original["response"] = packet
                observed = response_type.FromString(data)
                if is_logs:
                    rpc.need(
                        observed.task_id in ("", task_id)
                        and all(
                            item.file_descriptor
                            in (api.FILE_DESCRIPTOR_UNSPECIFIED, api.FILE_DESCRIPTOR_STDOUT)
                            for item in observed.items
                        )
                    )
                    original["eof"] = observed.eof
        # Require positive trailer verification even if the HTTP/2 connection
        # closes after sending the last payload.
        await stream.recv_trailing_metadata()
    rpc.need(count > 0 and (not is_logs or original["eof"]))
    current()
    original["stream_complete"] = True
    return observed


async def observe(receiver, raw):
    """Run one bounded read on the already acquired coordinator peer; return private originals."""
    receiver.check()
    rpc.need(
        receiver.daemon is not None
        and receiver.peer is not None
        and receiver.peer[0] == receiver.daemon.main_pid
    )
    query, bindings = _owner(receiver.rpc, receiver.journal_fd, raw)
    deadline = query["deadline_monotonic_ns"]
    check_client_selection(receiver.rpc, receiver.factory, deadline)
    rpc.need(receiver.reads < MAX_READS)
    receiver.reads += 1
    output = dict(
        schema=OBSERVATION,
        **bindings,
        account={},
        task={},
        wait={},
        stdout={},
        verified_workspace_id=None,
        task_id=None,
        state="unknown",
    )
    phase, client = "open", None
    try:
        async with asyncio.timeout_at(deadline / 1e9):
            client, api = await receiver.factory.open()
            phase = "account"
            await check_workspace(receiver.rpc, receiver.factory, client, api, deadline, output["account"])
            output["verified_workspace_id"] = receiver.rpc.expected_workspace_id
            phase = "task"
            sandbox = query["sandbox_id"]
            task = await _read(
                client,
                api,
                phase,
                rpc.prepare_read("task", sandbox, api=api),
                deadline,
                output[phase],
                receiver.check,
            )
            requested_task = query["expected_task_id"]
            task_id = task.task_id
            if task_id:
                rpc.need(
                    rpc.identifier(task_id, "ta") and (requested_task is None or task_id == requested_task)
                )
                output["task_id"] = task_id
            if not task_id:
                rpc.need(requested_task is None and not task.HasField("task_result"))
                output["state"] = "task_pending"
            elif requested_task is None:
                output["state"] = "task_finished" if task.task_result.status else "task_observed"
            else:
                phase = "wait"
                wait = await _read(
                    client,
                    api,
                    phase,
                    rpc.prepare_read("status", sandbox, api=api),
                    deadline,
                    output[phase],
                    receiver.check,
                )
                status = wait.result.status
                rpc.need(status in api.GenericResult.GenericStatus.values())
                if status == api.GenericResult.GENERIC_STATUS_UNSPECIFIED:
                    output["state"] = "pending"
                elif status != api.GenericResult.GENERIC_STATUS_SUCCESS or wait.result.exitcode != 0:
                    output["state"] = "terminal_unsuccessful"
                else:
                    rpc.need(
                        task.task_result.status in (0, api.GenericResult.GENERIC_STATUS_SUCCESS)
                        and task.task_result.exitcode == 0
                    )
                    phase = "stdout"
                    await _read(
                        client,
                        api,
                        phase,
                        stdout_request(sandbox),
                        deadline,
                        output[phase],
                        receiver.check,
                        task_id=task_id,
                    )
                    output["state"] = "stdout_observed"
            receiver.check()
    except (Exception, asyncio.CancelledError):
        output.update(state="unknown", failure_phase=phase)
    finally:
        if client is not None and not await custody._close_client(client):
            output.update(state="unknown", failure_phase="close")
    if time.monotonic_ns() >= deadline:
        output.update(state="unknown", failure_phase="deadline")
    return output
