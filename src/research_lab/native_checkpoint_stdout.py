"""Bounded read-only stdout acquisition for an already owned native sandbox."""

import asyncio
from base64 import b64decode
from contextlib import aclosing
import json
import time

from . import rust_modal_sandbox_rpc_v1 as rpc
from .contracts import canonical_json, digest, require
from .modal_rpc import _sdk
from .native_checkpoint_frames import check_client_selection, check_deployment, check_workspace
from .native_checkpoint_sandbox import collection_evidence, create_original, stdout_request, validate_terminal
from .native_checkpoint_worker import bootstrap_inputs
from .rust_modal_sidecar_v1 import _close_client

MAX_FRAMES = 64
MAX_STREAM_BYTES = 32 * 1024


async def _frames(stream, api, task_id):
    originals = []
    remaining = MAX_STREAM_BYTES
    eof = False
    async for batch in stream:
        require(not eof and len(originals) < MAX_FRAMES and type(batch) is api.TaskLogsBatch,
                "Unexpected stdout frame")
        size = batch.ByteSize()
        require(0 < size <= remaining, "Stdout exceeds collection bound")
        require(not batch.task_id or batch.task_id == task_id, "Stdout names a different task")
        raw = batch.SerializeToString()
        require(len(raw) == size, "Stdout serialization size changed")
        originals.append(raw)
        remaining -= size
        eof = batch.eof
    require(eof, "Incomplete stdout stream")
    return tuple(originals)


async def acquire_stdout(config, factory, *, sandbox_id, task_id, deadline_monotonic_ns):
    """Read one stream on the installed client. IDs must come from Rust's owned attempt.

    The caller owns admission and custody. This function cannot accept a result,
    alter a reservation, or infer terminality from logs. A partial stream raises
    and must be observed again through the original attempt.
    """
    request_bytes = stdout_request(sandbox_id)
    rpc.need(rpc.identifier(task_id, "ta"))
    check_client_selection(config, factory, deadline_monotonic_ns)
    client = None
    try:
        async with asyncio.timeout_at(deadline_monotonic_ns / 1e9):
            client, api = await factory.open()
            token_original = {}
            await check_workspace(config, factory, client, api, deadline_monotonic_ns, token_original)
            rpc._check_client(client, api)
            method = client.stub.SandboxGetLogs
            rpc.need(method.client is client and method.server_url == rpc.ENDPOINT
                     and method.name == rpc.PREFIX + "SandboxGetLogs", "client_unavailable")
            rpc.need(time.monotonic_ns() < deadline_monotonic_ns, "expired")
            request = api.SandboxGetLogsRequest.FromString(request_bytes)
            async with aclosing(method.unary_stream(request)) as stream:
                frames = await _frames(stream, api, task_id)
    except BaseException:
        if client is not None:
            await _close_client(client)
        raise
    rpc.need(await _close_client(client), "cleanup_unknown")
    rpc.need(time.monotonic_ns() < deadline_monotonic_ns, "expired")
    return request_bytes, frames, {key: token_original[key] for key in ("request", "response")}


async def collect_owned_result(config, factory, *, spec, ticket, deployment, terminal_originals, deadline_monotonic_ns):
    """Read results using private IPC from the Rust Store and the selected admission.

    The serialized records only carry evidence. The installed caller must provide
    their original custody, admit the read, and retain the returned raw originals.
    """
    require(type(terminal_originals) is bytes and 0 < len(terminal_originals) <= 32 * 1024,
            "Terminal custody size")
    originals = json.loads(terminal_originals)
    require(type(originals) is dict
            and set(originals) == {"schema", "identity", "bootstrap", "terminal", "stdin_base64", "wait_base64"}
            and originals["schema"] == "sandbox-terminal-originals/1"
            and canonical_json(originals) == terminal_originals, "Terminal custody encoding")
    create_original(spec, ticket, deployment)
    check_deployment(config, deployment)
    stdin = b64decode(originals["stdin_base64"], validate=True)
    wait = b64decode(originals["wait_base64"], validate=True)
    wire = _sdk().SandboxStdinWriteRequest.FromString(stdin)
    packet = bootstrap_inputs(wire.input, digest(ticket), spec, deployment["worker_sha256"])
    require(originals["identity"] == {key: packet[key] for key in ("sandbox_id", "task_id")},
            "Rust identity and native bootstrap differ")
    phases = dict(stdin_original=stdin, bootstrap=originals["bootstrap"], terminal=originals["terminal"], wait_original=wait)
    validate_terminal(packet, **phases)
    request, frames, account = await acquire_stdout(config, factory, sandbox_id=packet["sandbox_id"],
        task_id=packet["task_id"], deadline_monotonic_ns=deadline_monotonic_ns)
    candidate = collection_evidence(spec, packet, **phases, log_request=request, log_batches=frames)
    return candidate, (request, frames, account)
