"""Recover a lost acknowledgement for the original, already-created file writer."""
import asyncio
import os
from pathlib import Path
import stat
import time
from types import SimpleNamespace

from . import catechism_calibration_observer as observer
from . import catechism_calibration_stage as transfer
from . import rust_modal_sandbox_rpc_v1 as rpc
from .contracts import digest, require
from .native_checkpoint_frames import check_workspace
from .rust_modal_sidecar_v1 import _close_client


async def reconcile(packet, deadline, factory, journal_root, name, expected_file):
    from . import catechism_calibration_wire as wire
    wire.create_bytes(packet["selection"])
    require(digest(packet["selection"]) == packet["request_sha256"], "Different original calibration selection")
    return await reconcile_checked_task(packet, deadline, factory, journal_root, name, expected_file)


async def reconcile_checked_task(packet, deadline, factory, journal_root, name, expected_file):
    """The caller validated the full original or mounted enrollment and the exact permitted file."""
    original_task = SimpleNamespace(selection_sha256=packet["request_sha256"],
                                    sandbox_id=packet["sandbox_id"], task_id=packet["task_id"])
    root = Path(journal_root).absolute()
    journal = root / ("calibration-" + packet["attempt_id"])
    for path in (root, journal):
        info = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "Expected this operator’s original private staging journal")
    stem = digest(name)
    for leaf in ("stage.lock", "owner.json", stem + ".intent", stem + ".writer", stem + ".receipt"):
        path = journal / leaf
        if leaf.endswith(".receipt") and not os.path.lexists(path):
            continue
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and not (info.st_mode & 0o022) and info.st_size <= 8192, "Unsafe retained file record")

    async def observe_status(writer_record):
        scope = SimpleNamespace(expected_workspace_id=packet["workspace_id"],
                                expected_workspace_name=packet["workspace_name"])
        observation = {"schema": "catechism-staged-file-observation/1", "writer_record": writer_record,
                       "staging_packet_sha256": digest(packet), "account": {}, "task": {}, "writer_wait": {}}
        until = min(int(deadline * 1e9), time.monotonic_ns() + rpc.MAX_LEASE_NS)

        def current():
            require(time.monotonic_ns() < until, "File writer observation expired")

        client = None
        try:
            async with asyncio.timeout_at(until / 1e9):
                current()
                client, api = await factory.open()
                await check_workspace(scope, factory, client, api, until, observation["account"])
                task = await observer._read(client, api, "task", rpc.prepare_read("task", packet["sandbox_id"], api=api),
                                            until, observation["task"], current)
                require(task.task_id == packet["task_id"], "Provider returned a different staging task")
                request = api.ContainerExecWaitRequest(exec_id=writer_record["writer"], timeout=0)
                raw = request.SerializeToString(deterministic=True)
                result = await observer._read(client, api, "file_writer", raw, until, observation["writer_wait"], current)
                current()
        finally:
            try:
                if client is not None:
                    require(await _close_client(client), "Could not verify the file recovery client closed")
            finally:
                observation["observed_unix_ns"] = time.time_ns()
                transfer._journal_file(journal / (stem + ".observation-" + digest(observation)), observation)
        return result

    return await transfer._reconcile_owned_writer(original_task, packet["request_sha256"], journal, name,
                                                  expected_file, observe_status)
