"""Supervised file handoff to the one calibration task identified by the authenticated lab."""
import asyncio
import hashlib
import os
from pathlib import Path
import stat
import time
from types import SimpleNamespace

from . import catechism_calibration_stage as transfer
from . import catechism_calibration_contract as contract
from . import catechism_calibration_wire as wire
from . import rust_modal_sandbox_rpc_v1 as rpc
from .contracts import digest, require
from .native_checkpoint_frames import check_workspace
from .rust_modal_sidecar_v1 import _close_client

SCHEMA = "catechism-calibration-staging/1"
FIELDS = frozenset((
    "schema", "generation", "investigation_id", "attempt_id", "execution_id", "ticket_sha256",
    "request_sha256", "selection", "app_id", "sandbox_create_sha256", "sandbox_id", "task_id",
    "workspace_id", "workspace_name", "start_issued_unix_seconds", "server_unix_seconds", "expires_unix_seconds",
))


def _validate(packet, investigation, attempt):
    replacement = type(packet) is dict and packet.get("schema") == "catechism-calibration-staging/2"
    require(type(packet) is dict and set(packet) == FIELDS | ({"replacement"} if replacement else set())
            and (replacement or packet["schema"] == SCHEMA),
            "Invalid coordinator staging packet")
    spec = packet["selection"]
    require(packet["investigation_id"] == investigation and rpc.identifier(investigation)
            and packet["attempt_id"] == attempt and rpc.identifier(packet["generation"])
            and packet["app_id"] == wire.APP and rpc.identifier(packet["sandbox_id"], "sb")
            and rpc.identifier(packet["task_id"], "ta") and rpc.identifier(packet["workspace_id"], "ac")
            and rpc.identifier(packet["workspace_name"]) and rpc.digest(packet["ticket_sha256"]),
            "Different staging investigation, worker or workspace")
    request = wire.create_bytes(spec)
    if replacement:
        contract.verify_replacement_selection(packet["replacement"], attempt_id=attempt, ticket_sha256=packet["ticket_sha256"])
        require(spec["attempt_id"] != attempt, "Replacement cannot reuse original attempt")
    else:
        require(spec["attempt_id"] == attempt, "Different original attempt")
    require(spec["execution_id"] == packet["execution_id"]
            and digest(spec) == packet["request_sha256"]
            and hashlib.sha256(request).hexdigest() == packet["sandbox_create_sha256"],
            "Different calibration selection or sandbox request")
    start, server, end = (packet[k] for k in ("start_issued_unix_seconds", "server_unix_seconds", "expires_unix_seconds"))
    require(all(type(n) is int for n in (start, server, end)) and 0 < start <= server < end == start + wire.TIMEOUT,
            "Invalid original server lifetime")


def _deadline(packet, before):
    # Use both the server's elapsed time and this workstation's wall clock. Starting
    # the relative bound before the HTTP GET includes transport delay. The server
    # reports integer seconds, so account for the unresolved fraction.
    now = time.monotonic()
    end = packet["expires_unix_seconds"]
    deadline = min(before + end - packet["server_unix_seconds"] - 1, now + end - time.time())
    require(0 < deadline - now <= wire.TIMEOUT, "The original calibration lifetime has expired")
    return deadline


def _journal(root, packet):
    root = Path(root)
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Expected this operator's existing private staging root")
    # All resumes from this installation rendezvous at the same journal. The
    # first transferred bundle file is also exclusively published in the guest.
    journal = root / ("calibration-" + packet["attempt_id"])
    journal.mkdir(mode=0o700, exist_ok=True)
    info = journal.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "Unexpected retained staging journal")
    return journal


def selected_packet(lab, investigation_id, attempt_id, expected_workspace, expected_request_sha256):
    before = time.monotonic()
    packet = lab.calibration_staging_packet(investigation_id, attempt_id)
    _validate(packet, investigation_id, attempt_id)
    if expected_workspace is not None:
        require((packet["workspace_id"], packet["workspace_name"]) == expected_workspace,
                "Coordinator task belongs to another workspace")
    if expected_request_sha256 is not None:
        from .catechism_calibration_contract import require_enrolled_worker
        require(rpc.digest(expected_request_sha256) and packet["request_sha256"] == expected_request_sha256,
                "Coordinator task belongs to another calibration request")
        require_enrolled_worker(packet["selection"])
    return packet, _deadline(packet, before)


async def stage_committed(lab, *, investigation_id, attempt_id, factory, bundle, launcher, journal_root,
                          public_cache=None, expected_workspace=None, expected_request_sha256=None, overlap_cached=False):
    """Send permitted files to the authenticated coordinator's original, still-live task.

    Preserve journal_root between calls. Any original unreceipted writer requires
    reconciliation. Credentials stay with the local factory and are never serialized.
    """
    packet, deadline = selected_packet(lab, investigation_id, attempt_id, expected_workspace, expected_request_sha256)
    journal = _journal(journal_root, packet)
    workspace = SimpleNamespace(expected_workspace_id=packet["workspace_id"],
                                expected_workspace_name=packet["workspace_name"])
    async with asyncio.timeout(deadline - time.monotonic()):
        client, api = await factory.open()
        try:
            # Read token/workspace identity using the enrolled SDK endpoint once.
            ns = min(time.monotonic_ns() + rpc.MAX_LEASE_NS, int(deadline * 1_000_000_000))
            await check_workspace(workspace, factory, client, api, ns, {})
            sender = transfer.ModalFileSender.from_committed_task(client, packet, deadline)
            options = {"overlap_cached": True} if overlap_cached else {}
            return await transfer.stage(sender, packet["selection"], bundle, launcher, journal,
                                        public_cache=public_cache, **options)
        finally:
            require(await _close_client(client), "Could not verify the staging client closed; inspect the original journal")
