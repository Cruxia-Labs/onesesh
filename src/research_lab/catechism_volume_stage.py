"""Stage the numerical code on an existing Qwen sandbox with a verified, read-only parent volume."""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace

from . import catechism_calibration_file_recovery as recovery
from . import catechism_calibration_stage as transfer
from . import catechism_calibration_staging as staging
from . import catechism_calibration_wire as wire
from . import rust_modal_sandbox_rpc_v1 as rpc
from .catechism_calibration_contract import require_enrolled_worker
from .catechism_calibration_operator import ProfileFactory, _journal_entry
from .contracts import canonical_json, digest, require
from .native_checkpoint_frames import check_workspace
from .rust_modal_sidecar_v1 import _close_client

SCHEMA = "catechism-qwen-mounted-staging/1"
PAIR_FIELDS = {"schema", "decision_sha256", "generation", "investigation_id", "volume_id", "seed_original_sha256"}


def _role_ids(pair, role):
    tag = digest(dict(schema="catechism-qwen-mounted-job/1", pair_sha256=digest(pair), role=role))
    return "exec_" + tag, "attempt_" + tag


def _checked_receipts(packet, report_sha256):
    verify, consume, task = (packet[k] for k in ("verification_receipt", "consumption_receipt", "task_receipt"))
    require(type(verify) is dict and set(verify) == {"command_id", "head", "sequence", "report_sha256"}
            and all(type(r) is dict and set(r) == {"command_id", "head", "sequence"} for r in (consume, task)),
            "Missing authenticated verification or task receipt")
    verify_attempt = _role_ids(packet["pair"], "verify")[1]
    verify_cmd = "cx-calibration-" + hashlib.sha256(verify_attempt.encode()).hexdigest()
    require(verify["command_id"] == verify_cmd and verify["report_sha256"] == report_sha256
            and all(rpc.digest(r["head"]) and type(r["sequence"]) is int for r in (verify, consume, task))
            and len({verify["head"], consume["head"], task["head"]}) == 3
            and 0 < verify["sequence"] < consume["sequence"] < task["sequence"]
            and rpc.identifier(consume["command_id"])
            and task["command_id"] == "calibration-task-" + hashlib.sha256(packet["attempt_id"].encode()).hexdigest(),
            "Verified result must precede the numerical task")


def checked_packet(packet, manifest, verification, *, investigation, attempt, workspace, expected_request):
    from . import catechism_volume_calibration as mounted
    require(type(packet) is dict and set(packet) == staging.FIELDS | {"pair", "verification_receipt", "task_receipt", "consumption_receipt"}
            and packet["schema"] == SCHEMA, "Invalid mounted staging packet")
    selected, pair = packet["selection"], packet["pair"]
    require(type(selected) is dict and selected.get("role") == "calibrate"
            and type(pair) is dict and set(pair) == PAIR_FIELDS and pair["schema"] == "catechism-qwen-mounted-pair/1"
            and rpc.digest(pair["decision_sha256"]) and rpc.digest(pair["seed_original_sha256"])
            and pair["volume_id"] == selected["volume_id"] and pair["generation"] == packet["generation"]
            and pair["investigation_id"] == packet["investigation_id"] == investigation,
            "Different mounted investigation or seeded volume")
    execution, owned_attempt = _role_ids(pair, "calibrate")
    require(packet["execution_id"] == execution and packet["attempt_id"] == owned_attempt == attempt
            and packet["app_id"] == wire.APP and rpc.digest(packet["ticket_sha256"])
            and all(rpc.identifier(packet[k]) for k in ("generation", "investigation_id"))
            and rpc.identifier(packet["sandbox_id"], "sb") and rpc.identifier(packet["task_id"], "ta")
            and rpc.identifier(packet["workspace_id"], "ac") and rpc.identifier(packet["workspace_name"])
            and (packet["workspace_id"], packet["workspace_name"]) == workspace, "Different calibration owner or task")
    science = selected["science"]
    require_enrolled_worker(science)
    report_sha256 = mounted.validate_verification(verification, selected["volume_id"], science, manifest)
    _checked_receipts(packet, report_sha256)
    rebuilt = mounted.selection("calibrate", selected["volume_id"], science, manifest, verification=report_sha256)
    require(selected == rebuilt and selected["verification_sha256"] == report_sha256
            and digest(selected) == packet["request_sha256"] == expected_request
            and hashlib.sha256(mounted.create_bytes(selected, manifest)).hexdigest() == packet["sandbox_create_sha256"],
            "Mounted request, verification or sandbox definition differs")
    start, issued, end = (packet[k] for k in ("start_issued_unix_seconds", "server_unix_seconds", "expires_unix_seconds"))
    require(all(type(i) is int for i in (start, issued, end)) and 0 < start <= issued < end == start + wire.TIMEOUT,
            "Invalid enrolled worker lifetime")
    return selected


def _inputs(bundle, launcher, science):
    rows, _ = transfer._selection_files(bundle, science)
    launch = transfer._pinned_manifest(launcher, science["launcher_sha256"], 49152)
    return rows, launch


def _expected(rows, launch, science_sha256):
    return {**rows, "launch.py": {"size_bytes": len(launch), "sha256": hashlib.sha256(launch).hexdigest()},
            ".ready-" + science_sha256: {"size_bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()}}


async def _stage_code(sender, binding, journal, bundle, rows, launch, science_sha256):
    async with transfer._staging_writes(sender, binding, journal) as (owner, pending, put):
        await transfer._stage_bundle(bundle, rows, pending, put)
        await transfer._publish_launcher(launch, science_sha256, pending, put)
        return owner


def _read_state(journal, expected, owner):
    confirmed, uncertain = [], []
    previous = _journal_entry(journal / "owner.json") if journal.is_dir() else None
    require(previous in (None, owner, {}), "Different original staging owner")
    for name, row in expected.items():
        prefix = journal / digest(name)
        intent = _journal_entry(prefix.with_suffix(".intent"))
        receipt = _journal_entry(prefix.with_suffix(".receipt"))
        if intent is None and receipt is None:
            continue
        require(previous == owner and intent in ({}, {**owner, "path": name, **row}), "Changed file identity")
        if receipt:
            require(receipt["intent"] == intent and rpc.identifier(receipt["writer"]), "Different writer receipt")
            confirmed.append(name)
        else:
            uncertain.append(name)
    return {"completed": len(confirmed), "total": len(expected), "completed_bytes": sum(expected[n]["size_bytes"] for n in confirmed),
            "pending_receipts": uncertain, "ready": len(confirmed) == len(expected)}


async def run(args):
    before = time.monotonic()
    packet_raw = transfer._pinned_manifest(args.packet, args.packet_sha256, 65536)
    packet = json.loads(packet_raw)
    require(canonical_json(packet) == packet_raw and type(packet.get("selection")) is dict,
            "Expected canonical packet exported from the authenticated Ohio operator")
    manifest = transfer._pinned_manifest(args.bundle / "input-manifest.json", wire.PUBLIC_MANIFEST, 65536)
    verification = transfer._pinned_manifest(args.verification, packet["selection"]["verification_sha256"], 65536)
    workspace = (args.workspace_id, args.workspace_name)
    selected = checked_packet(packet, manifest, verification, investigation=args.investigation_id, attempt=args.attempt_id,
                              workspace=workspace, expected_request=args.request_sha256)
    science_sha256 = digest(selected["science"])
    rows, launch = _inputs(args.bundle, args.launcher, selected["science"])
    expected = _expected(rows, launch, science_sha256)
    journal = args.journal_root / ("calibration-" + packet["attempt_id"])
    if args.action == "status":
        owner = dict(selection=packet["request_sha256"], sandbox_id=packet["sandbox_id"], task_id=packet["task_id"])
        return {**owner, **_read_state(journal, expected, owner), "expires_unix_seconds": packet["expires_unix_seconds"]}
    require(args.journal_root.resolve(strict=True) == args.journal_root.absolute(), "Linked private staging root")
    journal = staging._journal(args.journal_root, packet)
    deadline = staging._deadline(packet, before)
    factory = ProfileFactory(args.modal_config, args.modal_profile, args.client_reference_sha256)
    if args.action == "reconcile":
        require(args.file in expected, "File is not an enrolled code input")
        return await recovery.reconcile_checked_task(packet, deadline, factory, args.journal_root, args.file, expected[args.file])
    require(args.action == "stage", "Unknown mounted staging operation")
    async with asyncio.timeout_at(deadline):
        client, api = await factory.open()
        try:
            scope = SimpleNamespace(expected_workspace_id=workspace[0], expected_workspace_name=workspace[1])
            until = min(int(deadline * 1e9), time.monotonic_ns() + rpc.MAX_LEASE_NS)
            await check_workspace(scope, factory, client, api, until, {})
            sender = transfer.ModalFileSender.from_committed_task(client, packet, deadline)
            return await _stage_code(sender, packet["request_sha256"], journal, args.bundle, rows, launch, science_sha256)
        finally:
            require(await _close_client(client), "Could not verify the named staging client closed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "stage", "reconcile"))
    for name in ("packet", "verification", "bundle", "launcher", "journal-root"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("packet-sha256", "request-sha256", "investigation-id", "attempt-id", "workspace-id",
                 "workspace-name", "modal-profile", "client-reference-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--modal-config", type=Path, default=Path.home() / ".modal.toml")
    parser.add_argument("--file")
    args = parser.parse_args(argv)
    if (args.action == "reconcile") != (args.file is not None):
        parser.error("Select exactly one original --file for reconciliation")
    os.environ.clear()
    os.environ.update(PATH=os.defpath, LANG="C", PYTHONDONTWRITEBYTECODE="1")
    try:
        print(json.dumps(asyncio.run(run(args)), sort_keys=True))
    except Exception as exc:
        print("Mounted staging stopped (" + type(exc).__name__ + "). Inspect the original staging journal.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
