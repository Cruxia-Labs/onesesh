"""Stage the committed Catechism job from the workstation's named Modal profile."""
import argparse
import asyncio
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import tomllib

from . import catechism_calibration_stage as transfer
from . import rust_modal_sandbox_rpc_v1 as rpc
from .catechism_calibration_staging import selected_packet, stage_committed
from .contracts import ContractError, digest, require
from .draining_service import _read_token
from .rust_client_v1 import RustLabClient


# A single generated file operation, on this client, using precisely the protobuf
# and SDK method passed below. No SDK retry or alternate routing is in scope.
_FILE_CALL = ContextVar("catechism_file_call", default=None)
_FILE_WRITER = ContextVar("catechism_owned_file_writer", default=None)
_FILE_METHODS = {"SandboxGetTaskId", "ContainerExec", "ContainerExecPutInput", "ContainerExecWait"}


def _file_client(base):
    class StagingClient(base):
        async def calibration_file_rpc(self, sender, name, method, request, timeout):
            require(name in _FILE_METHODS and sender.client is self and method.client is self
                    and method.name == rpc.PREFIX + name and method.server_url == rpc.ENDPOINT
                    and type(request) is getattr(sender.api, name + "Request")
                    and 0 < timeout <= 60, "Unrecognized staging operation")
            if name == "SandboxGetTaskId":
                require(request == sender.api.SandboxGetTaskIdRequest(sandbox_id=sender.sandbox_id),
                        "Different file receiver")
            elif name == "ContainerExec":
                argv = list(request.command)
                require(request.task_id == sender.task_id and len(argv) == 9 and argv[:6] == [
                    "/usr/bin/setpriv", "--no-new-privs", "/opt/venv/bin/python", "-ISB", "-c", transfer.UPLOAD],
                    "Different file writer")
            else:
                require(_FILE_WRITER.get() == (self, sender, request.exec_id), "Different file writer identity")
            token = _FILE_CALL.set((self, method.wrapped_method, request, timeout))
            try:
                result = await method(request, retry=None, timeout=timeout)
            finally:
                _FILE_CALL.reset(token)
            if name == "ContainerExec":
                require(rpc.identifier(result.exec_id), "Missing file writer identity")
                _FILE_WRITER.set((self, sender, result.exec_id))
            return result

        async def _call_unary(self, method, request, *, timeout=None, metadata=None):
            if method.name == rpc.PREFIX + "TokenInfoGet":
                return await super()._call_unary(method, request, timeout=timeout, metadata=metadata)
            call = _FILE_CALL.get()
            require(call is not None and call[0] is self and call[1] is method
                    and call[2] is request and call[3] == timeout and metadata is None,
                    "Staging RPC has no prepared file operation")
            # The SDK wrapper has obtained the authenticated channel. Use the
            # original method exactly once within the client's cancellation scope.
            return await self._call_safely(method(request, timeout=timeout, metadata=None), method.name)

    return StagingClient


class ProfileFactory:
    def __init__(self, path, profile, reference):
        require(rpc.identifier(profile) and rpc.digest(reference), "Invalid selected Modal profile or client reference")
        self.path, self.profile, self.reference = path, profile, reference
        self.token_id = None

    async def open(self):
        # The caller validated the coordinator packet before this method runs.
        config = tomllib.loads(_read_token(self.path))
        profile = config.get(self.profile)
        require(isinstance(profile, dict) and "token_secret" in profile
                and rpc.client_reference(profile.get("token_id")) == self.reference,
                "The selected profile differs from the enrolled Modal client")
        credentials = {key: profile[key] for key in ("token_id", "token_secret")}
        factory = rpc.ProductionFactory(credentials)
        self.token_id = factory.token_id
        factory._type = _file_client(factory._type)
        return await factory.open()


class PrivateStagingRead:
    """Execute one enrolled same-host courier read. Keep the lab bearer inside Ohio."""
    def __init__(self, path, pin):
        self.path = Path(path).absolute()
        require(rpc.digest(pin), "Missing staging courier identity")
        self.pin = pin

    def calibration_staging_packet(self, investigation_id, attempt_id):
        require(rpc.identifier(investigation_id) and rpc.identifier(attempt_id), "Invalid staging identity")
        # Run the exact verified bytes, while keeping the reviewed courier's
        # original path for its neighboring enrollment and known-host records.
        program = transfer._pinned_manifest(self.path, self.pin, 128 * 1024)
        bootstrap = ("import sys; p=sys.argv[1]; sys.argv=[p,'staging']; "
                     "exec(compile(sys.stdin.buffer.read(),p,'exec'),{'__name__':'__main__','__file__':p})")
        with tempfile.TemporaryFile() as result:
            reply = subprocess.run([sys.executable, "-ISB", "-c", bootstrap, str(self.path)],
                                   input=program, stdout=result, stderr=subprocess.DEVNULL, timeout=90)
            require(reply.returncode == 0 and 0 < result.tell() <= 65536,
                    "Ohio has no verified staging packet for this operator")
            result.seek(0)
            packet = json.load(result)
        require(isinstance(packet, dict) and packet.get("investigation_id") == investigation_id
                and packet.get("attempt_id") == attempt_id, "Different Ohio investigation or attempt")
        return packet


def _journal_entry(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as entry:
        meta = os.fstat(entry.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_nlink == 1
                and meta.st_size <= 8192, "Unexpected staging journal entry")
        raw = entry.read(8193)
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        # The writer may have created this record and not finished writing it.
        return {}


def enrolled_files(args, spec):
    rows, public = transfer._selection_files(args.bundle, spec)
    rows.update({"parent/" + f["path"]: f for f in public["files"]})
    launch = transfer._pinned_manifest(args.launcher, spec["launcher_sha256"], 49152)
    rows["launch.py"] = {"size_bytes": len(launch), "sha256": spec["launcher_sha256"]}
    rows[".ready-" + args.request_sha256] = {"size_bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()}
    return rows


def read_status(args, lab):
    packet, deadline = selected_packet(lab, args.investigation_id, args.attempt_id,
                                       (args.workspace_id, args.workspace_name), args.request_sha256)
    rows = enrolled_files(args, packet["selection"])
    owner = dict(selection=args.request_sha256, sandbox_id=packet["sandbox_id"], task_id=packet["task_id"])
    journal = args.journal_root / ("calibration-" + args.attempt_id)
    for folder in (args.journal_root, journal):
        if folder == journal and not os.path.lexists(folder):
            break
        info = folder.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "Unexpected staging journal directory")
    recorded_owner = _journal_entry(journal / "owner.json")
    require(recorded_owner in (None, owner, {}), "Staging journal belongs to another task")
    confirmed, count, pending = 0, 0, []
    for name, row in rows.items():
        stem = digest(name)
        expected = {**owner, "path": name, "sha256": row["sha256"], "size_bytes": row["size_bytes"]}
        intent = _journal_entry(journal / (stem + ".intent"))
        receipt = _journal_entry(journal / (stem + ".receipt"))
        if intent is None and receipt is None:
            continue
        require(recorded_owner == owner and intent in (expected, {}), "Staging write identity differs")
        if not receipt:
            pending.append(name)
            continue
        require(intent == expected and receipt.get("intent") == expected and rpc.identifier(receipt.get("writer")),
                "Unexpected file receipt")
        count += 1
        confirmed += row["size_bytes"]
    return {**owner, "confirmed_files": count, "total_files": len(rows), "confirmed_bytes": confirmed,
            "total_bytes": sum(r["size_bytes"] for r in rows.values()), "writes_without_verified_receipts": pending,
            "ready_marker_and_all_receipts": count == len(rows),
            "estimated_seconds_left": max(0, int(deadline - time.monotonic()))}


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--url", help="Numeric loopback URL when the owner credential is local")
    mode.add_argument("--ssh-courier", type=Path, help="Enrolled script for the private Ohio staging read")
    parser.add_argument("--ssh-courier-sha256")
    parser.add_argument("--token-file", type=Path)
    for name in ("investigation-id", "attempt-id", "workspace-id", "workspace-name",
                 "modal-profile", "client-reference-sha256", "request-sha256"):
        parser.add_argument("--" + name, required=True)
    for name in ("bundle", "launcher", "journal-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--modal-config", type=Path, default=Path.home() / ".modal.toml")
    parser.add_argument("--public-cache", type=Path)
    parser.add_argument("--overlap-cached", action="store_true",
                        help="Send a verified cached shard alongside one other verified shard")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--read-status", action="store_true", help="Read current task and file receipts without writing")
    action.add_argument("--reconcile-file", metavar="PATH",
                        help="Check the recorded writer of one enrolled file and retain its verified receipt")
    args = parser.parse_args(argv)
    if bool(args.url) != bool(args.token_file) or bool(args.ssh_courier) != bool(args.ssh_courier_sha256):
        parser.error("Pair --url with --token-file, or --ssh-courier with --ssh-courier-sha256")
    return args


async def run(args):
    require(rpc.identifier(args.workspace_id, "ac") and rpc.identifier(args.workspace_name)
            and rpc.digest(args.request_sha256), "Invalid enrollment references")
    if args.ssh_courier:
        lab = PrivateStagingRead(args.ssh_courier, args.ssh_courier_sha256)
    else:
        lab = RustLabClient(args.url, token=_read_token(args.token_file))
    if args.read_status:
        return read_status(args, lab)
    factory = ProfileFactory(args.modal_config, args.modal_profile, args.client_reference_sha256)
    if args.reconcile_file is not None:
        from .catechism_calibration_file_recovery import reconcile
        packet, deadline = selected_packet(lab, args.investigation_id, args.attempt_id,
                                           (args.workspace_id, args.workspace_name), args.request_sha256)
        files = enrolled_files(args, packet["selection"])
        require(args.reconcile_file in files, "File is absent from the enrolled calibration inputs")
        return await reconcile(packet, deadline, factory, args.journal_root, args.reconcile_file, files[args.reconcile_file])
    return await stage_committed(lab, investigation_id=args.investigation_id, attempt_id=args.attempt_id,
                                 factory=factory, expected_workspace=(args.workspace_id, args.workspace_name),
                                 expected_request_sha256=args.request_sha256, bundle=args.bundle, launcher=args.launcher,
                                 journal_root=args.journal_root, public_cache=args.public_cache, overlap_cached=args.overlap_cached)


def main():
    args = arguments(sys.argv[1:])
    # The workstation CLI owns this process. In particular the SDK must never
    # inherit an ambient token, profile, proxy or custom server endpoint.
    os.environ.clear()
    os.environ.update(PATH=os.defpath, LANG="C", PYTHONDONTWRITEBYTECODE="1")
    try:
        receipt = asyncio.run(run(args))
    except (ContractError, rpc.SandboxRefusal) as exc:
        print(f"Staging stopped. {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        # Exceptions from credential parsing or third-party SDKs may contain
        # input bytes. Original per-file intent/receipts stay in the journal.
        print(f"Staging stopped ({type(exc).__name__}). Check the retained staging journal before continuing.",
              file=sys.stderr)
        return 1
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
