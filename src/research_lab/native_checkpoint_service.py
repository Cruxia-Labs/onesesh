"""Installed entry point for the private native-checkpoint socket."""

import asyncio
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
import json
import os
from pathlib import Path
import select
import signal
import stat
import sys

from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody
from .contracts import canonical_json
from .native_checkpoint_receiver import NativePhaseReceiver
from .native_checkpoint_worker import specification
from .rust_modal_sandbox_sidecar_v1 import _root_descriptor

PROFILE = "native-checkpoint-sidecar-service/1"
SOURCES = frozenset(rpc.SOURCE_FILES) | {
    "__init__.py", "backend_checkpoint_bytes.py", "contracts.py", "history.py",
    "large_model_reference.py", "modal_wire.py", "native_checkpoint_catalog.py",
    "native_checkpoint_frames.py", "native_checkpoint_receiver.py",
    "native_checkpoint_sandbox.py", "native_checkpoint_service.py", "native_checkpoint_worker.py",
}


def source_hashes():
    directory = Path(__file__).parent
    return {name: rpc.sha((directory / name).read_bytes()) for name in sorted(SOURCES)}


@dataclass(frozen=True, slots=True)
class Selection:
    socket_path: str
    daemon_peer: tuple[int, int, int]
    daemon_start_ticks: int
    expected_workspace_name: str
    expected_client_reference_sha256: str
    spec_raw: bytes
    deployment_raw: bytes
    release_pins: tuple[tuple[str, str], ...]

    @property
    def expected_workspace_id(self):
        return self.deployment()["workspace_id"]

    @property
    def app_id(self):
        return self.deployment()["app_id"]

    @property
    def image_id(self):
        return self.deployment()["image_id"]

    @property
    def image_manifest_sha256(self):
        return self.deployment()["image_manifest_sha256"]

    @property
    def source_sha256(self):
        chosen = dict(self.release_pins)
        return {name: chosen[name] for name in rpc.SOURCE_FILES}

    def deployment(self):
        return rpc.decode(self.deployment_raw, rpc.MAX_CONFIG)

    def validate(self):
        rpc.need(rpc.identifier(self.expected_workspace_name)
                 and rpc.digest(self.expected_client_reference_sha256))


def selection(raw):
    value = rpc.decode(raw, rpc.MAX_CONFIG)
    rpc.need(raw == rpc.record(value) and set(value) == {
        "schema", "socket_path", "daemon_peer", "daemon_start_ticks", "expected_workspace_name",
        "expected_client_reference_sha256", "specification_base64", "deployment", "sources",
    } and value["schema"] == PROFILE)
    path = value["socket_path"]
    rpc.need(type(path) is str and Path(path).is_absolute() and str(Path(path)) == path
             and ".." not in Path(path).parts and 0 < len(os.fsencode(path)) < 100)
    peer, ticks = value["daemon_peer"], value["daemon_start_ticks"]
    rpc.need(type(peer) is list and len(peer) == 3
             and all(type(item) is int and 0 < item < 2**31 for item in peer)
             and type(ticks) is int and ticks > 0)
    spec_raw = rpc.unbase64(value["specification_base64"], rpc.MAX_CONFIG)
    spec = json.loads(spec_raw)
    deployed, pins = value["deployment"], value["sources"]
    rpc.need(type(pins) is dict and set(pins) == SOURCES and all(map(rpc.digest, pins.values())))
    rpc.need(type(spec) is dict and type(deployed) is dict and canonical_json(spec) == spec_raw)
    specification(spec)
    rpc.need(set(deployed) == {
        "schema", "app_id", "image_id", "image_manifest_sha256", "workspace_id", "worker_sha256",
        "specification_sha256", "volume_id",
    } and deployed["schema"] == "native-checkpoint-sandbox-deployment/1"
        and rpc.identifier(deployed["app_id"], "ap") and rpc.identifier(deployed["image_id"], "im")
        and rpc.identifier(deployed["volume_id"], "vo") and rpc.identifier(deployed["workspace_id"], "wk")
        and rpc.digest(deployed["worker_sha256"]) and rpc.digest(deployed["image_manifest_sha256"])
        and deployed["specification_sha256"] == rpc.sha(spec_raw)
        and deployed["volume_id"] == spec["grant"]["volume_id"])
    selected = Selection(path, tuple(peer), ticks, value["expected_workspace_name"],
                         value["expected_client_reference_sha256"], spec_raw,
                         rpc.record(deployed), tuple(sorted(pins.items())))
    selected.validate()
    return selected


def _start_ticks(pid):
    with open(f"/proc/{pid}/stat", "rb") as record:
        raw = record.read(4097)
    rpc.need(len(raw) <= 4096 and raw.startswith(f"{pid} (".encode()) and b") " in raw)
    return int(raw.rsplit(b") ", 1)[1].split()[19])


async def serve(selected, factory):
    """Serve inherited configuration. Creates no provider client at startup."""
    pid, daemon_uid, gid = selected.daemon_peer
    rpc.need(sys.platform == "linux" and 0 < os.getuid() == os.geteuid() != daemon_uid
             and os.getgid() == os.getegid() == gid)
    rpc.need(source_hashes() == dict(selected.release_pins), "source_mismatch")
    rpc.need(rpc.client_reference(factory.token_id) == selected.expected_client_reference_sha256)
    parent = Path(selected.socket_path).parent
    leaf = Path(selected.socket_path).name
    loop, stopping = asyncio.get_running_loop(), asyncio.Event()
    # A pidfd retains the original process even if a numeric PID is recycled.
    pidfd = os.pidfd_open(pid)
    parent_fd = lock = server = raw_socket = owned = receiver = None
    signals = []
    try:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)

        def check_lifetime():
            rpc.need(not stopping.is_set() and not poller.poll(0), "client_unavailable")

        rpc.need(_start_ticks(pid) == selected.daemon_start_ticks, "client_unavailable")
        check_lifetime()
        loop.add_reader(pidfd, stopping.set)
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, stopping.set)
            signals.append(signum)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        info = os.fstat(parent_fd)
        rpc.need(info.st_uid == os.geteuid() and info.st_gid == gid
                 and stat.S_IMODE(info.st_mode) == 0o750
                 and os.readlink(f"/proc/self/fd/{parent_fd}") == str(parent))
        lock = custody._instance_lock(parent_fd, leaf)
        rpc.need(os.stat(parent, follow_symlinks=False) == os.fstat(parent_fd))
        raw_socket, owned = custody._bind_socket(parent_fd, leaf)
        rpc.need(owned.st_gid == gid)
        receiver = NativePhaseReceiver(selected, factory,
                                       spec=json.loads(selected.spec_raw),
                                       deployment=selected.deployment(), daemon_peer=selected.daemon_peer,
                                       check_lifetime=check_lifetime)
        server = await asyncio.start_unix_server(receiver.handle, sock=raw_socket, limit=64 * 1024, backlog=2)
        raw_socket = None
        check_lifetime()
        os.write(1, b"native_checkpoint_sidecar_ready\n")
        await stopping.wait()
    finally:
        try:
            if server is not None:
                server.close()
            if receiver is not None:
                await receiver.shutdown()
        finally:
            try:
                if parent_fd is not None:
                    await custody._cleanup_resources(server, None, parent_fd, owned, leaf)
            finally:
                if raw_socket is not None:
                    raw_socket.close()
                if lock is not None:
                    os.close(lock)
                for signum in signals:
                    loop.remove_signal_handler(signum)
                loop.remove_reader(pidfd)
                os.close(pidfd)


def main():
    unread = []
    try:
        rpc.need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
                 and not sys.flags.optimize and len(sys.argv) == 4 and rpc.digest(sys.argv[3]))
        unread = [int(sys.argv[1]), int(sys.argv[2])]
        rpc.need(len(set(unread)) == 2 and all(fd >= 3 for fd in unread))
        settings = _root_descriptor(unread.pop(0), rpc.MAX_CONFIG)
        rpc.need(rpc.sha(settings) == sys.argv[3], "source_mismatch")
        selected = selection(settings)
        credentials = rpc.decode(_root_descriptor(unread.pop(0), 4096), 4096)
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8", PYTHONDONTWRITEBYTECODE="1")
        with redirect_stdout(custody._Quiet()), redirect_stderr(custody._Quiet()):
            try:
                factory = rpc.ProductionFactory(credentials)
            finally:
                credentials.clear()
            asyncio.run(serve(selected, factory))
        return 0
    except BaseException:
        os.write(2, b"native_checkpoint_sidecar_unavailable\n")
        return 2
    finally:
        for fd in set(unread):
            if fd >= 3:
                try:
                    os.close(fd)
                except OSError:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
