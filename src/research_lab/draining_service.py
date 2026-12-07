"""Signal-driven HTTP request drain; no implicit state recovery or execution.

The existing authenticated handlers and ownership-aware commands are unchanged.
SIGTERM/SIGINT request a stop; success means admitted request threads terminated,
not that clients received their replies. There is no graceful-drain deadline:
slow clients, a stalled writer lock or handler may require external termination.
This does not manage private workers, model processes or cloud executions.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import signal
import stat
import threading

from .contracts import ContractError, require
from .recovery_service import RecoveryCommandService
from .runtime import Runtime
from .service import make_server


@dataclass(frozen=True)
class DrainedShutdown:
    status: str = "drained"
    listener_closed: bool = True
    admitted_request_threads_drained: bool = True
    client_delivery_confirmed: bool = False
    shutdown_initiated_commands: int = 0


def _read_token(path: Path) -> str:
    path = Path(path).absolute()
    require(not any(item.is_symlink() for item in (path, *path.parents)), "Private token path required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.getuid() and not before.st_mode & 0o077
                and 0 < before.st_size <= 4096, "Bounded private token file required")
        blob = stream.read(4097)
        after = os.fstat(stream.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            and len(blob) == after.st_size, "Private token changed during read")
    try:
        return blob.decode("utf-8").strip()
    except UnicodeError:
        raise ContractError("Private token encoding is invalid") from None


def _serve_and_drain(server) -> DrainedShutdown:
    """Own this server's serving loop, signal handlers and closure only."""
    server.daemon_threads = False
    server.block_on_close = True
    stop = threading.Event()
    failed = threading.Event()
    previous = {}
    worker = None
    closed = False

    def request_stop(_signum, _frame):
        # shutdown() cannot run here: it waits for the serving loop to finish.
        stop.set()

    def serve():
        try:
            server.serve_forever(poll_interval=0.05)
        except BaseException:
            failed.set()
        finally:
            if not stop.is_set():
                failed.set()  # Unexpected loop exit is not a drained success.
            stop.set()

    try:
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, request_stop)
        worker = threading.Thread(target=serve, name="research-lab-http", daemon=False)
        worker.start()
        stop.wait()
        # The stdlib loop notices shutdown before processing newly ready sockets.
        # Admission stops at that loop boundary, not at kernel signal arrival.
        if worker.is_alive():
            server.shutdown()
        worker.join()
        # ThreadingMixIn closes its listener first, then joins every non-daemon
        # admitted handler. Do not impose a timeout and falsely report a drain.
        server.server_close()
        closed = True
        require(not failed.is_set(), "HTTP serving loop failed; no drained receipt")
        return DrainedShutdown()
    finally:
        try:
            if worker is not None and worker.is_alive():
                server.shutdown()
                worker.join()
            if not closed:
                server.server_close()
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


def serve_coordinator(*, root: Path, token_file: Path, host: str = "127.0.0.1",
                      port: int = 8765, static_root: Path | None = None,
                      private_network: bool = False) -> DrainedShutdown:
    """Serve an existing runtime in the main thread until SIGTERM or SIGINT.

    Construction and the startup snapshot never initialize, recover, replay or
    mutate state. The listener exists only after that snapshot succeeds.
    """
    require(threading.current_thread() is threading.main_thread(), "Main-thread lifecycle ownership required")
    token = _read_token(token_file)
    runtime = Runtime(root)
    runtime.snapshot()
    server = make_server(RecoveryCommandService(runtime), token=token, host=host,
                         port=port, static_root=static_root, private_network=private_network)
    return _serve_and_drain(server)
