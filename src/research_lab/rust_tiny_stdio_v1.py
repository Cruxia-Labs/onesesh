"""One-shot private pipe transport for an unprivileged fixed Tiny worker.

Run ``python -m research_lab.rust_tiny_stdio_v1`` without arguments. Close
stdin after one bridge-v1 input JSON document. Stdout carries the complete
bridge-v1 result JSON through EOF. Each document is at most 24 MiB. Input
and output each have a 30-second wall-clock deadline. Exit 0 means a complete
candidate report was written; inspect its outcome. Exit 2 rejects input before
the adapter; exit 3 means a result could not be returned. Discard partial
output. Neither a failure nor another process invocation grants a retry.

The launcher must pin this module separately from the bridge release, consume
the Rust start once, enforce isolation, aggregate scratch and container lifetime,
and retain the exact output before collection. The private /tmp workspace is
ephemeral. The bridge's local cost field is not a hosting or billing observation.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import sys
import tempfile

from . import rust_tiny_bridge_v1 as bridge
from . import rust_tiny_local_v1 as local
from .contracts import canonical_json


IO_SECONDS = 30


@contextmanager
def _pipe_deadline():
    # This entry point owns the main thread of a dedicated worker process.
    def expired(*_):
        raise TimeoutError("pipe deadline")

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, IO_SECONDS)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def main() -> int:
    if (sys.argv[1:] or os.getuid() == 0 or os.getgid() == 0
            or os.geteuid() != os.getuid() or os.getegid() != os.getgid()):
        return 2
    try:
        with _pipe_deadline():
            raw = sys.stdin.buffer.read(bridge.MAX_DOCUMENT_BYTES + 1)
        release, request, request_sha, inputs, timeout, binding = bridge._parse_input(raw)
    except (OSError, ValueError, TypeError, RecursionError):
        return 2

    try:
        # Only immutable bytes and bounded numerical parameters come from stdin.
        # run_local_tiny independently captures and compares the actual release.
        with tempfile.TemporaryDirectory(prefix="tiny-stdio-", dir=Path("/tmp").resolve()) as scratch:
            result = local.run_local_tiny(request, expected_request_sha256=request_sha,
                input_blobs=inputs, workspace=Path(scratch) / "run", release=release,
                timeout_seconds=timeout, _parent_death_guard=sys.platform == "linux")
            document = bridge._result_document(result, request_sha=request_sha,
                release_sha=release.release_sha256, execution_binding=binding)
            output = canonical_json(document)
        if len(output) > bridge.MAX_DOCUMENT_BYTES:
            return 3
        with _pipe_deadline():
            # Bypass Python's shutdown flush: a broken pipe must never result in
            # an additional unbounded write or a misleading success status.
            remaining = memoryview(output)
            while remaining:
                written = os.write(sys.stdout.fileno(), remaining)
                if not written:
                    return 3
                remaining = remaining[written:]
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
