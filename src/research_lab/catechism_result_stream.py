"""Frame one calibration result for stdout and recover its exact bytes from an owned stream."""
import argparse
from base64 import b64decode, b64encode
import hashlib
from pathlib import Path
import re
import sys

# Each complete line fits inside 4 KiB. A provider may split a line across log items.
CHUNK_BYTES = 2400
MAX_LINE = 4096
MAX_RESULT = 8 * 1024**2
MAGIC = b"catechism-result-v1"


def _prefix(binding):
    if not re.fullmatch("[0-9a-f]{64}", binding):
        raise ValueError("Expected the SHA-256 of this attempt's frozen input")
    return MAGIC + b" " + binding.encode("ascii") + b" "


def encode(raw, binding):
    prefix = _prefix(binding)
    if not 0 < len(raw) <= MAX_RESULT:
        raise ValueError("Unexpected calibration result size")
    for offset in range(0, len(raw), CHUNK_BYTES):
        yield prefix + str(offset).encode() + b" " + b64encode(raw[offset:offset+CHUNK_BYTES]) + b"\n"
    yield prefix + b"end " + str(len(raw)).encode() + b" " + hashlib.sha256(raw).hexdigest().encode() + b"\n"


def decode(fragments, binding):
    """Caller verifies sandbox/task ownership, terminal state and provider EOF before acceptance."""
    prefix = _prefix(binding)
    result = bytearray()
    pending = bytearray()
    ended = False
    for fragment in fragments:
        if not isinstance(fragment, bytes):
            raise ValueError("Expected stdout bytes")
        start = 0
        while start < len(fragment):
            stop = fragment.find(b"\n", start, start + MAX_LINE + 1)
            cut = len(fragment) if stop < 0 else stop
            if ended or len(pending) + cut - start > MAX_LINE:
                raise ValueError("Unexpected or oversized calibration output")
            pending.extend(fragment[start:cut])
            if stop < 0:
                break
            start = stop + 1
            if not pending.startswith(prefix):
                raise ValueError("Calibration output belongs to another input")
            fields = bytes(pending[len(prefix):]).split(b" ")
            pending.clear()
            if fields[0] == b"end":
                expected = [b"end", str(len(result)).encode(), hashlib.sha256(result).hexdigest().encode()]
                if not result or fields != expected:
                    raise ValueError("Calibration result length or digest differs")
                ended = True
                continue
            if len(fields) != 2 or fields[0] != str(len(result)).encode():
                raise ValueError("Missing, duplicated or reordered calibration chunk")
            chunk = b64decode(fields[1], validate=True)
            if not 0 < len(chunk) <= CHUNK_BYTES or len(result) + len(chunk) > MAX_RESULT:
                raise ValueError("Calibration result exceeds its bound")
            result.extend(chunk)
    if not ended or pending:
        raise ValueError("Incomplete calibration result")
    return bytes(result)


def decode_modal_stdout(*, sandbox_id, task_id, log_request, log_batches, binding):
    """Recover bytes from retained protobufs. The caller owns the attempt and verifies its exit."""
    from .modal_rpc import _sdk
    from .native_checkpoint_sandbox import stdout_request
    from .rust_modal_sandbox_rpc_v1 import identifier

    if not identifier(task_id, "ta") or log_request != stdout_request(sandbox_id):
        raise ValueError("Result read differs from the owned sandbox")
    api = _sdk()

    def fragments():
        eof = False
        total = 0
        for index, raw in enumerate(log_batches):
            total += len(raw)
            if not raw or eof or index >= 8192 or total > 2 * MAX_RESULT:
                raise ValueError("Unexpected or excessive provider frames")
            batch = api.TaskLogsBatch.FromString(raw)
            if batch.task_id and batch.task_id != task_id:
                raise ValueError("Result belongs to a different task")
            for item in batch.items:
                if item.file_descriptor not in (api.FILE_DESCRIPTOR_UNSPECIFIED, api.FILE_DESCRIPTOR_STDOUT):
                    raise ValueError("Unexpected file descriptor in result stream")
                yield item.data.encode("utf-8")
            eof = batch.eof
        if not eof:
            raise ValueError("Provider has not returned EOF")

    return decode(fragments(), binding)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("binding")
    args = parser.parse_args()
    with args.result.open("rb") as stream:
        sys.stdout.buffer.writelines(encode(stream.read(MAX_RESULT + 1), args.binding))
