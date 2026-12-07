"""Schedule bounded observations of one already-owned task; retain every submitted read."""
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

TERMINAL = frozenset(("stdout_observed", "terminal_unsuccessful"))
PAUSE_READS = frozenset(("uncertain", "expired"))


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _save(path, result):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".read-") as fp:
        os.fchmod(fp.fileno(), 0o400)
        fp.write(_encode(result))
        fp.flush()
        os.fsync(fp.fileno())
        os.link(fp.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    if path != path.resolve() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise ValueError("Observation journal must be an owned private directory")


@dataclass(frozen=True)
class OwnedTask:
    role: str
    episode_sha256: str
    permit_sha256: str
    attempt_id: str
    sandbox_id: str
    task_id: str
    task_receipt_head: str
    issued_at: int
    permit_until: int
    worker_seconds: int
    episode_until: int

    @property
    def deadline(self):
        # The creation permit limits dispatch. An acknowledged task remains observable
        # throughout its worker lifetime, even after that earlier permit has closed.
        return min(self.episode_until, self.issued_at + self.worker_seconds)


def wait_for_result(directory: Path, task: OwnedTask, read_once, *, resume_unknown=False,
                    clock=time.time, monotonic=time.monotonic, sleep=time.sleep):
    """read_once(seconds_available) may only observe and validate this task's original."""
    if task.worker_seconds <= 0 or task.issued_at >= task.deadline or task.issued_at >= task.permit_until:
        raise ValueError("Invalid task/episode interval")
    _directory(directory)
    fd = os.open(directory/"read.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        selection=directory/"selection.json"
        if selection.exists():
            if selection.read_bytes()!=_encode(task.__dict__):
                raise ValueError("Original task or deadline changed")
        else:
            _save(selection, task.__dict__)
        first = clock()
        mono_deadline = monotonic() + max(0,task.deadline - first)
        def remaining():
            return max(0, min(task.deadline - clock(), mono_deadline - monotonic()))
        sequence=0
        last=None
        due=0
        for intent in sorted(directory.glob("*.intent.json")):
            sequence += 1
            if intent.name != f"{sequence:06}.intent.json":
                raise ValueError("Incomplete observation history")
            row=json.loads(intent.read_bytes())
            path=directory/f"{sequence:06}.read.json"
            if not path.exists():
                row={"state":"uncertain", "reason":"original_read_interrupted", "start_unix":row["start_unix"],
                     "end_unix":clock(), "source":None,"sequence":sequence}
                _save(path,row)
            else:
                row=json.loads(path.read_bytes())
            last=row
            due=row.get("next_unix",0)
        if last and (last["state"] in TERMINAL or last["state"]=="expired" or
                     last["state"]=="uncertain" and not resume_unknown):
            return last
        while True:
            left=remaining()
            if left>0 and due>clock():
                sleep(min(left,due-clock()))
                continue
            sequence += 1
            started=clock()
            _save(directory/f"{sequence:06}.intent.json", {"sequence":sequence,"start_unix":started,"deadline_unix":task.deadline})
            result={"sequence":sequence,"start_unix":started,"state":"expired","source":None}
            if left>0:
                try:
                    state,source=read_once(left)
                    if state not in (TERMINAL | {"pending","uncertain"}):
                        raise ValueError("Unknown observation state")
                    result.update(state=state,source=source)
                except Exception as exc:
                    result.update(state="uncertain",reason=type(exc).__name__)
            result["end_unix"]=clock()
            if result["state"]=="pending":
                interval=min(15 * 2 ** min(sequence-1,2),60)
                result["next_unix"]=min(result["end_unix"] + interval, task.deadline)
                due=result["next_unix"]
            _save(directory/f"{sequence:06}.read.json",result)
            if result["state"]!="pending":
                return result
    finally:
        os.close(fd)
