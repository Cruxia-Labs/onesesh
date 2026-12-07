"""Stream selected inputs to an existing admitted sandbox. No creation or approval here."""
import asyncio
from contextlib import ExitStack, asynccontextmanager, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time

from google.protobuf.empty_pb2 import Empty

from . import catechism_calibration_wire as wire
from . import catechism_public_assets as assets
from . import rust_modal_sandbox_rpc_v1 as rpc
from .contracts import canonical_json, digest, require

CHUNK = 2 * 1024**2  # Installed 1.4.2 server-routed ContainerExecPutInput limit.

# An exit of zero certifies a complete file, read back by the receiving process.
# Exclusive publication protects the final path after an ambiguous receipt.
UPLOAD = """import hashlib, os, pwd, stat, sys
from pathlib import Path
relative, size, pin = sys.argv[1:]
if os.getuid() == 0:
    os.setgroups([]); os.setgid(10001); os.setuid(10001)
if (os.geteuid(), os.getegid(), pwd.getpwuid(os.getuid()).pw_name) != (10001, 10001, 'lab'):
    raise RuntimeError('Wrong calibration owner')
root = Path('/tmp/catechism')
if not root.is_dir() or root.is_symlink() or root.stat().st_uid != 10001:
    raise RuntimeError('Calibration receiver is not ready')
if not relative or relative.startswith('/') or any(p in ('', '.', '..') for p in relative.split('/')):
    raise ValueError('Unsafe calibration path')
os.umask(0o077)
p = root / relative
d = root
for component in relative.split('/')[:-1]:
    d = d / component
    d.mkdir(mode=0o700, exist_ok=True)
    if d.is_symlink() or d.stat().st_uid != 10001:
        raise ValueError('Unsafe parent')
n = int(size)
if p.name.startswith('.ready-'):
    if n != 0 or hashlib.sha256(b'').hexdigest() != pin or sys.stdin.buffer.read(1):
        raise ValueError('Unexpected ready input')
    with p.open('xb') as target:
        target.flush(); os.fsync(target.fileno())
else:
    temporary = d / ('.stage-' + p.name)
    with temporary.open('xb') as target:
        remaining = n
        while remaining:
            block = sys.stdin.buffer.read(min(1048576, remaining))
            if not block:
                raise EOFError('Incomplete staged data')
            target.write(block); remaining -= len(block)
        if sys.stdin.buffer.read(1):
            raise ValueError('Excess staged data')
        target.flush(); os.fsync(target.fileno())
    with temporary.open('rb') as original:
        if hashlib.file_digest(original, 'sha256').hexdigest() != pin:
            raise ValueError('Changed staged data')
    os.link(temporary, p); temporary.unlink()
fd = os.open(d, os.O_DIRECTORY)
try: os.fsync(fd)
finally: os.close(fd)
"""


def _pinned_manifest(path, pin, maximum):
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "Unexpected manifest")
        raw = source.read(maximum + 1)
    require(len(raw) == info.st_size and hashlib.sha256(raw).hexdigest() == pin, "Changed staged manifest")
    return raw


def _selection_files(bundle, spec):
    manifests = {}
    for name, key in (("input-manifest.json", "public_manifest_sha256"),
                      ("bundle-manifest.json", "bundle_manifest_sha256")):
        raw = _pinned_manifest(bundle / name, spec[key], 1024**2)
        manifests[name] = (json.loads(raw), {"sha256": spec[key], "size_bytes": len(raw)})
    public, _ = manifests["input-manifest.json"]
    doc, _ = manifests["bundle-manifest.json"]
    require(doc["schema"] == "catechism-calibration-files/1", "Wrong worker manifest")
    files = dict(doc["files"])
    for name, row in files.items():
        require(name in ("labd", "runner.py") or re.fullmatch(
            r"(?:src/research_lab/(?:[a-zA-Z0-9_]+/)*[a-zA-Z0-9_]+\.py|wheels/[A-Za-z0-9_.+-]+\.whl)", name),
            "Unexpected worker file")
        require(not any(p.is_symlink() for p in (bundle / name).parents), "Linked bundle directory")
        assets._verify(bundle / name, row)
    files.update({n: row for n, (_, row) in manifests.items()})
    return files, public


def _journal_file(path, record):
    raw = canonical_json(record)
    with path.open("xb") as dst:
        dst.write(raw)
        dst.flush()
        os.fsync(dst.fileno())
    assets._sync_dir(path.parent)


class ModalFileSender:
    """The caller supplies the enrolled SDK client and its original task binding."""
    def __init__(self, client, *, create_response, create_request, spec, task_id, deadline):
        require(create_request == wire.create_bytes(spec), "Different admitted sandbox request")
        sandbox = wire._sdk().SandboxCreateResponse.FromString(create_response).sandbox_id
        self._bind(client, sandbox, task_id, spec, deadline)

    @classmethod
    def from_committed_task(cls, client, packet, deadline):
        """The private coordinator has verified and retains the original provider receipts."""
        instance = cls.__new__(cls)
        instance._bind(client, packet["sandbox_id"], packet["task_id"], packet["selection"], deadline)
        return instance

    def _bind(self, client, sandbox, task_id, spec, deadline):
        self.api = wire._sdk()
        require(rpc.identifier(sandbox, "sb") and rpc.identifier(task_id, "ta"), "Missing sandbox or task identity")
        self.client, self.sandbox_id, self.task_id = client, sandbox, task_id
        self.selection_sha256 = digest(spec)
        require(0 < deadline - time.monotonic() <= wire.TIMEOUT, "Invalid remaining admission deadline")
        self.deadline = deadline

    async def _call(self, name, request):
        rpc._check_client(self.client, self.api)
        method = getattr(self.client.stub, name)
        require(method.client is self.client and method.name == rpc.PREFIX + name and method.server_url == rpc.ENDPOINT,
                "Unexpected Modal RPC route")
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "Calibration admission expired")
        timeout = min(60, remaining)
        file_rpc = getattr(self.client, "calibration_file_rpc", None)
        if file_rpc is None:
            result = await method(request, retry=None, timeout=timeout)
        else:
            result = await file_rpc(self, name, method, request, timeout)
        response_type = Empty if name == "ContainerExecPutInput" else getattr(self.api, name + "Response")
        require(type(result) is response_type, "Unexpected provider response")
        return result

    async def verify_task(self, *, allow_finished=False):
        result = await self._call("SandboxGetTaskId", self.api.SandboxGetTaskIdRequest(sandbox_id=self.sandbox_id))
        require(result.task_id == self.task_id and (allow_finished or not result.HasField("task_result")),
                "Sandbox task mismatch or finished")

    async def writer_status(self, writer_id):
        require(rpc.identifier(writer_id), "Invalid writer identity")
        return await self._call("ContainerExecWait", self.api.ContainerExecWaitRequest(exec_id=writer_id, timeout=0))

    async def put(self, relative, stream, row, on_created):
        api = self.api
        seconds = int(self.deadline - time.monotonic())
        require(seconds > 0, "Expired task")
        command = ["/usr/bin/setpriv", "--no-new-privs", "/opt/venv/bin/python", "-ISB", "-c", UPLOAD,
                   relative, str(row["size_bytes"]), row["sha256"]]
        result = await self._call("ContainerExec", api.ContainerExecRequest(
            task_id=self.task_id, command=command, timeout_secs=seconds))
        ex = result.exec_id
        require(rpc.identifier(ex), "Missing input writer identity")
        on_created(ex)
        index = 1
        sent = 0
        while True:
            block = stream.read(CHUNK)
            sent += len(block)
            require(sent <= row["size_bytes"] and (block or sent == row["size_bytes"]), "Changed source file length")
            await self._call("ContainerExecPutInput", api.ContainerExecPutInputRequest(exec_id=ex,
                input=api.RuntimeInputMessage(message=block, message_index=index, eof=not block)))
            if not block:
                break
            index += 1
        while True:
            status = await self._call("ContainerExecWait", api.ContainerExecWaitRequest(exec_id=ex, timeout=10))
            if status.completed:
                require(status.exit_code == 0, "Input writer failed; inspect original sandbox")
                return ex


@asynccontextmanager
async def _staging_writes(sender, binding, journal):
    """Hold the original journal lock across the sender's independently receipted file operations."""
    require(sender.selection_sha256 == binding, "Staging sender belongs to a different selection")
    require(journal.is_dir() and not journal.is_symlink() and stat.S_IMODE(journal.stat().st_mode) == 0o700,
            "Expected private retained staging journal")
    with (journal / "stage.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owner = dict(selection=binding, sandbox_id=sender.sandbox_id, task_id=sender.task_id)
        if (journal / "owner.json").exists():
            require((journal / "owner.json").read_bytes() == canonical_json(owner), "Changed staging owner")
        else:
            _journal_file(journal / "owner.json", owner)
        await sender.verify_task()

        def pending(name, row):
            key = digest(name)
            record = {**owner, "path": name, "size_bytes": row["size_bytes"], "sha256": row["sha256"]}
            intent, receipt = journal / (key + ".intent"), journal / (key + ".receipt")
            if not intent.exists():
                require(not receipt.exists(), "Receipt lacks original intent")
                return True
            require(intent.read_bytes() == canonical_json(record), "Changed staging operation")
            require(receipt.exists(), "Uncertain original write; reconcile before continuing: " + name)
            read = json.loads(receipt.read_bytes())
            require(read["intent"] == record and rpc.identifier(read["writer"]), "Changed input receipt")
            return False

        async def put(name, row, stream):
            key = digest(name)
            record = {**owner, "path": name, "size_bytes": row["size_bytes"], "sha256": row["sha256"]}
            _journal_file(journal / (key + ".intent"), record)
            def created(writer_id):
                _journal_file(journal / (key + ".writer"), {"intent": record, "writer": writer_id})
            writer = await sender.put(name, stream, row, created)
            _journal_file(journal / (key + ".receipt"), {"intent": record, "writer": writer})

        yield owner, pending, put


async def _stage_bundle(bundle, files, pending, put):
    for name, row in files.items():
        if pending(name, row):
            with os.fdopen(os.open(bundle / name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src:
                require(hashlib.file_digest(src, "sha256").hexdigest() == row["sha256"], "Changed input before send")
                src.seek(0)
                await put(name, row, src)


async def _publish_launcher(launch, marker_binding, pending, put):
    import io
    for name, raw in (("launch.py", launch), (".ready-" + marker_binding, b"")):
        row = {"size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if pending(name, row):
            await put(name, row, io.BytesIO(raw))


async def stage(sender, spec, bundle, launcher, journal, *, fetch=assets._public_response, public_cache=None,
                overlap_cached=False):
    """The caller retains private custody of journal across restarts and forbids another writer.

    Existing successful receipts are skipped. An unreceipted write intent stops all
    further transfers, including the ready marker, until separately reconciled.
    """
    wire.create_bytes(spec)
    binding = digest(spec)
    bundle, launcher, journal = Path(bundle), Path(launcher), Path(journal)
    files, public = _selection_files(bundle, spec)
    launch = _pinned_manifest(launcher, spec["launcher_sha256"], 49152)
    # The exact public manifest digest is checked by wire.create_bytes and _selection_files.
    async with _staging_writes(sender, binding, journal) as (owner, pending, put):
        await _stage_bundle(bundle, files, pending, put)
        def cache_file(source):
            if public_cache is not None:
                path = Path(public_cache) / source["path"]
                if os.path.lexists(path):
                    return path
            return None

        @contextmanager
        def open_asset(source, part, cached):
            if cached is not None:
                with os.fdopen(os.open(cached, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
                    st = os.fstat(src.fileno())
                    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size == source["size_bytes"]
                            and hashlib.file_digest(src, "sha256").hexdigest() == source["sha256"],
                            "Cached public asset differs from enrolled manifest")
                    src.seek(0)
                    yield src
                return
            # The optional pair starts with a verified cache file, so at most
            # one fresh spool is retained even if both original writes stop.
            for other in journal.glob("public-*.part"):
                if other != part:
                    old = next((r for r in public["files"] if other.name == "public-" + r["path"] + ".part"), None)
                    require(old and not pending("parent/" + old["path"], old), "Unexpected outstanding spool file")
                    other.unlink()
            url = f"https://huggingface.co/{public['model']}/resolve/{public['revision']}/{source['path']}"
            assets._receive(part, source, url, fetch)
            with part.open("rb") as src:
                yield src
            part.unlink()

        sources = public["files"]
        require(all(PurePosixPath(r["path"]).name == r["path"] for r in sources)
                and len({r["path"] for r in sources}) == len(sources), "Unexpected public asset path")
        position = 0
        while position < len(sources):
            group = [sources[position]]
            position += 1
            if (overlap_cached and position < len(sources) and group[0]["size_bytes"] >= CHUNK
                    and sources[position]["size_bytes"] >= CHUNK and cache_file(group[0]) is not None):
                group.append(sources[position])
                position += 1
            with ExitStack() as opened:
                sends = []
                for source in group:
                    name = "parent/" + source["path"]
                    part = journal / ("public-" + source["path"] + ".part")
                    if not pending(name, source):
                        if part.exists():
                            assets._verify(part, source)
                            part.unlink()
                        continue
                    src = opened.enter_context(open_asset(source, part, cache_file(source)))
                    sends.append((name, source, src))
                if len(sends) == 2:
                    # Each original has its own intent, exclusive target, writer
                    # identity and terminal receipt. The marker follows both.
                    async with asyncio.TaskGroup() as pair:
                        for item in sends:
                            pair.create_task(put(*item))
                else:
                    for item in sends:
                        await put(*item)
        await _publish_launcher(launch, binding, pending, put)
        return owner

async def reconcile_write(sender, spec, journal, name, *, expected_file=None, observe_status=None):
    """Read one originally identified writer. A failed, unknown, or still-running writer stays held."""
    wire.create_bytes(spec)
    return await _reconcile_owned_writer(sender, digest(spec), journal, name, expected_file, observe_status)


async def _reconcile_owned_writer(sender, binding, journal, name, expected_file, observe_status):
    require(sender.selection_sha256 == binding, "Changed calibration selection")
    journal = Path(journal)
    require(journal.is_dir() and not journal.is_symlink() and stat.S_IMODE(journal.stat().st_mode) == 0o700,
            "Expected private retained staging journal")
    key = digest(name)
    with (journal / "stage.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owner = dict(selection=binding, sandbox_id=sender.sandbox_id, task_id=sender.task_id)
        require((journal / "owner.json").read_bytes() == canonical_json(owner), "Changed staging owner")
        record = json.loads((journal / (key + ".intent")).read_bytes())
        require(record["path"] == name and all(record[k] == value for k, value in owner.items()),
                "Changed original intent")
        if expected_file is not None:
            expected = {**owner, "path": name, "sha256": expected_file["sha256"],
                        "size_bytes": expected_file["size_bytes"]}
            require(record == expected, "Original file intent differs from enrolled manifest")
        writer_record = json.loads((journal / (key + ".writer")).read_bytes())
        require(writer_record["intent"] == record and rpc.identifier(writer_record["writer"]), "Unowned writer")
        receipt = journal / (key + ".receipt")
        if receipt.exists():
            require(receipt.read_bytes() == canonical_json(writer_record), "Different retained receipt")
            return writer_record
        if observe_status is None:
            await sender.verify_task(allow_finished=True)
            status = await sender.writer_status(writer_record["writer"])
        else:
            status = await observe_status(writer_record)
        require(status.completed and status.exit_code == 0, "Original writer is pending or failed")
        _journal_file(receipt, writer_record)
        return writer_record
