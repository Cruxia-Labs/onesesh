"""One supervised original-status attachment for the retained OLMo import.

The root entry receives the fresh native handoff on an anonymous pipe and records
a durable intent before handing the selected SDK credential to the fixed child.
The readback entry only reopens the existing capture. No provider mutation is
implemented by this entry.
"""
import asyncio
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time

IMAGE = "im-zeAJkAAdoEOMkx3M56Pc0j"
ORIGINAL = "provobs-79346eec86452ffdc738032e5f58a905841760cea25edb66a8cee9c08fede0b4"
LAST = "provobs-b2fb0225d49f582ea19c1dc9a8457c322783149ae8691fdbf166d4a1a7a5647e"
CURSOR = "9e10b754b4982a8834c2a93e9dd2ad8273e262ba9f8ef1324ce13315829e3ddf"
COMMAND = "olmo-import-original-status-consume-01"
PREVIOUS = "d6752390cc1488464ce76ea2082695940f5191f50041a54521ff85a3956cb0a8"
GENERATION = "rust-paused-authority-2881"
CONFIG = "0d5b2aa4c048c4cfb4fb0baddcc81e936f87b3c6055679d7aa755c668f788c65"
PYTHON = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
BIN = "/usr/bin/python3.12"
INSTALL = Path("/opt/research-lab-olmo-image-status")
SELECTED = INSTALL / ("sha256-" + CONFIG) / "sidecar.json"
APP = Path("/opt/research-lab-olmo-modal-import-v2/sha256-946ea5c474cd6ddaac49c8ef84eddc10efcadafa55ea4d97f1c553b80cc3c154/research_lab")
DEPS = Path("/opt/research-lab-modal-sdk-sha256-1ac6a50c15e74ea10c015e53d543618179574d5a6947177ab89eae5ca7d05ffa/dependencies")
STORE = Path("/srv/research-lab-private/rust-authority-2881/state/lab.sqlite3")
JOURNAL = Path("/srv/research-lab-private/journals/olmo-import-status-01")
CREDENTIAL = Path("/srv/research-lab-private/provisioning-owner-credentials-2894-01/sdk.json")
LIMIT = 16 << 20
SHA = re.compile("[a-f0-9]{64}")


def require(value):
    if not value:
        raise ValueError("status source refused")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def directory(path):
    for part in (path, *path.parents):
        meta = part.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022)


def file_bytes(path, limit, *, exact_mode=None, gid=None):
    directory(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        m = os.fstat(handle.fileno())
        require(stat.S_ISREG(m.st_mode) and m.st_uid == 0 and m.st_nlink == 1
                and not m.st_mode & 0o6222 and m.st_size <= limit
                and (exact_mode is None or stat.S_IMODE(m.st_mode) == exact_mode)
                and (gid is None or m.st_gid == gid))
        data = handle.read(m.st_size + 1)
        end = path.lstat()
        require(len(data) == m.st_size and (end.st_dev, end.st_ino, end.st_ctime_ns)
                == (m.st_dev, m.st_ino, m.st_ctime_ns))
        return data


def handoff(raw, source):
    x = json.loads(raw)
    require(encode(x) == raw and set(x) == {"schema", "consumption_command_id", "consumption_sequence",
            "consumption_head", "original_observation_id", "last_read_observation_id",
            "image_id", "last_entry_id", "collector_sha256"})
    require(x["schema"] == "olmo-image-status-handoff/1" and x["consumption_command_id"] == COMMAND
            and type(x["consumption_sequence"]) is int and x["consumption_sequence"] == 1378
            and SHA.fullmatch(x["consumption_head"]) and x["original_observation_id"] == ORIGINAL
            and x["last_read_observation_id"] == LAST and x["image_id"] == IMAGE and x["collector_sha256"] == source
            and re.fullmatch("[0-9]{1,17}-[0-9]{1,8}", x["last_entry_id"]) and sha(x["last_entry_id"].encode()) == CURSOR)
    return x


def native_receipt(x, database=STORE):
    with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        tip = db.execute("SELECT generation,sequence,head FROM store_meta WHERE singleton=1").fetchone()
        receipt = db.execute("SELECT r.sequence,r.head,e.previous_head FROM command_receipts r JOIN events e"
                             " ON e.command_id=r.command_id AND e.sequence=r.sequence AND e.head=r.head"
                             " WHERE r.command_id=?", (COMMAND,)).fetchone()
        require(tip == (GENERATION, 1378, x["consumption_head"]) and receipt == (1378, tip[2], PREVIOUS)
                and db.execute("SELECT paused FROM lab_control WHERE singleton=1").fetchone() == (1,))


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def journal_file(path, data, mode, gid, *, publish=False):
    target = path.with_name("." + path.name + ".writing") if publish else path
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fchown(handle.fileno(), 0, gid)
        os.fchmod(handle.fileno(), mode)
        os.fsync(handle.fileno())
    if publish:
        os.link(target, path)
        sync_directory(path.parent)
        target.unlink()
    sync_directory(path.parent)


def selected_sdk():
    raw = file_bytes(SELECTED, 1 << 20, exact_mode=0o444, gid=0)
    require(sha(raw) == CONFIG)
    cfg = json.loads(raw)
    require(cfg["source_directory"] == str(APP) and cfg["dependencies_directory"] == str(DEPS)
            and len(cfg["release_files"]) == 1410 and cfg["systemd"]["sidecar"]["executable"]
            == {"path": BIN, "sha256": PYTHON})
    return cfg


def verify_sources(cfg):
    seen = set()
    for row in cfg["release_files"]:
        path = Path(row["path"])
        require(path not in seen and (path.is_relative_to(APP) or path.is_relative_to(DEPS)))
        require(sha(file_bytes(path, 32 << 20)) == row["sha256"])
        seen.add(path)
    require(len(seen) == 1410 and sum(p.parent == APP for p in seen) == 14)
    # Isolated imports must select only the reviewed executable modules.
    for base in (APP, DEPS):
        for path in base.rglob("*"):
            if path.suffix in (".py", ".pyc", ".so", ".pyd"):
                require(path in seen)
    require(sha(Path("/proc/self/exe").read_bytes()) == PYTHON)


def bounded_receiver(api):
    # grpclib normally allocates a whole advertised message before protobuf
    # decoding. Inspect the fixed-size length prefix before requesting its body.
    calls, total = {}, 0
    async def receive(stream, codec, message_type):
        nonlocal total
        require(message_type in (api.TokenInfoGetResponse, api.ImageJoinStreamingResponse))
        header = await stream.recv_data(5)
        if not header:
            return None
        require(len(header) == 5 and header[0] == 0)
        size = int.from_bytes(header[1:], "big")
        count = calls.get(message_type, 0) + 1
        require(count <= (1 if message_type is api.TokenInfoGetResponse else 64)
                and size <= 1 << 20 and total + size <= 8 << 20)
        calls[message_type] = count
        total += size
        body = await stream.recv_data(size)
        require(len(body) == size)
        return codec.decode(body, message_type)
    return receive


async def collect(rpc, factory, selection, x):
    value = {"schema": "olmo-image-status-capture/1", "handoff": x, "sdk_version": rpc.SDK_VERSION,
             "proto_sha256": rpc.PROTO_SHA256, "token_info": {}, "operation": {}, "completed": False}
    deadline = time.monotonic_ns() + 60_000_000_000
    client = None
    try:
        require(rpc.client_reference(factory.token_id) == selection["expected_client_reference_sha256"])
        async with asyncio.timeout_at(deadline / 1e9):
            client, api = await factory.open()
            token = await rpc._one(client, api, "TokenInfoGet", api.TokenInfoGetRequest(), deadline,
                                   value["token_info"], rpc.MAX_RESPONSE)
            identity = token.WhichOneof("identity")
            require(token.token_id == factory.token_id and token.workspace_name == selection["expected_workspace_name"]
                    and token.workspace_id == selection["expected_workspace_id"]
                    and identity in ("user_identity", "service_user_identity")
                    and rpc.identifier(token.user_identity.user_id if identity == "user_identity" else token.service_user_identity.service_user_id)
                    and (not token.HasField("expires_at") or token.expires_at.seconds == 0 or token.expires_at.seconds > time.time()))
            request = api.ImageJoinStreamingRequest(image_id=x["image_id"], last_entry_id=x["last_entry_id"],
                                                   timeout=55, include_logs_for_finished=False)
            status = await rpc._observe(client, api, request, deadline, value["operation"], rpc.MAX_RESPONSE, "2025.06")
            value["completed"] = bool(status and value["operation"]["stream_complete"])
    except Exception:
        pass  # Preserve entered/partial raw originals; no retry.
    finally:
        if client is not None:
            try:
                async with asyncio.timeout(2):
                    await rpc._close_client(client)
            except Exception:
                value["completed"] = False
    return value


def run_child(fd, data, source):
    require(os.getresuid() == (11002,) * 3 and os.getresgid() == (11001,) * 3 and not os.getgroups())
    x = handoff(data, source)
    cfg = selected_sdk()
    verify_sources(cfg)
    sys.path[:0] = [str(APP.parent), str(DEPS)]
    from research_lab import rust_modal_provisioning_rpc_v1 as rpc
    require(rpc.source_hashes() == cfg["rpc"]["source_sha256"])
    with os.fdopen(fd, "rb") as f:
        meta = os.fstat(fd)
        require(meta.st_uid == 0 and meta.st_nlink == 1 and stat.S_ISREG(meta.st_mode)
                and stat.S_IMODE(meta.st_mode) in (0o400, 0o600) and 0 < meta.st_size <= 4096)
        private = f.read(4097)
    require(sha(private) == cfg["credentials_sha256"])
    factory = rpc.ProductionFactory(json.loads(private))
    del private
    import grpclib.client
    import grpclib.stream
    require(grpclib.client.recv_message is grpclib.stream.recv_message)
    grpclib.client.recv_message = bounded_receiver(factory.api)
    result = asyncio.run(collect(rpc, factory, cfg["rpc"], x))
    data = encode(result)
    require(len(data) <= LIMIT)
    sys.stdout.buffer.write(data)


def capture(data, source):
    x = handoff(data, source)
    native_receipt(x)
    cfg = selected_sdk()
    require(SHA.fullmatch(cfg["credentials_sha256"]))
    verify_sources(cfg)
    journal_file(JOURNAL / "entered.json", encode(x), 0o400, 0)
    directory(CREDENTIAL.parent)
    fd = os.open(CREDENTIAL, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        run = subprocess.run([BIN, "-I", "-S", "-B", __file__, "_child", str(fd)], input=data,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=85,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}, cwd="/",
                             user=11002, group=11001, extra_groups=[], pass_fds=(fd,), check=True)
    finally:
        os.close(fd)
    raw = run.stdout
    require(0 < len(raw) <= LIMIT)
    result = json.loads(raw)
    require(encode(result) == raw and result["handoff"] == x and result["schema"] == "olmo-image-status-capture/1")
    journal_file(JOURNAL / "capture.json", raw, 0o440, 11001, publish=True)
    return {"sha256": sha(raw), "size_bytes": len(raw)}


def main():
    require(sys.platform == "linux" and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and sys.executable == BIN)
    here = Path(__file__)
    source = sha(file_bytes(here, 65536, exact_mode=0o444, gid=0))
    require(here == INSTALL / ("sha256-" + source) / "olmo_image_status_collector.py")
    if len(sys.argv) == 3 and sys.argv[1] == "_child":
        require(3 <= int(sys.argv[2]) < 65536 and stat.S_ISFIFO(os.fstat(0).st_mode))
        run_child(int(sys.argv[2]), sys.stdin.buffer.read(8193), source)
        return
    require(os.getresuid() == (0,) * 3)
    directory(JOURNAL)
    m = JOURNAL.lstat()
    require((m.st_gid, stat.S_IMODE(m.st_mode)) == (11001, 0o750)
            and os.path.ismount("/srv/research-lab-private") and m.st_dev == Path("/srv/research-lab-private").stat().st_dev)
    if sys.argv[1:] == ["capture"]:
        require(stat.S_ISFIFO(os.fstat(0).st_mode) and os.readlink("/proc/self/fd/0").startswith("pipe:["))
        result = capture(sys.stdin.buffer.read(8193), source)
    else:
        require(sys.argv[1:] == ["readback"])
        raw = file_bytes(JOURNAL / "capture.json", LIMIT, exact_mode=0o440, gid=11001)
        result = {"sha256": sha(raw), "size_bytes": len(raw)}
    print(encode(result).decode())


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("olmo original status unavailable")
