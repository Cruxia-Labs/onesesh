"""Public-mount environment observation on the pinned OLMo image. No writes or model construction."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

BASE = Path("/opt/checks/inspect_olmo_worker_v1.py")
BASE_SHA = "16f5265288942519380b864a762383aa72b8b8f7d215b7412c9df95b540c13dc"
PUBLIC = {"assets": "/assets/olmo", "scratch": "/scratch/olmo", "publication": "/published/olmo"}
VOLUMES = {"assets": "vo-rUknypf0Im1OWVqfFfZY5w", "scratch": "vo-h14q72ZmJsrI6Hop2AX2jJ",
           "publication": "vo-mbOLbUsq6xZI8Z17leEi8p"}
CHILD = "onesesh-olmo-work-v1"
DIR = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
FILE = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
ROLES = ("scratch", "publication")
ROOT_UID, WORKER_UID, WORKER_GID = 0, 10001, 10001


def need(condition, message):
    if not condition:
        raise ValueError(message)


def hold(stack, name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def inventory(fd, expected):
    with os.scandir(fd) as entries:
        seen = set()
        for entry in entries:
            need(entry.name in expected, "unexpected directory entry")
            seen.add(entry.name)
    need(seen == expected, "missing directory entry")


class PublicDirectory:
    def __init__(self, stack, path):
        self.path = path
        self.entry = os.lstat(path)
        self.fd = hold(stack, path, DIR)
        self.check()

    def check(self):
        need(os.path.samestat(self.entry, os.lstat(self.path)) and
             os.path.samestat(os.fstat(self.fd), os.stat(self.path)), "public mount name changed")


def readonly_flag(fd):
    return bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)


def assets(stack, root, manifest, pretrained):
    entries = manifest["files"]  # The caller authenticated and parsed the pinned manifest with v1.package.
    expected = {row["path"] for row in entries}
    need(len(entries) == len(expected) == 7 and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", n)
                                                    for n in expected), "expected seven flat names")
    held, flags, captured = {}, {}, {}
    inventory(root.fd, expected)
    for row in entries:
        name, size = row["path"], row["size_bytes"]
        fd = hold(stack, name, FILE, root.fd)
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size == size and before.st_nlink == 1,
             "wrong asset type, size or link count")
        capture = name.endswith(".json") and name != "tokenizer.json"
        need(not capture or size <= 1024**2, "oversized metadata")
        digest, count, body = hashlib.sha256(), 0, bytearray()
        while True:
            block = os.read(fd, min(8*1024**2, size-count+1))
            if not block:
                break
            count += len(block)
            need(count <= size, "asset grew")
            digest.update(block)
            if capture:
                body.extend(block)
        need(count == size and digest.hexdigest() == row["sha256"], "asset digest differs")
        if capture:
            captured[name] = pretrained._json(bytes(body))
        held[name] = fd, version(before)
        flags[name] = readonly_flag(fd)
    pretrained._metadata(captured, manifest, pinned=True)
    def check():
        root.check()
        inventory(root.fd, expected)
        for name, (fd, initial) in held.items():
            need(initial == version(os.fstat(fd)) == version(os.stat(name, dir_fd=root.fd, follow_symlinks=False)),
                 "asset identity changed")
    check()
    return dict(public_root=root.path, files=len(entries), verified_payload_bytes=sum(r["size_bytes"] for r in entries),
                manifest_sha256=pretrained.PINNED_MANIFEST_SHA256, root_vfs_readonly=readonly_flag(root.fd),
                file_vfs_readonly=flags), check


def workspace(stack, root, role, marker_digest):
    need(re.fullmatch("[0-9a-f]{64}", marker_digest), "invalid marker digest")
    marker = "olmo-root-v2-" + marker_digest
    fd = hold(stack, marker, FILE, root.fd)
    marker_initial = os.fstat(fd)
    need(stat.S_ISREG(marker_initial.st_mode) and marker_initial.st_uid == ROOT_UID and marker_initial.st_nlink == 1
         and not marker_initial.st_mode & 0o022 and 0 < marker_initial.st_size <= 256, "invalid enrolled marker")
    data = os.pread(fd, 257, 0)
    expected = rb"olmo-root-marker/2\n[0-9a-f]{64}\n" + role.encode() + b"\n" + VOLUMES[role].encode() + b"\n"
    need(re.fullmatch(expected, data) and hashlib.sha256(data).hexdigest() == marker_digest,
         "workspace marker differs from role and enrollment")
    child = hold(stack, CHILD, DIR | os.O_NOFOLLOW, root.fd)
    def check():
        root.check()
        parent, work = os.fstat(root.fd), os.fstat(child)
        need(parent.st_uid == ROOT_UID and not parent.st_mode & 0o022, "workspace parent protection differs")
        inventory(root.fd, {marker, CHILD})
        need(version(marker_initial) == version(os.fstat(fd)) ==
             version(os.stat(marker, dir_fd=root.fd, follow_symlinks=False)), "workspace marker changed")
        need(os.path.samestat(work, os.stat(CHILD, dir_fd=root.fd, follow_symlinks=False)) and
             work.st_dev == parent.st_dev and stat.S_IMODE(work.st_mode) == 0o700 and
             (work.st_uid, work.st_gid) == (WORKER_UID, WORKER_GID), "prepared workspace identity or permissions differ")
        need(not readonly_flag(child) and os.access(CHILD, os.W_OK | os.X_OK, dir_fd=root.fd, effective_ids=True),
             "prepared workspace lacks writer access")
    check()
    fs = os.fstatvfs(child)
    return (dict(path=root.path + "/" + CHILD, marker_sha256=marker_digest,
                 device=os.fstat(child).st_dev, free_bytes=fs.f_frsize*fs.f_bavail, vfs_readonly=False,
                 worker_write_search_access=True), check)


def storage_pools(workspaces, tensor_bytes):
    pools = {}
    for role, workspace_info in workspaces.items():
        free = workspace_info["free_bytes"]
        group = pools.setdefault(workspace_info["device"], dict(roles=[], free_bytes=free, tensor_floor_bytes=0))
        group["roles"].append(role)
        group["free_bytes"] = min(group["free_bytes"], free)
        group["tensor_floor_bytes"] += 2 * tensor_bytes
    need(all(x["free_bytes"] > x["tensor_floor_bytes"] for x in pools.values()), "insufficient checkpoint capacity")
    return list(pools.values())


def observe(base, plan, writer, manifest, public, marker_digests):
    # observe() is also exercised on generated directories in the local tests.
    with ExitStack() as stack:
        roots = {role: PublicDirectory(stack, public[role]) for role in PUBLIC}
        need(len({(os.fstat(root.fd).st_dev, os.fstat(root.fd).st_ino) for root in roots.values()}) == 3,
             "mount roots overlap")
        workspaces, checks = {}, []
        for role in ROLES:
            workspaces[role], check = workspace(stack, roots[role], role, marker_digests[role])
            checks.append(check)
        capacity = storage_pools(workspaces, base.CHECKPOINT_TENSOR_BYTES)
        asset, check = assets(stack, roots["assets"], manifest, base.pretrained)
        checks.append(check)
        gpu = base.cuda_witness(writer)
        for check in checks:
            check()
        return dict(schema="olmo-public-environment-observation/1", prospective=base.describe(plan, manifest),
                    model_assets=asset, workspaces=workspaces, writer_storage_snapshot=capacity, gpu=gpu,
                    external_mount_custody_verified=False, model_write_test_performed=False, model_loaded=False,
                    checkpoint_reload_verified=False, actual_peak_memory_bytes=None,
                    training_started=False, dispatch_authorized=False)


def main():
    import types
    try:
        need(os.getresuid() == os.getresgid() == (10001,)*3 and not os.getgroups(), "worker identity differs")
        need(len(sys.argv) == 3, "two enrolled marker digests required")
        source = BASE.read_bytes()
        need(hashlib.sha256(source).hexdigest() == BASE_SHA, "installed inspector source differs")
        base = types.ModuleType("pinned_inspector")
        exec(compile(source, str(BASE), "exec"), base.__dict__)
        plan, writer, manifest = base.package(Path("/inputs/olmo"))
        result = observe(base, plan, writer, manifest, PUBLIC, dict(zip(ROLES, sys.argv[1:])))
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        print(json.dumps(dict(schema="olmo-public-environment-refusal/1", reason=str(exc),
                              training_started=False, dispatch_authorized=False), sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
