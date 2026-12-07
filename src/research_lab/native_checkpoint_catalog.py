"""Resolve the final native-model catalog and verify exact backend-held checkpoints."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from enum import Enum
from itertools import islice
from pathlib import Path, PurePosixPath

from .backend_checkpoint_bytes import _directory
from .contracts import ContractError, digest, require, require_digest
from .history import capture_document


ARMS = ("native_candidate", "native_default", "complete_evidence")


class MountCheck(Enum):
    """Fixed observations safe to retain in the worker's attempt-scoped progress."""
    BASE_ABSOLUTE = "Base snapshot path is relative. Supply the absolute snapshot directory."
    BASE_DIRECTORY = "Base snapshot did not resolve to a directory. Check the guest mount destination."
    BASE_CANONICAL = "Base snapshot path differs from its resolved path. Use the enrolled canonical directory."
    BASE_READ_ONLY = "Base snapshot statvfs lacks ST_RDONLY. Supply a mount that reports read-only in the worker."
    CHECKPOINT_VOLUME = "Checkpoint volume ID differs from the saved model. Check the selected volume binding."
    CHECKPOINT_ROOT = "Checkpoint root is the filesystem root. Supply the granted volume mountpoint."
    CHECKPOINT_READ_ONLY = "Checkpoint root fstatvfs lacks ST_RDONLY. Check the read-only mount in the worker."
    CHECKPOINT_MOUNT_ID = "Checkpoint fdinfo lacks mnt_id. Check mount-ID visibility inside the worker."
    CHECKPOINT_MOUNT_ENTRY = "Checkpoint mount ID is absent from mountinfo. Check the worker mount namespace."
    CHECKPOINT_MOUNTPOINT = "Checkpoint mountinfo path differs from the granted root. Supply the exact mountpoint."
    CHECKPOINT_MOUNT_OPTION = "Checkpoint mountinfo lacks the ro option. Check the mount options inside the worker."
    CHECKPOINT_DIRECTORY_MOUNT = "Checkpoint directory crossed the granted mount. Check for nested mounts."
    CHECKPOINT_FILE_MOUNT = "Checkpoint file is on a different mount. Check the enrolled file's mount."
    CHECKPOINT_FILE_TYPE = "Checkpoint is not a regular file. Check the enrolled checkpoint object."
    CHECKPOINT_FILE_LINKS = "Checkpoint link count differs from one. Check for replacement or additional hard links."
    CHECKPOINT_FILE_SIZE = "Checkpoint file size differs from the enrolled byte count. Verify the selected object."

    def require(self, observed):
        if not observed:
            raise MountCheckError(self)


class MountCheckError(ContractError):
    def __init__(self, check: MountCheck):
        self.check = check
        super().__init__(check.value)


@dataclass(frozen=True)
class SavedNativeModel:
    arm: str
    binding_sha256: str
    comparison_identity: str
    producer_identity: str
    base_identity: str
    volume_id: str
    relative_path: str
    size_bytes: int
    sha256: str


def read_catalog(path: Path, inventory_sha256: str) -> tuple[SavedNativeModel, ...]:
    document = capture_document(path, inventory_sha256)
    catalog = json.loads(document.content)
    require(catalog["schema"] == "discovery-final-checkpoint-inventory-v1", "Unknown native inventory")
    return models_from_bindings(catalog["arms"])


def models_from_bindings(rows: dict) -> tuple[SavedNativeModel, ...]:
    """Parse the same three canonical bindings from the inventory or its pinned projection."""
    require(set(rows) == set(ARMS), "Expected the three final native arms")
    models = []
    for arm in ARMS:
        row = rows[arm]
        binding = row["binding"]
        require(binding["arm"] == arm and binding["completed_updates"] == 24
                and digest(binding) == row["binding_sha256"], "Final model binding mismatch")
        base = binding["assets_identity"]
        require_digest(base)
        require(binding["model_recipe"]["base_asset_identity"] == base
                and binding["tokenizer_id"] == base, "Base or tokenizer mismatch")
        require_digest(binding["comparison_identity"])
        producer = binding["producer_identity"]
        require(producer.startswith("native-trained-producer-v1:"), "Unknown producer schema")
        require_digest(producer.removeprefix("native-trained-producer-v1:"))
        checkpoint = binding["checkpoint"]
        require_digest(checkpoint["sha256"])
        size = checkpoint["bytes"]
        require(type(size) is int and size > 0, "Invalid checkpoint size")
        name = checkpoint["path"]
        stored = PurePosixPath(name)
        require(str(stored) == name and stored.parts[:3] == ("/", "__modal", "volumes")
                and len(stored.parts) >= 5 and stored.parts[3].startswith("vo-")
                and ".." not in stored.parts and stored.suffix == ".pt",
                "Invalid Modal checkpoint location")
        models.append(SavedNativeModel(arm, row["binding_sha256"], binding["comparison_identity"],
                                       producer, base, stored.parts[3],
                                       PurePosixPath(*stored.parts[4:]).as_posix(), size,
                                       checkpoint["sha256"]))
    require(len({m.base_identity for m in models}) == len({m.volume_id for m in models}) == 1,
            "Expected a shared base and volume")
    require(all(len({getattr(m, key) for m in models}) == len(ARMS)
                for key in ("comparison_identity", "producer_identity")),
            "Duplicated arm binding")
    return tuple(models)


def inspect_volume(models: tuple[SavedNativeModel, ...], volume) -> list[dict]:
    """Inspect only exact object names. An SDK Volume must already be hydrated."""
    from modal.volume import FileEntryType

    require(tuple(m.arm for m in models) == ARMS and all(m.volume_id == volume.object_id for m in models),
            "Named backend does not own the complete catalog")
    observations = []
    for model in models:
        entries = list(islice(volume.iterdir(model.relative_path, recursive=False), 2))
        require(len(entries) == 1, "Backend did not return exactly one checkpoint")
        entry = entries[0]
        require(entry.type == FileEntryType.FILE and entry.path in (model.relative_path, "/" + model.relative_path)
                and entry.size == model.size_bytes, "Backend checkpoint type, path or size mismatch")
        observations.append({"arm": model.arm, "binding_sha256": model.binding_sha256,
                             "volume_id": model.volume_id, "listed_bytes": entry.size,
                             "expected_content_sha256": model.sha256,
                             "content_verified": False, "load_verified": False})
    return observations

def _mount_id(fd: int) -> int:
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    raise MountCheckError(MountCheck.CHECKPOINT_MOUNT_ID)


def _verify_read_only_mount(root_fd: int, mount_root: Path) -> int:
    MountCheck.CHECKPOINT_READ_ONLY.require(os.fstatvfs(root_fd).f_flag & os.ST_RDONLY)
    mount_id = _mount_id(root_fd)
    with open("/proc/self/mountinfo", "rb") as mounts:
        for line in mounts:
            columns = line.split()
            if int(columns[0]) == mount_id:
                # Linux escapes spaces, tabs, newlines and backslashes in mountpoint names.
                path = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), columns[4])
                MountCheck.CHECKPOINT_MOUNTPOINT.require(path == os.fsencode(mount_root))
                MountCheck.CHECKPOINT_MOUNT_OPTION.require(b"ro" in columns[5].split(b","))
                return mount_id
    raise MountCheckError(MountCheck.CHECKPOINT_MOUNT_ENTRY)


@contextmanager
def _mounted_file(root_fd: int, mount_id: int, model: SavedNativeModel):
    parts = PurePosixPath(model.relative_path).parts
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
            MountCheck.CHECKPOINT_DIRECTORY_MOUNT.require(_mount_id(parent) == mount_id)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        try:
            info = os.fstat(fd)
            MountCheck.CHECKPOINT_FILE_MOUNT.require(_mount_id(fd) == mount_id)
            MountCheck.CHECKPOINT_FILE_TYPE.require(stat.S_ISREG(info.st_mode))
            MountCheck.CHECKPOINT_FILE_LINKS.require(info.st_nlink == 1)
            MountCheck.CHECKPOINT_FILE_SIZE.require(info.st_size == model.size_bytes)
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _identity(fd: int) -> tuple[int, ...]:
    info = os.fstat(fd)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def verify_mounted_checkpoints(catalog_path: Path, *, inventory_sha256: str, mount_root: Path,
                               mounted_volume_id: str, grant: dict) -> dict:
    """Hash three granted objects in the mounted Linux worker, returning metadata only.

    The launcher supplies the authenticated backend volume ID and mount destination.
    The caller supplies the independently admitted grant. The kernel can establish
    mount identity and read-only status; it does not authenticate a Modal volume ID.
    """
    models = read_catalog(catalog_path, inventory_sha256)
    return _verify_granted_models(models, inventory_sha256=inventory_sha256, mount_root=mount_root,
                                 mounted_volume_id=mounted_volume_id, grant=grant)


def _verify_granted_models(models: tuple[SavedNativeModel, ...], *, inventory_sha256: str, mount_root: Path,
                          mounted_volume_id: str, grant: dict) -> dict:
    """Internally share the file reader across pinned catalog and pinned worker-spec entry points."""
    require(tuple(m.arm for m in models) == ARMS, "Missing native checkpoint binding")
    require(mount_root.is_absolute() and mount_root != Path("/") and ".." not in mount_root.parts,
            "Explicit backend mountpoint required")
    expected_grant = {"schema": "native-checkpoint-content-read/1", "inventory_sha256": inventory_sha256,
                      "mount_path": str(mount_root), "volume_id": mounted_volume_id,
                      "bindings": {model.arm: model.binding_sha256 for model in models}}
    require(grant == expected_grant and all(model.volume_id == mounted_volume_id for model in models),
            "Mount or granted native bindings differ from the pinned catalog")
    require(len({model.relative_path for model in models}) == len(models), "Repeated checkpoint path")
    observations = []
    identities = []
    with _directory(mount_root) as root_fd:
        mount_id = _verify_read_only_mount(root_fd, mount_root)
        for model in models:
            with _mounted_file(root_fd, mount_id, model) as fd:
                identity = _identity(fd)
                start = time.perf_counter_ns()
                remaining = model.size_bytes
                hasher = hashlib.sha256()
                while remaining:
                    block = os.read(fd, min(1024 * 1024, remaining))
                    require(block, "Checkpoint truncated during verification")
                    hasher.update(block)
                    remaining -= len(block)
                require(not os.read(fd, 1) and identity == _identity(fd), "Checkpoint changed during verification")
                observed = hasher.hexdigest()
                require(observed == model.sha256, "Checkpoint content digest mismatch")
                observations.append({"arm": model.arm, "binding_sha256": model.binding_sha256,
                                     "relative_path": model.relative_path, "verified_bytes": model.size_bytes,
                                     "content_sha256": observed, "content_verified": True, "load_verified": False,
                                     "read_and_hash_ns": time.perf_counter_ns() - start})
                identities.append(identity)
        # Reopen the granted names in the current namespace, including early arms
        # which may have been replaced on the backend while later files were read.
        with _directory(mount_root) as current_root:
            require(_verify_read_only_mount(current_root, mount_root) == mount_id,
                    "Checkpoint mount changed during verification")
            for model, prior in zip(models, identities, strict=True):
                with _mounted_file(current_root, mount_id, model) as current:
                    require(_identity(current) == prior, "Named checkpoint changed during verification")
    return {"schema": "alpha-native-checkpoint-content-observation-v1", "inventory_sha256": inventory_sha256,
            "grant_sha256": digest(grant), "volume_id": mounted_volume_id, "mount_path": str(mount_root),
            "verified_bytes": sum(m.size_bytes for m in models), "observations": observations,
            "content_verified": True, "load_verified": False}
