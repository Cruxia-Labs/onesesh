"""Materialize a pinned joint checkpoint into a new private loader directory.

This does not load a model or authorize acceptance. Existing strict lifecycle
loaders retain responsibility for runtime, plan, optimizer and cursor semantics.
"""
import hashlib
import json
import os
from pathlib import Path
import stat

from .backend_checkpoint_bytes import _directory
from .contracts import canonical_json, require
from .large_model_reference import validate_reference


def materialize_joint_checkpoint(publication_root, target, value, *, expected_context, max_total_bytes,
                                 publication_fd=None):
    reference = validate_reference(value, expected_context=expected_context, max_total_bytes=max_total_bytes)
    require(reference.checkpoint_format == "backend-checkpoint-joint/1", "Joint layout required")
    expected_marker = canonical_json(reference.document)
    target = Path(target)
    require(target.is_absolute() and ".." not in target.parts and target.name not in {"", "."},
            "Absolute new target required")
    with _directory(publication_root, held_fd=publication_fd) as source, _directory(target.parent) as parent:
        marker = os.open("reference.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
        try:
            info = os.fstat(marker)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 32768,
                    "Invalid publication marker")
            raw = bytearray()
            while len(raw) <= 32768:
                chunk = os.read(marker, min(8192, 32769-len(raw)))
                if not chunk: break
                raw.extend(chunk)
            require(bytes(raw) == expected_marker, "Published reference differs from pinned reference")
        finally: os.close(marker)
        os.mkdir(target.name, mode=0o700, dir_fd=parent)
        os.fsync(parent)
        destination = os.open(target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            # Manifest is the last installed file, after the payload passes verification.
            for obj in sorted(reference.objects, key=lambda o: o.role == "manifest"):
                directory = os.dup(source)
                try:
                    for component in obj.relative_path.split("/")[:-1]:
                        child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                        os.close(directory); directory = child
                    fd = os.open(obj.sha256, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                    try:
                        before = os.fstat(fd)
                        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                                and before.st_size == obj.size_bytes, "Invalid checkpoint object")
                        name = "payload.pt" if obj.role == "payload" else "manifest.json"
                        output = os.open(name + ".pending", os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                         0o600, dir_fd=destination)
                        try:
                            hasher, total = hashlib.sha256(), 0
                            with os.fdopen(output, "wb", closefd=False) as stream:
                                while True:
                                    block = os.read(fd, min(8*1024**2, obj.size_bytes-total+1))
                                    if not block: break
                                    total += len(block)
                                    require(total <= obj.size_bytes, "Object grew during restore")
                                    hasher.update(block); stream.write(block)
                                stream.flush(); os.fsync(output)
                            after = os.fstat(fd)
                            fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
                            require(total == obj.size_bytes and hasher.hexdigest() == obj.sha256 and
                                    all(getattr(before, f) == getattr(after, f) for f in fields),
                                    "Checkpoint changed or corrupt during restore")
                            os.fchmod(output, 0o400); os.fsync(output)
                        finally: os.close(output)
                        os.rename(name + ".pending", name, src_dir_fd=destination, dst_dir_fd=destination)
                        os.fsync(destination)
                    finally: os.close(fd)
                finally: os.close(directory)
            return {"reference_id": reference.id, "path": str(target),
                    "manifest_sha256": next(o.sha256 for o in reference.objects if o.role == "manifest"),
                    "model_loaded": False}
        finally: os.close(destination)
