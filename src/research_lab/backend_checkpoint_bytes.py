"""Streaming read-only verification of backend-held checkpoint objects.

This is an observation, not publication or durable custody. A later loader must
reverify under exclusive immutable storage custody; paths are not load authority.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat

from .contracts import require
from .large_model_reference import validate_reference


@contextmanager
def _directory(root, *, held_fd=None):
    path = Path(root)
    require(path.is_absolute() and ".." not in path.parts,
            "Absolute backend root without traversal required")
    if held_fd is not None:
        # A supervisor may already hold the enrolled directory. Borrow only that
        # open object. Neither a request field nor a pathname supplies this fd.
        require(type(held_fd) is int and held_fd >= 0, "Open directory descriptor required")
        fd = os.dup(held_fd)
        try:
            info = os.fstat(fd)
            require(stat.S_ISDIR(info.st_mode) and os.path.samestat(info, path.lstat()),
                    "Held checkpoint directory differs from its declared name")
            yield fd
            require(os.path.samestat(info, path.lstat()), "Declared checkpoint directory changed")
        finally:
            os.close(fd)
        return
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def verify_checkpoint_bytes(root, value, *, expected_context, max_total_bytes, publication_fd=None):
    """Read every exact object without copying checkpoint bytes to coordinator.

    Caller authenticates the volume mount and context. Storage must be private
    and single-writer. Directory descriptors defeat symlink traversal; fstat
    detects ordinary concurrent changes, not malicious filesystem behavior.
    No deserialization or model loading occurs. Errors return no success receipt.
    """
    reference = validate_reference(value, expected_context=expected_context,
                                   max_total_bytes=max_total_bytes)
    verified = []
    with _directory(root, held_fd=publication_fd) as root_fd:
        for obj in reference.objects:
            parent = os.dup(root_fd)
            try:
                parts = obj.relative_path.split("/")
                for component in parts[:-1]:
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                    dir_fd=parent)
                    os.close(parent)
                    parent = child
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=parent)
                try:
                    before = os.fstat(fd)
                    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                            and before.st_size == obj.size_bytes, "Object type or size mismatch")
                    hasher, total = hashlib.sha256(), 0
                    while True:
                        block = os.read(fd, min(8 * 1024**2, obj.size_bytes - total + 1))
                        if not block:
                            break
                        total += len(block)
                        require(total <= obj.size_bytes, "Object grew during verification")
                        hasher.update(block)
                    after = os.fstat(fd)
                    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
                    require(all(getattr(before, f) == getattr(after, f) for f in fields)
                            and total == obj.size_bytes and hasher.hexdigest() == obj.sha256,
                            "Object changed or digest mismatch")
                    verified.append({"role": obj.role, "sha256": obj.sha256, "size_bytes": total})
                finally:
                    os.close(fd)
            finally:
                os.close(parent)
    return {"schema": "backend-checkpoint-byte-observation/1", "reference_id": reference.id,
            "verified_objects": verified, "verified_bytes": sum(o["size_bytes"] for o in verified),
            "model_loaded": False, "published": False, "authorization": False}
