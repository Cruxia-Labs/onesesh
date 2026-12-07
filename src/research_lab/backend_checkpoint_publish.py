"""One-shot local publication for joint language checkpoints on private storage.

No Modal commit, coordinator acceptance, load, or dispatch authority is implied.
An incomplete destination is retained and must never be blindly reused.
"""
import hashlib
import json
import os
from pathlib import Path
import stat

from .backend_checkpoint_bytes import _directory, verify_checkpoint_bytes
from .contracts import canonical_json, require, require_digest
from .large_model_reference import validate_reference


def _unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate manifest key")
        result[key] = value
    return result


def _read_manifest(source_fd, expected_sha):
    fd = os.open("manifest.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_fd)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and 0 < info.st_size <= 1024**2, "Invalid manifest file")
        data = b""
        while len(data) <= 1024**2:
            chunk = os.read(fd, min(65536, 1024**2 + 1 - len(data)))
            if not chunk: break
            data += chunk
        require(hashlib.sha256(data).hexdigest() == expected_sha, "Manifest pin mismatch")
        return data
    finally:
        os.close(fd)


def publish_joint_checkpoint(source_root, destination_root, *, expected_manifest_sha256,
                             expected_context, max_total_bytes, publication_fd=None):
    """Publish copied objects then an exclusive reference.json visibility marker.

    Both roots must already exist and be private single-writer directories. The
    expected manifest digest comes from the trusted training result. Semantic
    compatibility is still enforced by the existing joint checkpoint loader.
    Failed attempts retain their exclusive directory for reconciliation.
    """
    require_digest(expected_manifest_sha256)
    with _directory(source_root) as source, _directory(destination_root, held_fd=publication_fd) as destination:
        raw = _read_manifest(source, expected_manifest_sha256)
        metadata = json.loads(raw, object_pairs_hook=_unique,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))
        require(type(metadata) is dict and metadata.get("format") == "joint-full-checkpoint/2"
                and metadata.get("payload_file") == "payload.pt", "Unsupported checkpoint layout")
        value = dict(expected_context, schema="backend-checkpoint-joint/1", backend="modal-volume",
            completed_updates=metadata.get("step"), objects=[
                dict(role="manifest", sha256=expected_manifest_sha256, size_bytes=len(raw)),
                dict(role="payload", sha256=metadata.get("payload_sha256"), size_bytes=metadata.get("payload_bytes"))])
        reference = validate_reference(value, expected_context=expected_context, max_total_bytes=max_total_bytes)
        value = reference.document
        os.mkdir(reference.id, mode=0o700, dir_fd=destination)
        os.fsync(destination)
        publication = os.open(reference.id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=destination)
        try:
            for obj in reference.objects:
                parent = os.dup(publication)
                try:
                    for component in obj.relative_path.split("/")[:-1]:
                        try: os.mkdir(component, mode=0o700, dir_fd=parent)
                        except FileExistsError: pass
                        child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                        os.fsync(parent)
                        os.close(parent)
                        parent = child
                    output = os.open(obj.sha256, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     0o600, dir_fd=parent)
                    try:
                        with os.fdopen(output, "wb", closefd=False) as stream:
                            if obj.role == "manifest":
                                stream.write(raw)
                            else:
                                fd = os.open("payload.pt", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
                                try:
                                    info = os.fstat(fd)
                                    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                                            and info.st_size == obj.size_bytes, "Invalid payload file")
                                    total = 0
                                    while True:
                                        chunk = os.read(fd, min(8*1024**2, obj.size_bytes-total+1))
                                        if not chunk: break
                                        total += len(chunk)
                                        require(total <= obj.size_bytes, "Payload grew during copy")
                                        stream.write(chunk)
                                finally: os.close(fd)
                            stream.flush()
                            os.fsync(output)
                            os.fchmod(output, 0o400)
                    finally: os.close(output)
                    os.fsync(parent)
                finally: os.close(parent)
            # Verification of destination bytes happens before its visibility marker.
            observation = verify_checkpoint_bytes(Path(destination_root) / reference.id, value,
                expected_context=expected_context, max_total_bytes=max_total_bytes,
                publication_fd=publication)
            marker = canonical_json(value)
            fd = os.open("reference.pending", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400, dir_fd=publication)
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(marker)
                    stream.flush()
                    os.fsync(fd)
            finally: os.close(fd)
            os.link("reference.pending", "reference.json", src_dir_fd=publication, dst_dir_fd=publication,
                    follow_symlinks=False)
            os.fsync(publication)
            os.unlink("reference.pending", dir_fd=publication)
            os.fsync(publication)
            return {"reference": value, "reference_id": reference.id,
                    "byte_observation": observation, "local_publication": True,
                    "remote_commit_verified": False, "model_loaded": False}
        finally: os.close(publication)
