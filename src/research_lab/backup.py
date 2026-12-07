"""Explicit local backup/restore operations. No query-triggered recovery.

Cloud encryption and replacement-host operation remain separately qualified.
Never treat an on-disk manifest alone as proof of remote backup durability.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import sqlite3

from .artifacts import ArtifactStore
from .contracts import canonical_json, require, require_digest
from .runtime import Runtime


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())


def backup(runtime: Runtime, destination: Path) -> dict:
    """Consistent DB snapshot and every registered local blob, private by default."""
    require(not destination.exists(), "Backup destination must be new")
    destination.mkdir(parents=True, mode=0o700)
    target = destination / "lab.sqlite3"
    # Coordinator-only access; no worker is given this capability. Snapshot is
    # taken under its shared read lock, never from a torn copy of SQLite files.
    with runtime._read() as source:
        head = runtime._head(source)
        artifacts = [dict(row) for row in source.execute("SELECT * FROM artifacts ORDER BY sha256")]
        connection = sqlite3.connect(target)
        try:
            source.backup(connection)
        finally:
            connection.close()
    os.chmod(target, 0o600)
    with target.open("rb") as stream:
        os.fsync(stream.fileno())
    store = ArtifactStore(destination / "artifacts"); store.initialize()
    for artifact in artifacts:
        data = runtime.artifacts.read(artifact["sha256"])
        require(len(data) == artifact["size_bytes"], "Referenced artifact size changed")
        require(store.put(data) == artifact["sha256"], "Backup artifact identity mismatch")
    manifest = {"schema_version": 1, "coordinator_head": head,
                "database_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                "artifacts": artifacts, "contains_private_material": True,
                "remote_durability_verified": False}
    payload = canonical_json(manifest)
    _write_new(destination / "manifest.json", payload)
    ArtifactStore._sync_directory(destination)
    return {"manifest_sha256": hashlib.sha256(payload).hexdigest(), "head": head,
            "artifact_count": len(artifacts), "backup_scope": "local_only"}


def restore(source: Path, destination: Path, *, expected_manifest_sha256: str) -> Runtime:
    require_digest(expected_manifest_sha256)
    require(not destination.exists(), "Restore never overwrites an existing coordinator")
    raw = (source / "manifest.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected_manifest_sha256, "Backup manifest hash changed")
    manifest = json.loads(raw)
    require(manifest["schema_version"] == 1, "Unsupported backup schema")
    db_bytes = (source / "lab.sqlite3").read_bytes()
    require(hashlib.sha256(db_bytes).hexdigest() == manifest["database_sha256"], "Backup database hash changed")
    retained = ArtifactStore(source / "artifacts")
    for artifact in manifest["artifacts"]:
        require(retained.verify(artifact["sha256"])["size_bytes"] == artifact["size_bytes"], "Backup artifact changed")
    destination.mkdir(parents=True, mode=0o700)
    _write_new(destination / "lab.sqlite3", db_bytes)
    _write_new(destination / ".coordinator.lock", b"")
    store = ArtifactStore(destination / "artifacts"); store.initialize()
    for artifact in manifest["artifacts"]:
        store.put(retained.read(artifact["sha256"]))
    ArtifactStore._sync_directory(destination)
    runtime = Runtime(destination)
    require(runtime.snapshot()["head"] == manifest["coordinator_head"], "Restored coordinator head mismatch")
    runtime.verify_events()
    # Do not clear uncertain effects, reset claims, resume jobs or create sends.
    return runtime

