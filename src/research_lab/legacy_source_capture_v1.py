"""Explicit private legacy capture under the existing cooperative writer lock.

No Runtime construction, SQLite access to the source, retirement, credentials,
network, repair or authority. A successful capture is not a persistent fence.
The fixed exporter/auditor receives only bytes copied from the held source FD.
The administrator selects this release and exclusively owns its private output.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time

from .contracts import canonical_json
from .legacy_authority_snapshot_v1 import AuditLimits, LEGACY_CODEC_PROFILE, PINNED_STORAGE_SCHEMA_SHA256
from .legacy_snapshot_export_v1 import FILENAMES, export_snapshot


PROFILE = "legacy_source_capture_v1"
CHUNK = 1024 * 1024
MAX_SHM = 1024 * 1024


class SourceCaptureError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class FileIdentity:
    device: int
    inode: int


@dataclass(frozen=True)
class CaptureLimits:
    max_database_bytes: int = AuditLimits().max_database_bytes
    max_artifacts: int = 4096
    max_artifact_bytes: int = 1024 * 1024 * 1024
    max_total_artifact_bytes: int = 8 * 1024 * 1024 * 1024
    timeout_seconds: int = 300


@dataclass(frozen=True)
class SourceCapturePlan:
    capture_id: str
    source_root: Path
    destination: Path
    source_uid: int
    source_gid: int
    source_identity: FileIdentity
    database_identity: FileIdentity
    lock_identity: FileIdentity
    expected_event_head: str
    expected_event_count: int
    schema_version: int = 1
    profile: str = PROFILE
    storage_schema_sha256: str = PINNED_STORAGE_SCHEMA_SHA256
    codec: str = LEGACY_CODEC_PROFILE
    limits: CaptureLimits = CaptureLimits()


@dataclass(frozen=True)
class CaptureReceipt:
    capture_id: str
    manifest_sha256: str
    acknowledgement_sha256: str
    source_database_sha256: str
    source_logical_sha256: str
    source_event_head: str
    source_event_count: int
    registered_artifact_count: int
    registered_artifact_bytes: int
    schema_version: int = 1
    profile: str = PROFILE
    capture_under_cooperative_lock: bool = True
    host_fence_verified: bool = False
    source_retired: bool = False
    authority_activated: bool = False
    dispatch_authorized: bool = False
    all_new_effects_blocked: bool = True


def _need(value: bool, code: str) -> None:
    if not value:
        raise SourceCaptureError(code)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _pin(value) -> bool:
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _identity(info) -> FileIdentity:
    return FileIdentity(info.st_dev, info.st_ino)


def _metadata(info) -> dict:
    return {name: getattr(info, "st_" + name) for name in
            ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns")}


def _structure(info) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _clock(deadline: float) -> None:
    _need(time.monotonic() < deadline, "capture_timeout")


@contextmanager
def _owned():
    handles = []
    try:
        yield handles
    finally:
        primary = sys.exc_info()[1]
        failure = control = None
        for fd in reversed(handles):
            try:
                os.close(fd)
            except BaseException as error:
                if failure is None:
                    failure = error
                if not isinstance(error, Exception) and control is None:
                    control = error
        if control is not None and (primary is None or isinstance(primary, Exception)):
            raise control from primary
        if failure is not None and primary is None:
            raise failure


def _path(value: Path) -> None:
    _need(isinstance(value, Path) and value.is_absolute() and str(value) != "/" and
          ".." not in value.parts and "\x00" not in str(value) and len(str(value).encode()) <= 4096,
          "absolute_path_required")


def _plan(plan: SourceCapturePlan) -> bytes:
    _need(type(plan) is SourceCapturePlan, "closed_plan_required")
    _need(type(plan.schema_version) is int and plan.schema_version == 1 and plan.profile == PROFILE,
          "unsupported_capture_profile")
    _need(type(plan.capture_id) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", plan.capture_id),
          "invalid_capture_id")
    for path in (plan.source_root, plan.destination):
        _path(path)
    _need(plan.source_root != plan.destination and plan.source_root not in plan.destination.parents and
          plan.destination not in plan.source_root.parents, "overlapping_paths")
    _need(all(type(value) is int and 0 <= value < 2**31 for value in (plan.source_uid, plan.source_gid)),
          "invalid_source_owner")
    for value in (plan.source_identity, plan.database_identity, plan.lock_identity):
        _need(type(value) is FileIdentity and type(value.device) is int and type(value.inode) is int and
              value.device >= 0 and value.inode > 0, "invalid_source_identity")
    _need(plan.database_identity != plan.lock_identity, "overlapping_source_objects")
    _need(_pin(plan.expected_event_head) and type(plan.expected_event_count) is int and
          1 <= plan.expected_event_count <= AuditLimits().max_total_rows, "invalid_expected_head")
    _need(plan.storage_schema_sha256 == PINNED_STORAGE_SCHEMA_SHA256 and plan.codec == LEGACY_CODEC_PROFILE,
          "unsupported_source_profile")
    _need(type(plan.limits) is CaptureLimits, "closed_limits_required")
    maximum = CaptureLimits()
    for field in fields(maximum):
        value = getattr(plan.limits, field.name)
        _need(type(value) is int and 1 <= value <= getattr(maximum, field.name), "invalid_capture_limit")
    document = asdict(plan)
    document.update(source_root=str(plan.source_root), destination=str(plan.destination))
    return canonical_json(document)


def _ancestry(path: Path, handles: list[int], owners: set[int]):
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    handles.append(fd)
    chain = [(fd, None, None, _structure(os.fstat(fd)))]
    for component in path.parts[1:]:
        parent = os.fstat(fd)
        # Root-owned sticky shared temporary ancestry is safe under the explicit
        # no-malicious-same-UID assumption; the selected leaf remains private.
        sticky_root = parent.st_uid == 0 and bool(parent.st_mode & stat.S_ISVTX)
        _need(parent.st_uid in owners and (not parent.st_mode & 0o022 or sticky_root),
              "unsafe_directory_ancestry")
        child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        handles.append(child)
        chain.append((child, fd, component, _structure(os.fstat(child))))
        fd = child
    return fd, chain


def _check_chain(chain) -> None:
    for fd, parent, name, original in chain:
        _need(_structure(os.fstat(fd)) == original, "directory_identity_changed")
        if parent is not None:
            _need(_structure(os.stat(name, dir_fd=parent, follow_symlinks=False)) == original,
                  "directory_path_changed")


def _directory(info, uid: int, gid: int) -> None:
    _need(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
          (uid, gid, 0o700), "private_directory_required")


def _regular(info, uid: int, gid: int, mode: int) -> None:
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
          (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, gid, mode),
          "private_regular_file_required")


def _open_file(directory: int, name: str, handles: list[int]) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    handles.append(fd)
    return fd


def _unchanged(fd: int, directory: int, name: str, metadata: dict) -> None:
    _need(_metadata(os.fstat(fd)) == metadata and
          _metadata(os.stat(name, dir_fd=directory, follow_symlinks=False)) == metadata,
          "source_object_changed")


def _sidecars(directory: int, plan: SourceCapturePlan) -> dict:
    result = {}
    for suffix, maximum in (("-journal", -1), ("-wal", 0), ("-shm", MAX_SHM)):
        name = "lab.sqlite3" + suffix
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            result[name] = None
            continue
        _need(maximum >= 0, "source_journal_present")
        _regular(info, plan.source_uid, plan.source_gid, 0o600)
        _need(info.st_size <= maximum, "source_sidecar_not_quiescent")
        result[name] = _metadata(info)
    return result


def _read(fd: int, size: int, maximum: int, deadline: float) -> bytes:
    _need(0 <= size <= maximum, "source_size_exceeded")
    os.lseek(fd, 0, os.SEEK_SET)
    content = bytearray()
    while len(content) < size:
        _clock(deadline)
        part = os.read(fd, min(CHUNK, size - len(content)))
        _need(bool(part), "source_truncated")
        content.extend(part)
    _need(not os.read(fd, 1), "source_grew")
    return bytes(content)


def _hash(fd: int, size: int, deadline: float) -> str:
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        _clock(deadline)
        part = os.read(fd, min(CHUNK, remaining))
        _need(bool(part), "source_truncated")
        remaining -= len(part)
        digest.update(part)
    _need(not os.read(fd, 1), "source_grew")
    return digest.hexdigest()


def _write_all(fd: int, raw: bytes, deadline: float) -> None:
    view = memoryview(raw)
    while view:
        _clock(deadline)
        count = os.write(fd, view)
        _need(count > 0, "capture_write_failed")
        view = view[count:]


def _finish_file(fd: int, directory: int, pending: str, name: str) -> None:
    os.fsync(fd)
    os.fchmod(fd, 0o400)
    os.fsync(fd)
    # Only the administrator owns the output. link() still refuses replacement;
    # interruption may retain a pending file or two links, never a valid ack.
    os.link(pending, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    os.unlink(pending, dir_fd=directory)
    os.fsync(directory)


def _publish(directory: int, name: str, raw: bytes, deadline: float) -> None:
    pending = ".partial-" + name
    with _owned() as handles:
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        handles.append(fd)
        _write_all(fd, raw, deadline)
        _finish_file(fd, directory, pending, name)


def _copy_artifact(source: int, destination: int, item: dict, plan: SourceCapturePlan,
                   deadline: float) -> dict:
    name, size = item["sha256"], item["size_bytes"]
    with _owned() as handles:
        source_fd = _open_file(source, name, handles)
        before = os.fstat(source_fd)
        _regular(before, plan.source_uid, plan.source_gid, 0o400)
        _need(before.st_size == size, "artifact_size_changed")
        original = _metadata(before)
        pending = ".partial-" + name
        target_fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                            0o600, dir_fd=destination)
        handles.append(target_fd)
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            _clock(deadline)
            part = os.read(source_fd, min(CHUNK, remaining))
            _need(bool(part), "artifact_truncated")
            remaining -= len(part)
            digest.update(part)
            _write_all(target_fd, part, deadline)
        _need(not os.read(source_fd, 1) and digest.hexdigest() == name, "artifact_digest_changed")
        _unchanged(source_fd, source, name, original)
        _finish_file(target_fd, destination, pending, name)
        return original


def _check_artifact(directory: int, item: dict, uid: int, gid: int, deadline: float,
                    expected_metadata: dict | None = None) -> None:
    with _owned() as handles:
        fd = _open_file(directory, item["sha256"], handles)
        info = os.fstat(fd)
        _regular(info, uid, gid, 0o400)
        metadata = _metadata(info)
        _need(expected_metadata is None or metadata == expected_metadata, "artifact_identity_changed")
        _need(info.st_size == item["size_bytes"] and _hash(fd, info.st_size, deadline) == item["sha256"],
              "artifact_digest_changed")
        _unchanged(fd, directory, item["sha256"], metadata)


def _retained(directory: int, name: str, maximum: int, deadline: float) -> bytes:
    with _owned() as handles:
        fd = _open_file(directory, name, handles)
        info = os.fstat(fd)
        _regular(info, os.geteuid(), os.getegid(), 0o400)
        raw = _read(fd, info.st_size, maximum, deadline)
        _unchanged(fd, directory, name, _metadata(info))
        return raw


def _capture(plan: SourceCapturePlan, plan_bytes: bytes) -> CaptureReceipt:
    deadline = time.monotonic() + plan.limits.timeout_seconds
    with _owned() as handles:
        source, source_chain = _ancestry(plan.source_root, handles, {0, plan.source_uid, os.geteuid()})
        _directory(os.fstat(source), plan.source_uid, plan.source_gid)
        _need(_identity(os.fstat(source)) == plan.source_identity, "source_root_identity_changed")
        parent, parent_chain = _ancestry(plan.destination.parent, handles, {0, os.geteuid()})
        _directory(os.fstat(parent), os.geteuid(), os.getegid())
        try:
            os.stat(plan.destination.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise SourceCaptureError("destination_exists")
        lock = _open_file(source, ".coordinator.lock", handles)
        lock_info = os.fstat(lock)
        _regular(lock_info, plan.source_uid, plan.source_gid, 0o600)
        _need(lock_info.st_size == 0 and _identity(lock_info) == plan.lock_identity, "lock_identity_changed")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SourceCaptureError("source_writer_busy") from None
        _unchanged(lock, source, ".coordinator.lock", _metadata(lock_info))
        _check_chain(source_chain)
        sidecars = _sidecars(source, plan)
        database = _open_file(source, "lab.sqlite3", handles)
        database_info = os.fstat(database)
        _regular(database_info, plan.source_uid, plan.source_gid, 0o600)
        _need(_identity(database_info) == plan.database_identity and
              100 <= database_info.st_size <= plan.limits.max_database_bytes, "database_identity_or_size_changed")
        source_artifacts = os.open("artifacts", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                   dir_fd=source)
        handles.append(source_artifacts)
        _directory(os.fstat(source_artifacts), plan.source_uid, plan.source_gid)
        artifact_directory_identity = _structure(os.fstat(source_artifacts))
        source_directories = {_identity(os.fstat(source)), _identity(os.fstat(source_artifacts))}
        _need(all(_identity(os.fstat(fd)) not in source_directories for fd, _, _, _ in parent_chain),
              "destination_aliases_source_directory")
        os.mkdir(plan.destination.name, mode=0o700, dir_fd=parent)
        os.fsync(parent)
        destination = os.open(plan.destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=parent)
        handles.append(destination)
        _directory(os.fstat(destination), os.geteuid(), os.getegid())
        destination_identity = _structure(os.fstat(destination))
        intent = canonical_json({"schema_version": 1, "profile": PROFILE, "capture_id": plan.capture_id,
                                 "plan": json.loads(plan_bytes), "plan_sha256": _sha(plan_bytes),
                                 "retry_authorized": False, "activation_permitted": False})
        _publish(destination, "capture.intent.json", intent, deadline)
        original = _read(database, database_info.st_size, plan.limits.max_database_bytes, deadline)
        _unchanged(database, source, "lab.sqlite3", _metadata(database_info))
        _need(_sidecars(source, plan) == sidecars, "source_sidecars_changed")
        source_sha = _sha(original)
        _clock(deadline)
        exported = export_snapshot(original, destination=plan.destination / "export",
                                   expected_source_sha256=source_sha,
                                   expected_storage_schema_sha256=plan.storage_schema_sha256,
                                   expected_codec=plan.codec,
                                   timeout_seconds=max(1, min(300, math.floor(deadline - time.monotonic()))))
        _clock(deadline)
        export_fd = os.open("export", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=destination)
        handles.append(export_fd)
        _directory(os.fstat(export_fd), os.geteuid(), os.getegid())
        export_identity = _structure(os.fstat(export_fd))
        manifest_bytes = _retained(export_fd, "manifest.json", CHUNK, deadline)
        _need(_sha(manifest_bytes) == exported["manifest_sha256"] and
              manifest_bytes == canonical_json(exported["manifest"]), "export_manifest_changed")
        manifest = exported["manifest"]
        _need(manifest["source_event_head"] == plan.expected_event_head and
              manifest["source_event_count"] == plan.expected_event_count, "expected_source_head_changed")
        for role in ("source", "derivative", "audit", "intent"):
            ref = manifest[role]
            body = _retained(export_fd, ref["filename"], max(AuditLimits().max_database_bytes,
                                                         AuditLimits().max_report_bytes), deadline)
            _need(len(body) == ref["size_bytes"] and _sha(body) == ref["sha256"], "export_object_changed")
        report_raw = _retained(export_fd, "audit.json", AuditLimits().max_report_bytes, deadline)
        report = json.loads(report_raw)
        _need(canonical_json(report) == report_raw, "audit_encoding_changed")
        inventory = report["artifacts"]["inventory"]
        _need(type(inventory) is list and len(inventory) == report["artifacts"]["count"] and
              len(inventory) <= plan.limits.max_artifacts and
              _sha(canonical_json(inventory)) == report["artifacts"]["inventory_sha256"], "artifact_inventory_invalid")
        total = 0
        names = set()
        for item in inventory:
            _need(type(item) is dict and set(item) == {"sha256", "size_bytes", "media_type", "visibility", "purpose"} and
                  _pin(item["sha256"]) and item["sha256"] not in names and type(item["size_bytes"]) is int and
                  0 <= item["size_bytes"] <= plan.limits.max_artifact_bytes, "artifact_inventory_invalid")
            names.add(item["sha256"])
            total += item["size_bytes"]
            _need(total <= plan.limits.max_total_artifact_bytes, "artifact_total_exceeded")
        os.mkdir("artifacts", mode=0o700, dir_fd=destination)
        os.fsync(destination)
        artifacts = os.open("artifacts", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=destination)
        handles.append(artifacts)
        _directory(os.fstat(artifacts), os.geteuid(), os.getegid())
        output_artifact_identity = _structure(os.fstat(artifacts))
        observed = {item["sha256"]: _copy_artifact(source_artifacts, artifacts, item, plan, deadline)
                    for item in inventory}

        def source_check():
            _clock(deadline)
            _check_chain(source_chain)
            _unchanged(lock, source, ".coordinator.lock", _metadata(lock_info))
            _unchanged(database, source, "lab.sqlite3", _metadata(database_info))
            _need(_sidecars(source, plan) == sidecars, "source_sidecars_changed")
            _need(_structure(os.fstat(source_artifacts)) == artifact_directory_identity and
                  _structure(os.stat("artifacts", dir_fd=source, follow_symlinks=False)) == artifact_directory_identity,
                  "artifact_directory_changed")

        def output_check(extra):
            _check_chain(parent_chain)
            _need(_structure(os.fstat(destination)) == destination_identity and
                  _structure(os.stat(plan.destination.name, dir_fd=parent, follow_symlinks=False)) == destination_identity,
                  "destination_changed")
            _need(_structure(os.fstat(export_fd)) == export_identity and
                  _structure(os.stat("export", dir_fd=destination, follow_symlinks=False)) == export_identity,
                  "export_directory_changed")
            _need(_structure(os.fstat(artifacts)) == output_artifact_identity and
                  _structure(os.stat("artifacts", dir_fd=destination, follow_symlinks=False)) == output_artifact_identity,
                  "output_artifact_directory_changed")
            _need(set(os.listdir(export_fd)) == FILENAMES and set(os.listdir(artifacts)) == names and
                  set(os.listdir(destination)) == {"capture.intent.json", "export", "artifacts", *extra},
                  "unexpected_capture_member")

        source_check()
        _need(_hash(database, database_info.st_size, deadline) == source_sha, "source_database_changed")
        for item in inventory:
            _check_artifact(source_artifacts, item, plan.source_uid, plan.source_gid, deadline, observed[item["sha256"]])
            _check_artifact(artifacts, item, os.geteuid(), os.getegid(), deadline)
        source_check()
        output_check(set())
        _need(_retained(destination, "capture.intent.json", CHUNK, deadline) == intent, "capture_intent_changed")
        # Recheck every export output after the potentially lengthy blob copy.
        _need(_retained(export_fd, "manifest.json", CHUNK, deadline) == manifest_bytes, "export_manifest_changed")
        for role in ("source", "derivative", "audit", "intent"):
            ref = manifest[role]
            body = _retained(export_fd, ref["filename"], max(AuditLimits().max_database_bytes,
                                                         AuditLimits().max_report_bytes), deadline)
            _need(len(body) == ref["size_bytes"] and _sha(body) == ref["sha256"], "export_object_changed")
        final = {"schema_version": 1, "profile": PROFILE, "private": True, "capture_id": plan.capture_id,
                 "plan_sha256": _sha(plan_bytes), "source": {
                     "directory": asdict(plan.source_identity), "database": _metadata(database_info),
                     "lock": _metadata(lock_info), "sidecars": sidecars,
                     "database_sha256": source_sha, "database_bytes": len(original),
                     "event_head": manifest["source_event_head"], "event_count": manifest["source_event_count"],
                     "initial_event_id": manifest["source_initial_event_id"],
                     "initial_event_hash": manifest["source_initial_event_hash"],
                     "logical_database_sha256": manifest["logical_database_sha256"]},
                 "export_manifest": {"filename": "export/manifest.json", "sha256": _sha(manifest_bytes),
                                     "size_bytes": len(manifest_bytes)},
                 "artifacts": {"inventory": inventory, "inventory_sha256": report["artifacts"]["inventory_sha256"],
                               "count": len(inventory), "total_bytes": total, "contents_verified": True},
                 "checks": {"cooperative_exclusive_lock_held": True, "source_bytes_unchanged_during_capture": True,
                            "registered_artifact_contents_verified": True, "original_source_tree_preserved": True},
                 "trust": {"source_latest_after_unlock_verified": False, "host_fence_verified": False,
                           "source_retired": False, "external_liabilities_complete": False,
                           "relational_state_replayed": False, "authority_activated": False,
                           "dispatch_authorized": False, "all_new_effects_blocked": True},
                 "limitations": ["The existing lock excludes cooperating writers only during this capture.",
                     "No service shutdown, persistent host fence, source retirement or activation was performed.",
                     "Hidden descendant mount aliases require administrator mount enrollment; this is not a universal alias proof.",
                     "Source extras, external objects and independent journals were not copied or interpreted.",
                     "Private classifications and original references are retained, not converted into new grants.",
                     "A later final fence must recheck this exact source and complete captured artifact closure."]}
        final_bytes = canonical_json(final)
        _need(len(final_bytes) <= AuditLimits().max_report_bytes, "capture_manifest_too_large")
        source_check()
        _publish(destination, "capture.manifest.json", final_bytes, deadline)
        acknowledgement = canonical_json({"schema_version": 1, "profile": PROFILE, "capture_id": plan.capture_id,
                                           "manifest_sha256": _sha(final_bytes), "manifest_bytes": len(final_bytes),
                                           "publication_status": "candidate_data_ready", "outer_terminal_required": True,
                                           "retry_authorized": False, "activation_permitted": False})
        source_check()
        output_check({"capture.manifest.json"})
        _publish(destination, "CAPTURED.json", acknowledgement, deadline)
        source_check()
        output_check({"capture.manifest.json", "CAPTURED.json"})
        _need(_retained(destination, "capture.manifest.json", AuditLimits().max_report_bytes, deadline) == final_bytes and
              _retained(destination, "CAPTURED.json", CHUNK, deadline) == acknowledgement,
              "capture_receipt_changed")
        os.fsync(destination)
        os.fsync(parent)
        source_check()
        return CaptureReceipt(plan.capture_id, _sha(final_bytes), _sha(acknowledgement), source_sha,
                              manifest["logical_database_sha256"], manifest["source_event_head"],
                              manifest["source_event_count"], len(inventory), total)


def capture_source(plan: SourceCapturePlan) -> CaptureReceipt:
    """One private copy; failed/partial destinations are retained and never reused."""
    try:
        return _capture(plan, _plan(plan))
    except SourceCaptureError:
        raise
    except Exception:
        raise SourceCaptureError("source_capture_failed") from None
