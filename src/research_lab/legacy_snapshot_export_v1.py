"""Explicit private SQLite snapshot export, without source repair or activation.

The caller supplies bytes, not a live database path. Original bytes are retained
unchanged. SQLite produces a separate DELETE-mode derivative, whose complete
logical identity and original event head must match the readonly original view.
This cannot prove that unprovided WAL transactions or newer source facts do not
exist. Administrator-selected scratch custody is required throughout export.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import fields
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import time

from . import legacy_authority_snapshot_v1 as audit
from .contracts import canonical_json


PROFILE = "legacy_snapshot_export_v1"
FILENAMES = frozenset({"export.intent.json", "original.sqlite3", "logical.sqlite3", "audit.json", "manifest.json"})
SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")


class SnapshotExportError(ValueError):
    """Fixed diagnostics never include paths, SQL text or private payloads."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise SnapshotExportError(code)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _directory(info: os.stat_result) -> None:
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
             stat.S_IMODE(info.st_mode) == 0o700, "private_directory_required")


def _file(info: os.stat_result, *, mode: int) -> None:
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
             info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode, "private_regular_file_required")


def _write_new(directory_fd: int, name: str, raw: bytes) -> tuple:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
    try:
        _file(os.fstat(fd), mode=0o600)
        with os.fdopen(os.dup(fd), "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.fchmod(fd, 0o400)
        os.fsync(fd)
        identity = _identity(os.fstat(fd))
    finally:
        os.close(fd)
    os.fsync(directory_fd)
    return identity


def _check_file(directory_fd: int, name: str, *, sha256: str, size_bytes: int,
                identity: tuple | None = None) -> tuple:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        _file(before, mode=0o400)
        _require(before.st_size == size_bytes and (identity is None or _identity(before) == identity),
                 "retained_file_identity_changed")
        digest = hashlib.sha256()
        remaining = size_bytes
        while remaining:
            part = os.read(fd, min(1024 * 1024, remaining))
            _require(bool(part), "retained_file_truncated")
            digest.update(part)
            remaining -= len(part)
        _require(not os.read(fd, 1), "retained_file_grew")
        _require(digest.hexdigest() == sha256 and _identity(os.fstat(fd)) == _identity(before),
                 "retained_file_contents_changed")
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        _require(_identity(current) == _identity(before), "retained_file_path_changed")
        return _identity(before)
    finally:
        os.close(fd)


def _check_tree(destination: Path, directory_fd: int, directory_identity: tuple,
                parent_fd: int, parent_identity: tuple, *, allowed: set[str]) -> None:
    parent_info = os.fstat(parent_fd)
    _directory(parent_info)
    _require((parent_info.st_dev, parent_info.st_ino) == parent_identity,
             "scratch_parent_identity_changed")
    parent_path_info = destination.parent.stat(follow_symlinks=False)
    _require((parent_path_info.st_dev, parent_path_info.st_ino) == parent_identity and
             not destination.parent.is_symlink(), "scratch_parent_path_changed")
    info = os.fstat(directory_fd)
    _directory(info)
    _require((info.st_dev, info.st_ino) == directory_identity, "scratch_identity_changed")
    path_info = os.stat(destination.name, dir_fd=parent_fd, follow_symlinks=False)
    _require((path_info.st_dev, path_info.st_ino) == directory_identity and stat.S_ISDIR(path_info.st_mode),
             "scratch_path_changed")
    entries = set(os.listdir(directory_fd))
    _require(entries <= allowed, "unexpected_scratch_member")
    _require(not any(name.endswith(SIDECAR_SUFFIXES) for name in entries), "sqlite_sidecar_forbidden")


def _configure_original(connection: sqlite3.Connection, limits: audit.AuditLimits) -> None:
    connection.enable_load_extension(False)
    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limits.max_cell_bytes)
    connection.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096)
    connection.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 128)
    connection.execute("PRAGMA trusted_schema=OFF")
    connection.execute("PRAGMA query_only=ON")
    connection.execute("PRAGMA foreign_keys=ON")
    remaining = limits.max_vm_steps

    def progress():
        nonlocal remaining
        remaining -= 1000
        return int(remaining < 0)

    connection.set_progress_handler(progress, 1000)
    allowed_pragmas = {"trusted_schema", "query_only", "foreign_keys", "table_xinfo",
                       "foreign_key_list", "index_list", "integrity_check", "foreign_key_check"}

    def authorize(action, arg1, arg2, database, source):
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ):
            return sqlite3.SQLITE_OK if database in (None, "main") else sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_PRAGMA and arg1 in allowed_pragmas:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    connection.set_authorizer(authorize)


def _original_identity(connection: sqlite3.Connection, limits: audit.AuditLimits) -> dict:
    # Reuse the qualified pure schema/row/codec checks, not Runtime callbacks.
    schema = audit._schema(connection)
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(audit.LEGACY_SCHEMA_SQL)
        _require(schema == audit._schema(reference) and audit._shape(connection) == audit._shape(reference),
                 "actual_schema_mismatch")
    _require(connection.execute("PRAGMA main.integrity_check(1)").fetchmany(2) == [("ok",)],
             "original_integrity_failed")
    _require(not connection.execute("PRAGMA main.foreign_key_check").fetchmany(1),
             "original_foreign_key_violation")
    tables, inventory = audit._read_tables(connection, limits)
    unresolved = []
    audit._meta(tables, limits, unresolved)
    events = audit._verify_events(tables, limits, unresolved)
    first = min(tables["events"], key=lambda item: item["seq"])
    return {"logical_database_sha256": audit._digest({"schema": schema, "tables": inventory}),
            "event_head": events["event_head"], "event_count": events["event_count"],
            "initial_event_id": first["id"], "initial_event_hash": first["hash"]}


def _backup_original(source: sqlite3.Connection, derivative: Path, *, timeout_seconds: int,
                     limits: audit.AuditLimits) -> None:
    started = time.monotonic()
    uri = derivative.as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=1)) as target:
        target.enable_load_extension(False)
        target.execute("PRAGMA trusted_schema=OFF")
        target.execute("PRAGMA synchronous=FULL")
        _require(target.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                 "derivative_journal_mode_invalid")

        def progress(status, remaining, total):
            _require(time.monotonic() - started <= timeout_seconds, "backup_timeout")
            _require(0 <= remaining <= total <= limits.max_database_bytes // 512, "backup_page_bound_exceeded")
            _require(status in (sqlite3.SQLITE_OK, sqlite3.SQLITE_DONE), "backup_not_quiescent")

        source.backup(target, pages=256, progress=progress, sleep=0.0)
        # SQLite may preserve the source's WAL header during backup. Conversion
        # is explicit on the *new* derivative and never patches original bytes.
        _require(target.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                 "derivative_journal_mode_invalid")
        _require(time.monotonic() - started <= timeout_seconds, "backup_timeout")


def export_snapshot(source_bytes: bytes, *, destination: Path,
                    expected_source_sha256: str, expected_storage_schema_sha256: str,
                    expected_codec: str = audit.LEGACY_CODEC_PROFILE,
                    limits: audit.AuditLimits = audit.AuditLimits(), timeout_seconds: int = 60) -> dict:
    """Explicitly export immutable supplied bytes into a new private directory.

    No file selected by the caller is read as a source. The caller must own the
    selected scratch tree exclusively. Failures retain partial private outputs;
    no existing directory is reused, cleaned, repaired or overwritten.
    """
    _require(type(source_bytes) is bytes and type(limits) is audit.AuditLimits, "invalid_export_input")
    maximum = audit.AuditLimits()
    for field in fields(audit.AuditLimits):
        value = getattr(limits, field.name)
        _require(type(value) is int and 0 < value <= getattr(maximum, field.name), "invalid_limits")
    _require(100 <= len(source_bytes) <= limits.max_database_bytes, "source_size_invalid")
    _require(audit._is_sha(expected_source_sha256) and _sha(source_bytes) == expected_source_sha256,
             "source_digest_mismatch")
    _require(expected_storage_schema_sha256 == audit.PINNED_STORAGE_SCHEMA_SHA256 and
             expected_codec == audit.LEGACY_CODEC_PROFILE, "unsupported_source_profile")
    _require(source_bytes[:16] == b"SQLite format 3\x00" and
             source_bytes[18:20] in (b"\x01\x01", b"\x02\x02"), "source_header_invalid")
    _require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 300, "invalid_timeout")
    _require(isinstance(destination, Path) and destination.is_absolute() and
             destination.name not in ("", ".", ".."), "absolute_destination_required")
    # Reject symlinked ancestors rather than accepting a pathname that resolves
    # to another tree. No input source path is ever constructed from this value.
    parent_fd = directory_fd = derivative_fd = None
    try:
        _require(destination.parent.resolve(strict=True) == destination.parent,
                 "scratch_parent_must_be_canonical")
        parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        parent_info = os.fstat(parent_fd)
        _directory(parent_info)
        parent_identity = (parent_info.st_dev, parent_info.st_ino)
        os.mkdir(destination.name, mode=0o700, dir_fd=parent_fd)
        os.fsync(parent_fd)
        directory_fd = os.open(destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        directory_info = os.fstat(directory_fd)
        _directory(directory_info)
        directory_identity = (directory_info.st_dev, directory_info.st_ino)

        def tree(allowed):
            _check_tree(destination, directory_fd, directory_identity, parent_fd, parent_identity, allowed=set(allowed))

        intent = canonical_json({"schema_version": 1, "profile": PROFILE,
            "source_sha256": expected_source_sha256, "source_bytes": len(source_bytes),
            "source_storage_schema_sha256": expected_storage_schema_sha256, "source_codec": expected_codec,
            "source_latest_state_verified": False, "authority_activated": False})
        _write_new(directory_fd, "export.intent.json", intent)
        original_identity = _write_new(directory_fd, "original.sqlite3", source_bytes)
        tree({"export.intent.json", "original.sqlite3"})
        _check_file(directory_fd, "original.sqlite3", sha256=expected_source_sha256,
                    size_bytes=len(source_bytes), identity=original_identity)

        original_uri = (destination / "original.sqlite3").as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(original_uri, uri=True, isolation_level=None, timeout=1)) as original:
            _configure_original(original, limits)
            original_logical = _original_identity(original, limits)
            tree({"export.intent.json", "original.sqlite3"})
            _check_file(directory_fd, "original.sqlite3", sha256=expected_source_sha256,
                        size_bytes=len(source_bytes), identity=original_identity)
            derivative_fd = os.open("logical.sqlite3", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                    0o600, dir_fd=directory_fd)
            _file(os.fstat(derivative_fd), mode=0o600)
            derivative_initial = os.fstat(derivative_fd)
            _backup_original(original, destination / "logical.sqlite3", timeout_seconds=timeout_seconds, limits=limits)
            # No source re-reading/repair occurs during conversion. Recompute
            # the original logical view again while the same RO handle is held.
            _require(_original_identity(original, limits) == original_logical, "original_logical_state_changed")
        tree({"export.intent.json", "original.sqlite3", "logical.sqlite3"})
        _check_file(directory_fd, "original.sqlite3", sha256=expected_source_sha256,
                    size_bytes=len(source_bytes), identity=original_identity)
        derivative_info = os.fstat(derivative_fd)
        _file(derivative_info, mode=0o600)
        _require((derivative_info.st_dev, derivative_info.st_ino) ==
                 (derivative_initial.st_dev, derivative_initial.st_ino) and
                 100 <= derivative_info.st_size <= limits.max_database_bytes, "derivative_identity_invalid")
        derivative_path_info = os.stat("logical.sqlite3", dir_fd=directory_fd, follow_symlinks=False)
        _require(_identity(derivative_path_info) == _identity(derivative_info), "derivative_path_changed")
        os.fsync(derivative_fd)
        os.fchmod(derivative_fd, 0o400)
        os.fsync(derivative_fd)
        with os.fdopen(os.dup(derivative_fd), "rb") as stream:
            stream.seek(0)
            derivative_bytes = stream.read(limits.max_database_bytes + 1)
        _require(len(derivative_bytes) == derivative_info.st_size and derivative_bytes[18:20] == b"\x01\x01",
                 "derivative_not_standalone_delete")
        derivative_sha = _sha(derivative_bytes)
        derivative_identity = _check_file(directory_fd, "logical.sqlite3", sha256=derivative_sha,
                                         size_bytes=len(derivative_bytes))
        report = audit.audit_snapshot(derivative_bytes, expected_database_sha256=derivative_sha,
            expected_storage_schema_sha256=expected_storage_schema_sha256, expected_codec=expected_codec, limits=limits)
        _require(report["logical_database_sha256"] == original_logical["logical_database_sha256"] and
                 report["source"]["event_head"] == original_logical["event_head"] and
                 report["source"]["event_count"] == original_logical["event_count"], "logical_export_mismatch")
        audit_bytes = canonical_json(report)
        audit_identity = _write_new(directory_fd, "audit.json", audit_bytes)
        tree(FILENAMES - {"manifest.json"})
        _check_file(directory_fd, "original.sqlite3", sha256=expected_source_sha256,
                    size_bytes=len(source_bytes), identity=original_identity)
        _check_file(directory_fd, "logical.sqlite3", sha256=derivative_sha,
                    size_bytes=len(derivative_bytes), identity=derivative_identity)
        _check_file(directory_fd, "audit.json", sha256=_sha(audit_bytes), size_bytes=len(audit_bytes), identity=audit_identity)
        _check_file(directory_fd, "export.intent.json", sha256=_sha(intent), size_bytes=len(intent))
        manifest = {"schema_version": 1, "profile": PROFILE, "private": True,
            "source": {"filename": "original.sqlite3", "sha256": expected_source_sha256,
                       "size_bytes": len(source_bytes), "journal_header": source_bytes[18:20].hex()},
            "derivative": {"filename": "logical.sqlite3", "sha256": derivative_sha,
                           "size_bytes": len(derivative_bytes), "journal_mode": "delete"},
            "audit": {"filename": "audit.json", "sha256": _sha(audit_bytes), "size_bytes": len(audit_bytes)},
            "intent": {"filename": "export.intent.json", "sha256": _sha(intent), "size_bytes": len(intent)},
            "source_storage_schema_sha256": expected_storage_schema_sha256, "source_codec": expected_codec,
            "logical_database_sha256": original_logical["logical_database_sha256"],
            "source_event_head": original_logical["event_head"], "source_event_count": original_logical["event_count"],
            "source_initial_event_id": original_logical["initial_event_id"],
            "source_initial_event_hash": original_logical["initial_event_hash"],
            "sqlite_version": sqlite3.sqlite_version,
            "checks": {"original_bytes_retained": True, "source_opened_readonly_immutable": True,
                       "logical_identity_equal": True, "event_head_equal": True,
                       "no_sidecars_observed_in_export_tree": True},
            "trust": {"source_authenticated": False, "source_latest_state_verified": False,
                      "external_wal_absence_verified": False, "relational_state_replayed": False,
                      "registered_artifact_contents_verified": False, "fence_verified": False,
                      "authority_activated": False, "dispatch_authorized": False},
            "limitations": ["This is an explicit format export, not source capture or recovery.",
                "Supplied bytes cannot prove that an unprovided live WAL or newer source transactions do not exist.",
                "Private scratch paths require exclusive administrator custody during this operation.",
                "Original event bytes, IDs and timestamps are preserved; relational replay is not established.",
                "The auditor profile and exporter profile are not proof of a particular deployed release.",
                "No authority, spendable budget, external settlement, dispatch or fence is installed."]}
        manifest_bytes = canonical_json(manifest)
        manifest_identity = _write_new(directory_fd, "manifest.json", manifest_bytes)
        tree(FILENAMES)
        _check_file(directory_fd, "manifest.json", sha256=_sha(manifest_bytes),
                    size_bytes=len(manifest_bytes), identity=manifest_identity)
        os.fsync(directory_fd)
        os.fsync(parent_fd)
        return {"manifest_sha256": _sha(manifest_bytes), "manifest": manifest}
    except SnapshotExportError:
        raise
    except audit.SnapshotAuditError as exc:
        raise SnapshotExportError("audit_" + exc.code) from None
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, OverflowError, UnicodeError):
        raise SnapshotExportError("snapshot_export_failed") from None
    finally:
        for fd in (derivative_fd, directory_fd, parent_fd):
            if fd is not None:
                os.close(fd)
