"""Read-only final equality with an existing successful private source capture.

The original cooperative EX lock remains owned by the context. No source SQLite,
Runtime, exporter, capture, mutation, shell or network call is made. This proves
bounded equality while held, not supervisor exclusion, outer capture provenance,
retirement or authority. Descriptive facts never outlive as an active capability.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, fields
import fcntl
import hashlib
import json
import math
import os
import threading
import time

from . import legacy_source_capture_v1 as frozen
from .contracts import canonical_json


PROFILE = "legacy_source_verification_v1"
_TOKEN = object()


class SourceVerificationError(ValueError):
    """Fixed code only; no private content or underlying exception message."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class VerificationLimits:
    max_database_bytes: int = 128 * 1024 * 1024
    max_artifacts: int = 4096
    max_artifact_bytes: int = 128 * 1024 * 1024
    max_total_artifact_bytes: int = 512 * 1024 * 1024
    max_metadata_bytes: int = 2 * 1024 * 1024
    timeout_seconds: int = 45


@dataclass(frozen=True)
class SourceVerificationPlan:
    capture_plan: frozen.SourceCapturePlan
    capture_receipt: frozen.CaptureReceipt
    capture_completion_sha256: str
    archive_identity: frozen.FileIdentity
    limits: VerificationLimits = VerificationLimits()
    schema_version: int = 1
    profile: str = PROFILE


@dataclass(frozen=True)
class VerificationFacts:
    """Observed identities, not an authorization or live-lock assertion."""

    plan_sha256: str
    capture_id: str
    capture_completion_sha256: str
    capture_manifest_sha256: str
    capture_acknowledgement_sha256: str
    source_database_sha256: str
    source_logical_sha256: str
    source_event_head: str
    source_event_count: int
    artifact_inventory_sha256: str
    registered_artifact_count: int
    registered_artifact_bytes: int
    schema_version: int = 1
    profile: str = PROFILE


def _need(value, code):
    if not value:
        raise SourceVerificationError(code)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _integer(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def _closed(value, keys, code):
    _need(type(value) is dict and set(value) == set(keys), code)


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def constant(_):
        raise SourceVerificationError("nonfinite_json")

    def shape(value, depth=0):
        _need(depth <= 64, "json_depth_exceeded")
        if type(value) is dict:
            for item in value.values():
                shape(item, depth + 1)
        elif type(value) is list:
            for item in value:
                shape(item, depth + 1)
        elif type(value) is float:
            _need(math.isfinite(value), "nonfinite_json")

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    shape(value)
    _need(type(value) is dict and canonical_json(value) == raw, "noncanonical_json")
    return value


def _validate(plan):
    _need(type(plan) is SourceVerificationPlan and type(plan.schema_version) is int
          and plan.schema_version == 1 and plan.profile == PROFILE, "closed_verification_plan_required")
    original = frozen._plan(plan.capture_plan)
    _need(type(plan.capture_receipt) is frozen.CaptureReceipt, "closed_capture_receipt_required")
    receipt = plan.capture_receipt
    _need(type(receipt.schema_version) is int and receipt.schema_version == 1
          and receipt.profile == frozen.PROFILE and receipt.capture_id == plan.capture_plan.capture_id,
          "capture_receipt_profile")
    for name in ("manifest_sha256", "acknowledgement_sha256", "source_database_sha256",
                 "source_logical_sha256", "source_event_head"):
        _need(frozen._pin(getattr(receipt, name)), "capture_receipt_digest")
    _need(frozen._pin(plan.capture_completion_sha256), "capture_completion_reference")
    _need(type(plan.archive_identity) is frozen.FileIdentity
          and type(plan.archive_identity.device) is int and plan.archive_identity.device >= 0
          and type(plan.archive_identity.inode) is int and plan.archive_identity.inode > 0,
          "archive_identity_required")
    _need(receipt.capture_under_cooperative_lock is True and receipt.all_new_effects_blocked is True
          and receipt.host_fence_verified is False and receipt.source_retired is False
          and receipt.authority_activated is False and receipt.dispatch_authorized is False,
          "capture_receipt_overclaims")
    _need(type(plan.limits) is VerificationLimits, "closed_verification_limits_required")
    ceilings = {"max_database_bytes": 128 * 1024**2, "max_artifacts": 4096,
                "max_artifact_bytes": 1024**3, "max_total_artifact_bytes": 8 * 1024**3,
                "max_metadata_bytes": 64 * 1024**2, "timeout_seconds": 300}
    for field in fields(plan.limits):
        value = getattr(plan.limits, field.name)
        _need(type(value) is int and 0 < value <= ceilings[field.name], "invalid_verification_limit")
    _need(type(receipt.source_event_count) is int
          and receipt.source_event_count == plan.capture_plan.expected_event_count
          and receipt.source_event_head == plan.capture_plan.expected_event_head,
          "capture_source_head_mismatch")
    _need(_integer(receipt.registered_artifact_count, plan.limits.max_artifacts)
          and _integer(receipt.registered_artifact_bytes, plan.limits.max_total_artifact_bytes),
          "captured_inventory_exceeds_limits")
    document = asdict(plan)
    document["capture_plan"] = json.loads(original)
    return original, _sha(canonical_json(document))


def _names(fd, maximum):
    names = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            _need(len(names) < maximum, "archive_member_limit")
            names.add(entry.name)
    return names


@dataclass
class _File:
    directory: int
    name: str
    descriptor: int
    metadata: dict
    sha256: str


class _Lease:
    """Internal descriptor owner: content checks and namespace checks separate.

    A future fixed retirement successor can reuse this exact lease and supply
    its own closed post-rename namespace protocol. No such mutation or ownership
    transfer is available in the public read-only context in this release.
    """

    def __init__(self, plan, handles, original, plan_hash):
        self.plan = plan
        self.capture = plan.capture_plan
        self.deadline = time.monotonic() + plan.limits.timeout_seconds
        self.owner = (os.getpid(), threading.get_ident())
        self.active = True
        self.poisoned = False
        self.files = []
        self.directories = []
        self.original_plan = original
        self.plan_hash = plan_hash
        owners = {0, self.capture.source_uid, os.geteuid()}
        self.source, self.source_chain = frozen._ancestry(self.capture.source_root, handles, owners)
        frozen._directory(os.fstat(self.source), self.capture.source_uid, self.capture.source_gid)
        _need(frozen._identity(os.fstat(self.source)) == self.capture.source_identity, "source_root_identity_changed")
        self.source_structure = frozen._structure(os.fstat(self.source))
        self.lock = frozen._open_file(self.source, ".coordinator.lock", handles)
        lock = os.fstat(self.lock)
        frozen._regular(lock, self.capture.source_uid, self.capture.source_gid, 0o600)
        _need(lock.st_size == 0 and frozen._identity(lock) == self.capture.lock_identity, "lock_identity_changed")
        self.lock_metadata = frozen._metadata(lock)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SourceVerificationError("source_writer_busy") from None
        self.sidecars = frozen._sidecars(self.source, self.capture)
        self.database = frozen._open_file(self.source, "lab.sqlite3", handles)
        db = os.fstat(self.database)
        frozen._regular(db, self.capture.source_uid, self.capture.source_gid, 0o600)
        _need(frozen._identity(db) == self.capture.database_identity
              and 100 <= db.st_size <= plan.limits.max_database_bytes, "database_identity_or_size_changed")
        self.database_metadata = frozen._metadata(db)
        self.source_artifacts = self.directory(self.source, "artifacts", handles,
            self.capture.source_uid, self.capture.source_gid)
        self.archive, self.archive_chain = frozen._ancestry(self.capture.destination, handles, {0, os.geteuid()})
        frozen._directory(os.fstat(self.archive), os.geteuid(), os.getegid())
        _need(frozen._identity(os.fstat(self.archive)) == plan.archive_identity, "archive_identity_changed")
        source_ids = {self.capture.source_identity, frozen._identity(os.fstat(self.source_artifacts))}
        _need(all(frozen._identity(os.fstat(fd)) not in source_ids for fd, _, _, _ in self.archive_chain),
              "archive_aliases_source")
        self.export = self.directory(self.archive, "export", handles, os.geteuid(), os.getegid())
        self.artifacts = self.directory(self.archive, "artifacts", handles, os.geteuid(), os.getegid())
        self._documents(handles)
        self.source_blob_metadata = self.blob_metadata(self.source_artifacts)
        self.archive_blob_metadata = self.blob_metadata(self.artifacts)
        self.recheck()

    def live(self):
        _need(self.active and not self.poisoned, "verification_view_expired")
        _need(self.owner == (os.getpid(), threading.get_ident()), "verification_view_wrong_owner")
        _need(time.monotonic() < self.deadline, "verification_timeout")

    def directory(self, parent, name, handles, uid, gid):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        handles.append(fd)
        frozen._directory(os.fstat(fd), uid, gid)
        self.directories.append((parent, name, fd, frozen._structure(os.fstat(fd))))
        return fd

    def retained(self, directory, name, maximum, handles, expected=None, size=None, body=True):
        self.live()
        fd = frozen._open_file(directory, name, handles)
        info = os.fstat(fd)
        frozen._regular(info, os.geteuid(), os.getegid(), 0o400)
        _need(0 <= info.st_size <= maximum and (size is None or info.st_size == size), "retained_size_changed")
        metadata = frozen._metadata(info)
        raw = frozen._read(fd, info.st_size, maximum, self.deadline) if body else None
        actual = _sha(raw) if body else frozen._hash(fd, info.st_size, self.deadline)
        _need(expected is None or actual == expected, "retained_digest_changed")
        frozen._unchanged(fd, directory, name, metadata)
        self.files.append(_File(directory, name, fd, metadata, actual))
        return raw

    def _documents(self, handles):
        receipt, maximum = self.plan.capture_receipt, self.plan.limits.max_metadata_bytes
        raw = self.retained(self.archive, "capture.manifest.json", maximum, handles, receipt.manifest_sha256)
        final = _json(raw)
        _closed(final, {"schema_version", "profile", "private", "capture_id", "plan_sha256", "source",
                       "export_manifest", "artifacts", "checks", "trust", "limitations"}, "capture_manifest_fields")
        _need(type(final["schema_version"]) is int and final["schema_version"] == 1
              and final["profile"] == frozen.PROFILE and final["private"] is True
              and final["capture_id"] == receipt.capture_id and final["plan_sha256"] == _sha(self.original_plan),
              "capture_manifest_binding")
        _need(canonical_json(final["checks"]) == canonical_json({
            "cooperative_exclusive_lock_held": True, "source_bytes_unchanged_during_capture": True,
            "registered_artifact_contents_verified": True, "original_source_tree_preserved": True})
            and canonical_json(final["trust"]) == canonical_json({
                "source_latest_after_unlock_verified": False, "host_fence_verified": False,
                "source_retired": False, "external_liabilities_complete": False,
                "relational_state_replayed": False, "authority_activated": False,
                "dispatch_authorized": False, "all_new_effects_blocked": True}), "capture_trust_profile")
        ack = _json(self.retained(self.archive, "CAPTURED.json", maximum, handles, receipt.acknowledgement_sha256))
        expected_ack = {"schema_version": 1, "profile": frozen.PROFILE, "capture_id": receipt.capture_id,
            "manifest_sha256": receipt.manifest_sha256, "manifest_bytes": len(raw),
            "publication_status": "candidate_data_ready", "outer_terminal_required": True,
            "retry_authorized": False, "activation_permitted": False}
        _need(canonical_json(ack) == canonical_json(expected_ack), "capture_ack_binding")
        intent = _json(self.retained(self.archive, "capture.intent.json", maximum, handles))
        expected_intent = {"schema_version": 1, "profile": frozen.PROFILE, "capture_id": receipt.capture_id,
            "plan": json.loads(self.original_plan), "plan_sha256": _sha(self.original_plan),
            "retry_authorized": False, "activation_permitted": False}
        _need(canonical_json(intent) == canonical_json(expected_intent), "capture_intent_binding")
        source = final["source"]
        _closed(source, {"directory", "database", "lock", "sidecars", "database_sha256", "database_bytes",
            "event_head", "event_count", "initial_event_id", "initial_event_hash", "logical_database_sha256"},
            "captured_source_fields")
        _need(canonical_json(source["directory"]) == canonical_json(asdict(self.capture.source_identity))
              and canonical_json(source["database"]) == canonical_json(self.database_metadata)
              and canonical_json(source["lock"]) == canonical_json(self.lock_metadata)
              and canonical_json(source["sidecars"]) == canonical_json(self.sidecars), "captured_source_metadata_changed")
        _need(source["database_sha256"] == receipt.source_database_sha256
              and type(source["database_bytes"]) is int and source["database_bytes"] == self.database_metadata["size"]
              and source["logical_database_sha256"] == receipt.source_logical_sha256
              and source["event_head"] == receipt.source_event_head and type(source["event_count"]) is int
              and source["event_count"] == receipt.source_event_count, "captured_source_identity_changed")
        _need(frozen._pin(source["initial_event_hash"]) and type(source["initial_event_id"]) is str,
              "captured_initial_identity_invalid")
        ref = final["export_manifest"]
        _closed(ref, {"filename", "sha256", "size_bytes"}, "export_reference_fields")
        _need(ref["filename"] == "export/manifest.json" and frozen._pin(ref["sha256"])
              and _integer(ref["size_bytes"], maximum), "export_reference_invalid")
        export = _json(self.retained(self.export, "manifest.json", maximum, handles, ref["sha256"], ref["size_bytes"]))
        _need(type(export.get("schema_version")) is int and export["schema_version"] == 1
              and export.get("profile") == "legacy_snapshot_export_v1" and export.get("private") is True,
              "export_profile_invalid")
        documents = {}
        for role, filename in (("source", "original.sqlite3"), ("derivative", "logical.sqlite3"),
                               ("audit", "audit.json"), ("intent", "export.intent.json")):
            item = export[role]
            _need(type(item) is dict and item.get("filename") == filename and frozen._pin(item.get("sha256")),
                  "export_object_reference_invalid")
            bound = self.plan.limits.max_database_bytes if role in {"source", "derivative"} else maximum
            _need(_integer(item.get("size_bytes"), bound), "export_object_size_invalid")
            documents[role] = self.retained(self.export, filename, bound, handles, item["sha256"], item["size_bytes"],
                body=role not in {"source", "derivative"})
        export_intent = _json(documents["intent"])
        _need(canonical_json(export_intent) == canonical_json({"schema_version": 1,
            "profile": "legacy_snapshot_export_v1", "source_sha256": receipt.source_database_sha256,
            "source_bytes": self.database_metadata["size"],
            "source_storage_schema_sha256": self.capture.storage_schema_sha256,
            "source_codec": self.capture.codec, "source_latest_state_verified": False,
            "authority_activated": False}), "export_intent_binding")
        _need(export["source"]["sha256"] == receipt.source_database_sha256
              and export["source"]["size_bytes"] == self.database_metadata["size"]
              and export.get("source_storage_schema_sha256") == self.capture.storage_schema_sha256
              and export.get("source_codec") == self.capture.codec
              and export.get("logical_database_sha256") == receipt.source_logical_sha256
              and export.get("source_event_head") == receipt.source_event_head
              and type(export.get("source_event_count")) is int and export["source_event_count"] == receipt.source_event_count
              and export.get("source_initial_event_id") == source["initial_event_id"]
              and export.get("source_initial_event_hash") == source["initial_event_hash"], "export_source_join")
        audit = _json(documents["audit"])
        _need(type(audit.get("schema_version")) is int and audit["schema_version"] == 1
              and audit.get("profile") == "legacy_authority_snapshot_audit_v1" and audit.get("private") is True
              and audit.get("database_sha256") == export["derivative"]["sha256"]
              and type(audit.get("database_bytes")) is int and audit["database_bytes"] == export["derivative"]["size_bytes"]
              and audit.get("logical_database_sha256") == receipt.source_logical_sha256, "audit_export_join")
        audited_source = audit["source"]
        _need(type(audited_source) is dict and type(audited_source.get("schema_version")) is int
              and audited_source["schema_version"] == 1
              and audited_source.get("storage_schema_sha256") == self.capture.storage_schema_sha256
              and audited_source.get("codec") == self.capture.codec
              and audited_source.get("event_head") == receipt.source_event_head
              and type(audited_source.get("event_count")) is int
              and audited_source["event_count"] == receipt.source_event_count, "audit_source_join")
        artifacts = final["artifacts"]
        _closed(artifacts, {"inventory", "inventory_sha256", "count", "total_bytes", "contents_verified"},
                "captured_inventory_fields")
        inventory = artifacts["inventory"]
        _need(type(inventory) is list and len(inventory) <= self.plan.limits.max_artifacts
              and type(artifacts["count"]) is int and artifacts["count"] == len(inventory)
              and artifacts["contents_verified"] is True
              and _sha(canonical_json(inventory)) == artifacts["inventory_sha256"], "captured_inventory_invalid")
        total, previous = 0, None
        for item in inventory:
            self.live()
            _closed(item, {"sha256", "size_bytes", "media_type", "visibility", "purpose"}, "artifact_fields")
            _need(frozen._pin(item["sha256"]) and (previous is None or previous < item["sha256"])
                  and _integer(item["size_bytes"], self.plan.limits.max_artifact_bytes)
                  and all(type(item[key]) is str and item[key] for key in ("media_type", "visibility", "purpose")),
                  "artifact_inventory_invalid")
            total += item["size_bytes"]
            _need(total <= self.plan.limits.max_total_artifact_bytes, "artifact_total_exceeded")
            previous = item["sha256"]
        audited_artifacts = audit["artifacts"]
        _need(type(audited_artifacts) is dict and canonical_json(audited_artifacts["inventory"]) == canonical_json(inventory)
              and type(audited_artifacts.get("count")) is int and audited_artifacts["count"] == len(inventory)
              and audited_artifacts.get("inventory_sha256") == artifacts["inventory_sha256"]
              and type(artifacts["total_bytes"]) is int and artifacts["total_bytes"] == total
              and receipt.registered_artifact_count == len(inventory) and receipt.registered_artifact_bytes == total,
              "artifact_inventory_join")
        self.inventory = inventory
        self.names = {item["sha256"] for item in inventory}
        self.facts = VerificationFacts(self.plan_hash, receipt.capture_id, self.plan.capture_completion_sha256,
            receipt.manifest_sha256, receipt.acknowledgement_sha256, receipt.source_database_sha256,
            receipt.source_logical_sha256, receipt.source_event_head, receipt.source_event_count,
            artifacts["inventory_sha256"], len(inventory), total)

    def blob_metadata(self, directory):
        result = {}
        for item in self.inventory:
            self.live()
            result[item["sha256"]] = frozen._metadata(os.stat(item["sha256"], dir_fd=directory, follow_symlinks=False))
        return result

    def recheck_objects(self):
        """Current held inode/body/child checks, intentionally no root pathname."""
        self.live()
        _need(frozen._structure(os.fstat(self.source)) == self.source_structure, "source_root_changed")
        frozen._unchanged(self.lock, self.source, ".coordinator.lock", self.lock_metadata)
        frozen._unchanged(self.database, self.source, "lab.sqlite3", self.database_metadata)
        _need(frozen._sidecars(self.source, self.capture) == self.sidecars, "source_sidecars_changed")
        _need(frozen._hash(self.database, self.database_metadata["size"], self.deadline)
              == self.plan.capture_receipt.source_database_sha256, "source_database_changed")
        for parent, name, fd, before in self.directories:
            _need(frozen._structure(os.fstat(fd)) == before
                  and frozen._structure(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before,
                  "child_directory_changed")
        for item in self.files:
            self.live()
            frozen._unchanged(item.descriptor, item.directory, item.name, item.metadata)
            _need(frozen._hash(item.descriptor, item.metadata["size"], self.deadline) == item.sha256,
                  "retained_digest_changed")
            frozen._unchanged(item.descriptor, item.directory, item.name, item.metadata)
        for item in self.inventory:
            self.live()
            frozen._check_artifact(self.source_artifacts, item, self.capture.source_uid, self.capture.source_gid,
                                  self.deadline, self.source_blob_metadata[item["sha256"]])
            frozen._check_artifact(self.artifacts, item, os.geteuid(), os.getegid(),
                                  self.deadline, self.archive_blob_metadata[item["sha256"]])
        _need(_names(self.archive, 5) == {"capture.intent.json", "export", "artifacts", "capture.manifest.json", "CAPTURED.json"}
              and _names(self.export, 5) == frozen.FILENAMES
              and _names(self.artifacts, self.plan.limits.max_artifacts) == self.names, "archive_members_changed")
        for parent, name, fd, before in self.directories:
            _need(frozen._structure(os.fstat(fd)) == before
                  and frozen._structure(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before,
                  "child_directory_changed")
        for item in self.files:
            frozen._unchanged(item.descriptor, item.directory, item.name, item.metadata)
        # Detect changes to an earlier artifact during a later hash pass without
        # keeping thousands of descriptors open. Full bytes were checked above.
        _need(self.blob_metadata(self.source_artifacts) == self.source_blob_metadata
              and self.blob_metadata(self.artifacts) == self.archive_blob_metadata,
              "artifact_metadata_changed")
        frozen._unchanged(self.lock, self.source, ".coordinator.lock", self.lock_metadata)
        frozen._unchanged(self.database, self.source, "lab.sqlite3", self.database_metadata)
        _need(frozen._sidecars(self.source, self.capture) == self.sidecars, "source_sidecars_changed")
        self.live()

    def recheck_original_namespace(self):
        """Read-only profile requires both roots at their original exact paths."""
        self.live()
        frozen._check_chain(self.source_chain)
        frozen._check_chain(self.archive_chain)

    def recheck(self):
        self.recheck_original_namespace()
        self.recheck_objects()
        self.recheck_original_namespace()
        return self.facts


def _public_error(error):
    if isinstance(error, SourceVerificationError):
        return error
    if type(error) is frozen.SourceCaptureError:
        return SourceVerificationError(error.code)
    return SourceVerificationError("source_verification_failed")


class VerifiedSourceView:
    """Context-bound read-only view. No callback, raw FD or authority export."""

    __slots__ = ("__lease",)

    def __init__(self, token, lease):
        _need(token is _TOKEN, "verification_view_constructor_private")
        self.__lease = lease

    def _expire(self):
        if self.__lease is not None:
            self.__lease.active = False
            self.__lease = None

    def recheck(self) -> VerificationFacts:
        _need(self.__lease is not None, "verification_view_expired")
        try:
            return self.__lease.recheck()
        except BaseException as error:
            self.__lease.poisoned = True
            if isinstance(error, Exception):
                raise _public_error(error) from None
            raise

    def __copy__(self):
        raise SourceVerificationError("verification_view_not_transferable")

    def __deepcopy__(self, _):
        raise SourceVerificationError("verification_view_not_transferable")

    def __reduce__(self):
        raise SourceVerificationError("verification_view_not_transferable")


@contextmanager
def verify_source(plan: SourceVerificationPlan):
    """Yield only after complete equality; final strict recheck precedes unlock.

    A body exception is never suppressed. A successful context exit means its
    final checks/owned cleanup completed; a saved view is already expired. This
    does not authenticate the enrolled outer-capture reference or establish an
    OS/service fence. Renaming the source inside this read-only context fails.
    """
    body_failed = False
    view = None
    try:
        original, plan_hash = _validate(plan)
        with frozen._owned() as handles:
            lease = _Lease(plan, handles, original, plan_hash)
            view = VerifiedSourceView(_TOKEN, lease)
            try:
                yield view
            except BaseException:
                body_failed = True
                raise
            else:
                lease.recheck()
            finally:
                view._expire()
    except Exception as error:
        if body_failed:
            raise
        raise _public_error(error) from None
    finally:
        if view is not None:
            view._expire()
