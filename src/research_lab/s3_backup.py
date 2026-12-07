"""Explicit injected-client S3 backup transport. Never constructs credentials.

The journal records transport obligations, not a second coordinator authority.
An exact externally retained receipt is required for quarantine retrieval.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import fcntl
from functools import wraps
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid

from .artifacts import ArtifactStore
from .backup import restore as local_restore
from .contracts import ContractError, canonical_json, digest, require, require_digest
from .runtime import PURPOSE_VISIBILITY, Runtime, ZERO_HEAD

MiB = 1024 * 1024
PREFIX = "research-lab-alpha/backups/"
PHASES = {"planned", "put_intent", "init_intent", "parts", "complete_intent", "version_known", "verified"}
REQUIRED_OPERATIONS = {
    "PutObject": {"IfNoneMatch", "ChecksumSHA256", "ExpectedBucketOwner"},
    "CreateMultipartUpload": {"ChecksumAlgorithm", "ChecksumType", "ExpectedBucketOwner"},
    "CompleteMultipartUpload": {"IfNoneMatch", "ExpectedBucketOwner"},
}


class S3BackupError(ContractError):
    """Sanitized local or transport refusal; inspect the retained journal."""


class UnresolvedUpload(S3BackupError):
    """A durable transport intent needs reconciliation, never a new identity."""


class BackupCollision(S3BackupError):
    """An exact-key candidate does not match the immutable intended bytes."""


def _exact(value, keys):
    require(type(value) is dict and set(value) == set(keys), "Unsupported backup envelope fields")


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    try:
        result = json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        canonical_json(result)
        return result
    except (ValueError, TypeError, UnicodeError) as exc:
        raise S3BackupError("Invalid backup JSON") from None


def _integer(value, lower, upper, message="Invalid bounded backup value"):
    require(type(value) is int and lower <= value <= upper, message)


def _version(value):
    require(isinstance(value, str) and 0 < len(value) <= 2048 and value != "null"
            and not any(ord(c) < 32 or ord(c) == 127 for c in value), "Exact non-null S3 VersionId required")
    return value


def _code(exc):
    # Error messages, headers, request bodies and arbitrary provider strings are
    # never retained or interpolated into errors/journals.
    response = getattr(exc, "response", None)
    error = response.get("Error") if isinstance(response, dict) else None
    code = error.get("Code") if isinstance(error, dict) else None
    return code if isinstance(code, str) and code in {
        "404", "NoSuchKey", "NotFound", "403", "AccessDenied", "412", "PreconditionFailed",
        "409", "ConditionalRequestConflict", "NoSuchUpload"} else "TransportError"


def _guard(method):
    """Public errors never expose source contents or raw SDK/storage messages.

    Intent is already durable before each mutation. Do not catch BaseException:
    a killed process is reconciled by a later explicit call with the same journal.
    """
    @wraps(method)
    def guarded(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except ContractError as exc:
            # Ordinary traceback formatting must not expose an unrelated
            # caller-owned exception active when this operation was invoked.
            raise exc from None
        except Exception:
            raise S3BackupError("Backup operation unavailable or malformed; retain existing journal and quarantine") from None
    return guarded


@dataclass(frozen=True)
class S3BackupConfig:
    bucket: str
    expected_owner: str
    region: str
    bucket_policy_sha256: str
    versioning_enabled_at: int
    prefix: str = PREFIX
    max_file_bytes: int = 512 * MiB
    max_total_bytes: int = 2048 * MiB
    max_objects: int = 10000
    max_manifest_bytes: int = 8 * MiB
    multipart_threshold: int = 64 * MiB
    part_size: int = 16 * MiB
    connect_timeout: int = 10
    read_timeout: int = 60
    qualification_max_age_seconds: int = 3600

    def __post_init__(self):
        require(isinstance(self.bucket, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", self.bucket)
                and not self.bucket.endswith(("-s3alias", "--ol-s3", "--x-s3")), "One ordinary DNS bucket required")
        require(isinstance(self.expected_owner, str) and re.fullmatch(r"\d{12}", self.expected_owner), "Exact bucket account required")
        require(isinstance(self.region, str) and re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d", self.region)
                and not self.region.startswith("cn-"), "Supported regional AWS endpoint required")
        require_digest(self.bucket_policy_sha256)
        require(self.prefix == PREFIX, "Only the fixed backup prefix is supported")
        _integer(self.versioning_enabled_at, 1, 10**11)
        _integer(self.max_file_bytes, 1, 512 * MiB)
        _integer(self.max_total_bytes, self.max_file_bytes, 8 * 1024 * MiB)
        _integer(self.max_objects, 2, 10000)
        _integer(self.max_manifest_bytes, 1024, 8 * MiB)
        _integer(self.multipart_threshold, 1, 512 * MiB)
        _integer(self.part_size, 5 * MiB, 64 * MiB)
        _integer(self.connect_timeout, 1, 120)
        _integer(self.read_timeout, 1, 3600)
        _integer(self.qualification_max_age_seconds, 1, 86400)


def _ancestors(path):
    path = Path(path).absolute()
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except OSError:
            raise S3BackupError("Backup directory is unavailable") from None
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode), "Backup directory must not contain symlinks")
    return path


def _mkdir_new(path):
    path = Path(path).absolute()
    _ancestors(path.parent)
    try:
        os.mkdir(path, 0o700)
    except OSError:
        raise S3BackupError("Backup destination must be new and privately creatable") from None
    ArtifactStore._sync_directory(path.parent)
    ArtifactStore._sync_directory(path)
    return path


@contextmanager
def _open(path):
    path = Path(path)
    _ancestors(path.parent)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise S3BackupError("Backup input is unavailable or is a symlink") from None
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode), "Backup input must be a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            yield stream
    finally:
        if fd is not None:
            os.close(fd)


def _read(path, limit):
    with _open(path) as stream:
        require(os.fstat(stream.fileno()).st_size <= limit, "Backup file exceeds configured bound")
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "Backup file exceeds configured bound")
    return raw


def _hash(path, limit):
    with _open(path) as stream:
        before = os.fstat(stream.fileno())
        require(before.st_size <= limit, "Backup file exceeds configured bound")
        h, size = hashlib.sha256(), 0
        while data := stream.read(MiB):
            size += len(data)
            require(size <= limit, "Backup file grew beyond configured bound")
            h.update(data)
        after = os.fstat(stream.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                and size == before.st_size, "Backup file changed while reading")
    return h.hexdigest(), size


def _new_file(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw); out.flush(); os.fsync(out.fileno())
    ArtifactStore._sync_directory(Path(path).parent)


def _save(path, value):
    """Same-directory atomic journal replacement; orphan temp files are inert."""
    temporary = path.parent / (".journal-" + uuid.uuid4().hex)
    _new_file(temporary, canonical_json(value))
    os.replace(temporary, path)
    ArtifactStore._sync_directory(path.parent)


def _snapshot(source, expected, config):
    require_digest(expected)
    source = _ancestors(source)
    require(set(p.name for p in source.iterdir()) == {"lab.sqlite3", "manifest.json", "artifacts"},
            "Completed backup only: extra files, WAL or partial snapshot refused")
    _ancestors(source / "artifacts")
    raw = _read(source / "manifest.json", min(config.max_manifest_bytes, config.max_file_bytes))
    require(hashlib.sha256(raw).hexdigest() == expected, "Local manifest digest mismatch")
    manifest = _json(raw)
    _exact(manifest, {"schema_version", "coordinator_head", "database_sha256", "artifacts", "contains_private_material", "remote_durability_verified"})
    require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and manifest["contains_private_material"] is True and manifest["remote_durability_verified"] is False,
            "Unsupported local backup manifest")
    require_digest(manifest["coordinator_head"]); require_digest(manifest["database_sha256"])
    rows = manifest["artifacts"]
    require(type(rows) is list and len(rows) + 2 <= config.max_objects, "Too many backup objects")
    seen, total = set(), len(raw)
    objects = []
    dbsha, dbsize = _hash(source / "lab.sqlite3", config.max_file_bytes)
    require(dbsha == manifest["database_sha256"], "Backup database hash mismatch")
    objects.append(dict(relative_key="lab.sqlite3", sha256=dbsha, size_bytes=dbsize))
    total += dbsize
    for row in rows:
        _exact(row, {"sha256", "size_bytes", "media_type", "visibility", "purpose"})
        require_digest(row["sha256"])
        require(row["sha256"] not in seen, "Duplicate backup artifact")
        seen.add(row["sha256"])
        _integer(row["size_bytes"], 0, config.max_file_bytes)
        require(isinstance(row["media_type"], str) and 0 < len(row["media_type"]) <= 512
                and isinstance(row["purpose"], str) and row["purpose"] in PURPOSE_VISIBILITY
                and PURPOSE_VISIBILITY[row["purpose"]] == row["visibility"],
                "Invalid artifact registry metadata")
        sha, size = _hash(source / "artifacts" / row["sha256"], config.max_file_bytes)
        require(sha == row["sha256"] and size == row["size_bytes"], "Backup artifact hash or size mismatch")
        objects.append(dict(relative_key="artifacts/" + sha, sha256=sha, size_bytes=size))
        total += size
    require(set(p.name for p in (source / "artifacts").iterdir()) == seen, "Backup artifact directory is not the exact registry")
    require(total <= config.max_total_bytes, "Backup exceeds total byte limit")
    # An immutable read neither creates WAL/SHM nor runs recovery. No Runtime is
    # instantiated as an active authority and no source lock/file is added.
    with _open(source / "lab.sqlite3"):
        connection = sqlite3.connect((source / "lab.sqlite3").as_uri() + "?mode=ro&immutable=1", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA query_only=ON")
            require(connection.execute("PRAGMA integrity_check").fetchall()[0][0] == "ok", "Backup SQLite integrity failed")
            require(not connection.execute("PRAGMA foreign_key_check").fetchall(), "Backup SQLite foreign keys failed")
            Runtime._validate_schema(connection)
            registry = [dict(r) for r in connection.execute("SELECT * FROM artifacts ORDER BY sha256")]
            require(registry == sorted(rows, key=lambda r: r["sha256"]), "Manifest differs from authoritative artifact registry")
            previous = ZERO_HEAD
            for seq, row in enumerate(connection.execute("SELECT * FROM events ORDER BY seq"), 1):
                event = {k: row[k] for k in ("seq", "id", "kind", "previous_hash", "created_at")}
                event["payload"] = _json(row["payload"])
                require(row["seq"] == seq and row["previous_hash"] == previous and digest(event) == row["hash"], "Backup event chain failed")
                previous = row["hash"]
            require(previous == manifest["coordinator_head"], "Backup coordinator head mismatch")
        finally:
            connection.close()
    require(_hash(source / "lab.sqlite3", config.max_file_bytes) == (dbsha, dbsize), "Backup database changed")
    objects.append(dict(relative_key="manifest.json", sha256=expected, size_bytes=len(raw)))
    return manifest, objects


def _state(plan, config):
    part_size = max(config.part_size, math.ceil(plan["size_bytes"] / 10000))
    return {**plan, "phase": "planned", "version_id": None, "upload_id": None, "parts": [],
            "pending_part": None, "put_attempts": 0, "part_size": part_size}


class S3BackupTransport:
    def __init__(self, client, config: S3BackupConfig):
        self.client, self.config = client, config

    def _client(self):
        c = self.config
        try:
            meta = self.client.meta
            require(meta.endpoint_url == f"https://s3.{c.region}.amazonaws.com" and meta.region_name == c.region,
                    "Only the pinned AWS regional HTTPS endpoint is allowed")
            require(self.client._endpoint.http_session._verify is True, "Explicit TLS verification is required")
            require(meta.config.retries.get("total_max_attempts") == 1
                    and meta.config.connect_timeout == c.connect_timeout and meta.config.read_timeout == c.read_timeout,
                    "Injected client must disable hidden retries and pin timeouts")
            for operation, members in REQUIRED_OPERATIONS.items():
                require(members <= set(meta.service_model.operation_model(operation).input_shape.members),
                        "Injected SDK service model lacks required conditional/checksum fields")
        except (AttributeError, TypeError, KeyError):
            raise S3BackupError("Injected client transport configuration is unavailable") from None

    def _call(self, method, **args):
        return getattr(self.client, method)(Bucket=self.config.bucket, ExpectedBucketOwner=self.config.expected_owner, **args)

    def _controls(self):
        self._client()
        require(time.time() - self.config.versioning_enabled_at >= 900, "Initial S3 versioning propagation interval has not elapsed")
        try:
            # ExpectedBucketOwner on every control/object call verifies owner.
            # HeadBucket would require a broader non-prefix ListBucket grant.
            region = self._call("get_bucket_location").get("LocationConstraint") or "us-east-1"
            require(region == self.config.region, "Bucket region differs from configuration")
            require(self._call("get_bucket_versioning").get("Status") == "Enabled", "Bucket versioning is not enabled")
            block = self._call("get_public_access_block")["PublicAccessBlockConfiguration"]
            require(all(block.get(k) is True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")), "Bucket public-access blocks are incomplete")
            rules = self._call("get_bucket_ownership_controls")["OwnershipControls"]["Rules"]
            require(rules == [{"ObjectOwnership": "BucketOwnerEnforced"}], "Bucket ownership controls changed")
            rules = self._call("get_bucket_encryption")["ServerSideEncryptionConfiguration"]["Rules"]
            require(len(rules) == 1 and rules[0]["ApplyServerSideEncryptionByDefault"] == {"SSEAlgorithm": "AES256"}, "AES256 default encryption required")
            policy = _json(self._call("get_bucket_policy")["Policy"])
            require(digest(policy) == self.config.bucket_policy_sha256 and type(policy.get("Statement")) is list
                    and policy["Statement"] and all(s.get("Effect") == "Deny" for s in policy["Statement"]), "Reviewed deny-only bucket policy changed")
        except ContractError:
            raise
        except Exception:
            raise S3BackupError("Bucket controls could not be verified; no repair attempted") from None
        return time.time()

    @contextmanager
    def _journal(self, directory):
        directory = Path(directory).absolute()
        if not directory.exists():
            _mkdir_new(directory)
        _ancestors(directory)
        require(stat.S_IMODE(directory.stat().st_mode) == 0o700, "Journal directory must be private mode 0700")
        lock_path = directory / "writer.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode) and stat.S_IMODE(os.fstat(fd).st_mode) == 0o600, "Journal lock must be private")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise S3BackupError("Another publisher owns this journal") from None
            os.fsync(fd); ArtifactStore._sync_directory(directory)
            yield directory / "journal.json"
        finally:
            os.close(fd)

    def _load_journal(self, path):
        require(stat.S_IMODE(path.lstat().st_mode) == 0o600, "Journal must be private mode 0600")
        value = _json(_read(path, 32 * MiB))
        _exact(value, {"schema_version", "kind", "config_sha256", "backup_id", "manifest_sha256", "coordinator_head", "objects", "completion", "controls_checked_at"})
        require(type(value["schema_version"]) is int and value["schema_version"] == 1
                and value["kind"] == "s3_backup_journal" and value["config_sha256"] == digest(asdict(self.config)), "Unsupported or changed backup journal")
        require(isinstance(value["backup_id"], str) and re.fullmatch(r"[0-9a-f]{32}", value["backup_id"]) is not None, "Invalid backup identity")
        require_digest(value["manifest_sha256"]); require_digest(value["coordinator_head"])
        require(type(value["objects"]) is list and len(value["objects"]) <= self.config.max_objects, "Invalid object plan")
        keys = []
        require(value["controls_checked_at"] is None or (type(value["controls_checked_at"]) in {int, float}
                and 0 < value["controls_checked_at"] <= 10**11 and math.isfinite(value["controls_checked_at"])),
                "Invalid control verification timestamp")
        for index, item in enumerate(value["objects"] + ([value["completion"]] if value["completion"] is not None else [])):
            _exact(item, {"relative_key", "sha256", "size_bytes", "phase", "version_id", "upload_id", "parts", "pending_part", "put_attempts", "part_size"})
            key = item["relative_key"]
            require(isinstance(key, str) and (key in {"lab.sqlite3", "manifest.json", "completion.json"}
                    or re.fullmatch(r"artifacts/[0-9a-f]{64}", key)), "Unsafe journal relative key")
            require((key == "completion.json") == (index == len(value["objects"])), "Misplaced completion state")
            keys.append(key)
            require(isinstance(item["phase"], str) and item["phase"] in PHASES, "Unknown journal transition")
            require_digest(item["sha256"])
            require(not key.startswith("artifacts/") or key[10:] == item["sha256"], "Journal artifact digest mismatch")
            _integer(item["size_bytes"], 0, self.config.max_file_bytes)
            _integer(item["put_attempts"], 0, 2)
            _integer(item["part_size"], 5 * MiB, 64 * MiB)
            require(type(item["parts"]) is list and len(item["parts"]) <= 10000, "Invalid multipart receipts")
            if item["version_id"] is not None:
                _version(item["version_id"])
            require((item["phase"] in {"version_known", "verified"}) == (item["version_id"] is not None), "Unexplained journal version transition")
            if item["upload_id"] is not None:
                _version(item["upload_id"])
            require(item["phase"] not in {"parts", "complete_intent"} or item["upload_id"] is not None, "Missing owned multipart ID")
            if item["phase"] in {"planned", "put_intent", "init_intent"}:
                require(item["upload_id"] is None and not item["parts"] and item["pending_part"] is None,
                        "Unexplained journal initiation transition")
            if item["phase"] in {"planned", "init_intent", "parts", "complete_intent"}:
                require(item["put_attempts"] == 0, "Mixed single/multipart identities")
            if item["phase"] == "put_intent":
                require(item["put_attempts"] > 0, "Missing conditional PUT intent")
            for part in item["parts"]:
                _exact(part, {"PartNumber", "ETag", "ChecksumSHA256", "Size"})
                _integer(part["PartNumber"], 1, 10000); _integer(part["Size"], 1, item["part_size"])
                _version(part["ETag"])
                require(isinstance(part["ChecksumSHA256"], str) and len(part["ChecksumSHA256"]) == 44, "Invalid part checksum")
            require([p["PartNumber"] for p in item["parts"]] == list(range(1, len(item["parts"]) + 1)), "Nonconsecutive multipart journal")
            require(all(p["Size"] == min(item["part_size"], item["size_bytes"] - (p["PartNumber"] - 1) * item["part_size"])
                        for p in item["parts"]), "Multipart part lengths differ from fixed plan")
            if item["phase"] == "complete_intent" or (item["version_id"] is not None and item["upload_id"] is not None):
                require(item["pending_part"] is None and sum(p["Size"] for p in item["parts"]) == item["size_bytes"]
                        and item["parts"], "Completion without a complete part plan")
            if item["version_id"] is not None and item["upload_id"] is None:
                require(item["put_attempts"] > 0 and not item["parts"] and item["pending_part"] is None,
                        "Version has no retained request identity")
            if item["pending_part"] is not None:
                p = item["pending_part"]
                _exact(p, {"PartNumber", "ChecksumSHA256", "Size", "tries"})
                require(p["PartNumber"] == len(item["parts"]) + 1 and item["phase"] == "parts", "Unexpected pending multipart transition")
                _integer(p["tries"], 1, 2); _integer(p["Size"], 1, item["part_size"])
                require(isinstance(p["ChecksumSHA256"], str) and len(p["ChecksumSHA256"]) == 44, "Invalid pending part checksum")
        require(len(keys) == len(set(keys)) and {"lab.sqlite3", "manifest.json"} <= set(keys), "Invalid journal object mapping")
        if value["completion"] is not None:
            require(all(p["phase"] == "verified" for p in value["objects"]), "Completion predates verified objects")
        return value

    @_guard
    def status(self, journal_dir):
        """Inert local read. It never initializes a lock, client or directory."""
        directory = _ancestors(journal_dir)
        journal = self._load_journal(directory / "journal.json")
        return {"backup_id": journal["backup_id"], "manifest_sha256": journal["manifest_sha256"],
                "objects": [{k: o[k] for k in ("relative_key", "phase", "version_id")} for o in journal["objects"]],
                "completion": journal["completion"], "read_only": True, "restore_qualified": False}

    def _key(self, journal, item):
        return self.config.prefix + journal["backup_id"] + "/" + item["relative_key"]

    def _verify_remote(self, key, item, *, destination=None):
        version = _version(item["version_id"])
        body = None
        try:
            head = self._call("head_object", Key=key, VersionId=version)
            for value in (head,):
                require(value.get("VersionId") == version and value.get("ContentLength") == item["size_bytes"]
                        and value.get("ServerSideEncryption") == "AES256" and value.get("Metadata") == {"sha256": item["sha256"]}, "Pinned S3 object metadata mismatch")
            response = self._call("get_object", Key=key, VersionId=version)
            body = response["Body"]
            require(response.get("VersionId") == version and response.get("ContentLength") == item["size_bytes"]
                    and response.get("ServerSideEncryption") == "AES256", "Pinned S3 GET metadata mismatch")
            h, size = hashlib.sha256(), 0
            while data := body.read(MiB):
                require(type(data) is bytes, "Invalid S3 response stream")
                size += len(data)
                require(size <= item["size_bytes"], "S3 response exceeds intended object size")
                h.update(data)
                if destination is not None:
                    destination.write(data)
            require(size == item["size_bytes"] and h.hexdigest() == item["sha256"], "Pinned S3 bytes failed full-file verification")
        except ContractError:
            raise BackupCollision("Pinned S3 version differs from the immutable object plan") from None
        except Exception:
            raise UnresolvedUpload("Exact-version verification is unavailable") from None
        finally:
            if body is not None:
                try:
                    body.close()
                except Exception:
                    raise UnresolvedUpload("S3 response body could not be closed; verification remains unresolved") from None

    def _candidate(self, key, item):
        try:
            head = self._call("head_object", Key=key)
        except Exception as exc:
            if _code(exc) in {"404", "NoSuchKey", "NotFound"}:
                return False
            raise UnresolvedUpload("Exact-key state is unknown; permission failure is not absence") from None
        version = _version(head.get("VersionId"))
        candidate = {**item, "version_id": version}
        self._verify_remote(key, candidate)
        item["version_id"], item["phase"] = version, "verified"
        return True

    def _single(self, local, journal, item, path):
        key = self._key(journal, item)
        if item["phase"] == "put_intent":
            if self._candidate(key, item):
                _save(path, journal); return
            require(item["put_attempts"] < 2, "Conditional PUT retry bound exhausted; retain uncertainty")
        require(item["phase"] in {"planned", "put_intent"}, "Unexpected single-object journal phase")
        require(_hash(local, self.config.max_file_bytes) == (item["sha256"], item["size_bytes"]), "Local upload bytes changed")
        item["phase"], item["put_attempts"] = "put_intent", item["put_attempts"] + 1
        _save(path, journal)
        try:
            with _open(local) as stream:
                response = self._call("put_object", Key=key, Body=stream, ContentLength=item["size_bytes"],
                    IfNoneMatch="*", ServerSideEncryption="AES256", ChecksumSHA256=base64.b64encode(bytes.fromhex(item["sha256"])).decode(),
                    Metadata={"sha256": item["sha256"]})
        except Exception as exc:
            if _code(exc) in {"412", "PreconditionFailed"} and self._candidate(key, item):
                _save(path, journal); return
            raise UnresolvedUpload("Conditional PUT outcome unresolved; resume the same journal") from None
        item["version_id"] = _version(response.get("VersionId"))
        item["phase"] = "version_known"
        _save(path, journal)

    def _parts(self, key, item):
        result, marker = [], 0
        for _ in range(10000):
            try:
                response = self._call("list_parts", Key=key, UploadId=item["upload_id"], MaxParts=1000, PartNumberMarker=marker)
            except Exception:
                raise UnresolvedUpload("Owned multipart parts cannot be reconciled") from None
            batch = response.get("Parts", [])
            require(type(batch) is list and len(result) + len(batch) <= 10000, "Invalid multipart pagination")
            result.extend(batch)
            if response.get("IsTruncated") is False:
                return result
            next_marker = response.get("NextPartNumberMarker")
            require(type(next_marker) is int and next_marker > marker, "Multipart pagination did not advance")
            marker = next_marker
        raise S3BackupError("Multipart pagination bound exhausted")

    def _multipart(self, local, journal, item, path):
        key = self._key(journal, item)
        if item["phase"] == "init_intent":
            raise UnresolvedUpload("Multipart initiation acknowledgement lost; possible orphan upload; no new initiation")
        if item["phase"] == "complete_intent":
            if self._candidate(key, item):
                _save(path, journal); return
            raise UnresolvedUpload("Multipart completion unresolved; new initiation requires separate disposition")
        require(_hash(local, self.config.max_file_bytes) == (item["sha256"], item["size_bytes"]), "Local multipart bytes changed")
        if item["phase"] == "planned":
            item["phase"] = "init_intent"; _save(path, journal)
            try:
                response = self._call("create_multipart_upload", Key=key, ServerSideEncryption="AES256", ChecksumAlgorithm="SHA256",
                                      ChecksumType="COMPOSITE", Metadata={"sha256": item["sha256"]})
            except Exception:
                raise UnresolvedUpload("Multipart initiation unresolved; possible orphan; no automatic re-initiation") from None
            item["upload_id"] = _version(response.get("UploadId"))
            item["phase"] = "parts"; _save(path, journal)
        require(item["phase"] == "parts", "Unexpected multipart phase")
        if item["pending_part"] is not None:
            pending = item["pending_part"]
            remote = self._parts(key, item)
            require(len({p["PartNumber"] for p in remote}) == len(remote), "Duplicate remote part number")
            require({p["PartNumber"] for p in remote} <= set(range(1, pending["PartNumber"] + 1)), "Unexpected remote multipart part")
            for known in item["parts"]:
                matches = [p for p in remote if p["PartNumber"] == known["PartNumber"]]
                require(len(matches) == 1 and all(matches[0].get(k) == known[k] for k in known), "Retained remote part changed")
            found = [p for p in remote if p["PartNumber"] == pending["PartNumber"]]
            if found:
                require(all(found[0].get(k) == pending[k] for k in ("PartNumber", "Size", "ChecksumSHA256")), "Pending remote part differs from intended bytes")
                item["parts"].append({k: found[0][k] for k in ("PartNumber", "ETag", "ChecksumSHA256", "Size")})
                item["pending_part"] = None; _save(path, journal)
        with _open(local) as source:
            source.seek(len(item["parts"]) * item["part_size"])
            while data := source.read(item["part_size"]):
                number = len(item["parts"]) + 1
                checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
                tries = item["pending_part"]["tries"] + 1 if item["pending_part"] else 1
                require(tries <= 2, "Owned multipart part retry bound exhausted")
                item["pending_part"] = {"PartNumber": number, "ChecksumSHA256": checksum, "Size": len(data), "tries": tries}
                _save(path, journal)
                try:
                    response = self._call("upload_part", Key=key, UploadId=item["upload_id"], PartNumber=number,
                        Body=data, ContentLength=len(data), ChecksumAlgorithm="SHA256", ChecksumSHA256=checksum)
                except Exception:
                    raise UnresolvedUpload("Owned multipart part acknowledgement unresolved; reconcile exact UploadId") from None
                require(response.get("ChecksumSHA256") == checksum, "S3 part checksum differs")
                etag = _version(response.get("ETag"))
                item["parts"].append({"PartNumber": number, "ETag": etag, "ChecksumSHA256": checksum, "Size": len(data)})
                item["pending_part"] = None; _save(path, journal)
        require(sum(p["Size"] for p in item["parts"]) == item["size_bytes"] and item["parts"], "Multipart completion lacks all bytes")
        require(_hash(local, self.config.max_file_bytes) == (item["sha256"], item["size_bytes"]), "Local multipart bytes changed before completion")
        item["phase"] = "complete_intent"; _save(path, journal)
        try:
            response = self._call("complete_multipart_upload", Key=key, UploadId=item["upload_id"], IfNoneMatch="*",
                MultipartUpload={"Parts": [{k: p[k] for k in ("PartNumber", "ETag", "ChecksumSHA256")} for p in item["parts"]]})
        except Exception:
            if self._candidate(key, item):
                _save(path, journal); return
            raise UnresolvedUpload("Multipart completion unresolved; 409/NoSuchUpload never trigger implicit re-initiation") from None
        item["version_id"] = _version(response.get("VersionId"))
        item["phase"] = "version_known"; _save(path, journal)

    def _upload(self, local, journal, item, path):
        if item["phase"] not in {"version_known", "verified"}:
            method = self._multipart if item["size_bytes"] >= self.config.multipart_threshold and item["relative_key"] != "completion.json" else self._single
            method(local, journal, item, path)
        # Even prior verified objects are reread on resume; a deleted pinned
        # version never falls back to the current object.
        self._verify_remote(self._key(journal, item), item)
        item["phase"] = "verified"; _save(path, journal)

    @_guard
    def publish(self, source, journal_dir, *, expected_manifest_sha256):
        manifest, plan = _snapshot(source, expected_manifest_sha256, self.config)
        source = Path(source).absolute()
        directory = Path(journal_dir).absolute()
        require(directory != source and source not in directory.parents, "Journal must remain outside the immutable local backup")
        self._client()
        with self._journal(journal_dir) as path:
            if path.exists():
                journal = self._load_journal(path)
                require(journal["manifest_sha256"] == expected_manifest_sha256 and journal["coordinator_head"] == manifest["coordinator_head"]
                        and [{k: x[k] for k in ("relative_key", "sha256", "size_bytes")} for x in journal["objects"]] == plan,
                        "Journal is bound to another immutable snapshot")
            else:
                journal = dict(schema_version=1, kind="s3_backup_journal", config_sha256=digest(asdict(self.config)), backup_id=uuid.uuid4().hex,
                    manifest_sha256=expected_manifest_sha256, coordinator_head=manifest["coordinator_head"],
                    objects=[_state(p, self.config) for p in plan], completion=None, controls_checked_at=None)
                _save(path, journal)
            journal["controls_checked_at"] = self._controls(); _save(path, journal)
            for item in journal["objects"]:
                if time.time() - journal["controls_checked_at"] > self.config.qualification_max_age_seconds:
                    journal["controls_checked_at"] = self._controls(); _save(path, journal)
                self._upload(source / item["relative_key"], journal, item, path)
            require(_snapshot(source, expected_manifest_sha256, self.config)[1] == plan, "Local backup changed before publication")
            journal["controls_checked_at"] = self._controls(); _save(path, journal)
            completion = {"schema_version": 1, "kind": "s3_backup_completion", "bucket": self.config.bucket,
                "expected_owner": self.config.expected_owner, "region": self.config.region, "prefix": self.config.prefix,
                "backup_id": journal["backup_id"], "manifest_sha256": expected_manifest_sha256, "coordinator_head": journal["coordinator_head"],
                "objects": [{k: x[k] for k in ("relative_key", "version_id", "sha256", "size_bytes")} for x in journal["objects"]]}
            raw = canonical_json(completion)
            require(len(raw) <= min(self.config.max_manifest_bytes, self.config.max_file_bytes), "Completion manifest exceeds bound")
            local = path.parent / "completion.json"
            if local.exists():
                require(_read(local, self.config.max_manifest_bytes) == raw, "Frozen completion bytes changed")
            else:
                _new_file(local, raw)
            plan_completion = dict(relative_key="completion.json", sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw))
            if journal["completion"] is None:
                journal["completion"] = _state(plan_completion, self.config); _save(path, journal)
            require(all(journal["completion"][k] == v for k, v in plan_completion.items()), "Completion journal changed")
            self._upload(local, journal, journal["completion"], path)
            journal["controls_checked_at"] = self._controls(); _save(path, journal)
            return self._receipt(journal)

    def _receipt(self, journal):
        item = journal["completion"]
        return {"schema_version": 1, "status": "verified", "bucket": self.config.bucket, "expected_owner": self.config.expected_owner,
                "region": self.config.region, "prefix": self.config.prefix, "backup_id": journal["backup_id"],
                "completion_key": self._key(journal, item), "completion_version_id": item["version_id"], "completion_sha256": item["sha256"],
                "completion_size_bytes": item["size_bytes"], "manifest_sha256": journal["manifest_sha256"], "coordinator_head": journal["coordinator_head"],
                "remote_bytes_verified": True, "restore_qualified": False, "independent_receipt_retention_verified": False}

    @_guard
    def retrieve(self, receipt, destination):
        """Download only pinned versions into a new private quarantine backup."""
        self._client()
        destination = Path(destination).absolute()
        _ancestors(destination.parent)
        require(not destination.exists() and not destination.is_symlink(), "Quarantine destination must be new")
        _exact(receipt, {"schema_version", "status", "bucket", "expected_owner", "region", "prefix", "backup_id", "completion_key",
                         "completion_version_id", "completion_sha256", "completion_size_bytes", "manifest_sha256", "coordinator_head",
                         "remote_bytes_verified", "restore_qualified", "independent_receipt_retention_verified"})
        require(type(receipt["schema_version"]) is int and receipt["schema_version"] == 1
                and receipt["status"] == "verified" and receipt["remote_bytes_verified"] is True
                and receipt["restore_qualified"] is False and receipt["independent_receipt_retention_verified"] is False,
                "Trusted exact publication receipt required")
        for key in ("bucket", "expected_owner", "region", "prefix"):
            require(receipt[key] == getattr(self.config, key), "Receipt destination differs from fixed configuration")
        require(isinstance(receipt["backup_id"], str) and re.fullmatch(r"[0-9a-f]{32}", receipt["backup_id"]), "Invalid receipt backup ID")
        prefix = self.config.prefix + receipt["backup_id"] + "/"
        require(receipt["completion_key"] == prefix + "completion.json", "Receipt completion key mismatch")
        for key in ("completion_sha256", "manifest_sha256", "coordinator_head"):
            require_digest(receipt[key])
        _integer(receipt["completion_size_bytes"], 1, self.config.max_manifest_bytes)
        _version(receipt["completion_version_id"])
        import io
        contents = io.BytesIO()
        self._verify_remote(receipt["completion_key"], {"version_id": receipt["completion_version_id"],
                            "sha256": receipt["completion_sha256"], "size_bytes": receipt["completion_size_bytes"]}, destination=contents)
        completion = _json(contents.getvalue())
        _exact(completion, {"schema_version", "kind", "bucket", "expected_owner", "region", "prefix", "backup_id", "manifest_sha256", "coordinator_head", "objects"})
        require(type(completion["schema_version"]) is int and completion["schema_version"] == 1 and completion["kind"] == "s3_backup_completion", "Unsupported completion manifest")
        for key in ("bucket", "expected_owner", "region", "prefix", "backup_id", "manifest_sha256", "coordinator_head"):
            require(completion[key] == receipt[key], "Completion identity differs from trusted receipt")
        objects = completion["objects"]
        require(type(objects) is list and 2 <= len(objects) <= self.config.max_objects, "Invalid completed object set")
        keys, total = set(), 0
        for item in objects:
            _exact(item, {"relative_key", "version_id", "sha256", "size_bytes"})
            key = item["relative_key"]
            require(isinstance(key, str) and (key in {"lab.sqlite3", "manifest.json"} or re.fullmatch(r"artifacts/[0-9a-f]{64}", key)), "Unexpected or unsafe completion key")
            require(key not in keys, "Duplicate completion object key"); keys.add(key)
            require_digest(item["sha256"]); _version(item["version_id"])
            _integer(item["size_bytes"], 0, self.config.max_file_bytes)
            require(not key.startswith("artifacts/") or key[10:] == item["sha256"], "Artifact key differs from digest")
            total += item["size_bytes"]
        require({"lab.sqlite3", "manifest.json"} <= keys and total <= self.config.max_total_bytes, "Incomplete or over-bound backup graph")
        destination = _mkdir_new(destination)
        _mkdir_new(destination / "artifacts")
        for item in objects:
            target = destination / item["relative_key"]
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as out:
                self._verify_remote(prefix + item["relative_key"], item, destination=out)
                out.flush(); os.fsync(out.fileno())
            ArtifactStore._sync_directory(target.parent)
        manifest, plan = _snapshot(destination, receipt["manifest_sha256"], self.config)
        require({x["relative_key"]: (x["sha256"], x["size_bytes"]) for x in plan}
                == {x["relative_key"]: (x["sha256"], x["size_bytes"]) for x in objects}
                and manifest["coordinator_head"] == receipt["coordinator_head"], "Retrieved graph differs from completion")
        return {"path": str(destination), "manifest_sha256": receipt["manifest_sha256"], "coordinator_head": receipt["coordinator_head"],
                "quarantined": True, "restore_qualified": False, "activation_authorized": False}

    @_guard
    def restore_quarantine(self, source, destination, *, expected_manifest_sha256):
        """Explicit local restore only; caller must keep the new path inactive."""
        manifest, _ = _snapshot(source, expected_manifest_sha256, self.config)
        destination = Path(destination).absolute()
        _ancestors(destination.parent)
        require(not destination.exists() and not destination.is_symlink(), "Quarantine restore destination must be new")
        runtime = local_restore(Path(source), destination, expected_manifest_sha256=expected_manifest_sha256)
        ArtifactStore._sync_directory(destination.parent)
        require(runtime.verify_events()["head"] == manifest["coordinator_head"], "Quarantine restore head differs")
        return {"path": str(destination), "manifest_sha256": expected_manifest_sha256, "coordinator_head": manifest["coordinator_head"],
                "quarantined": True, "activation_authorized": False, "cross_host_fencing_verified": False, "restore_qualified": False}
