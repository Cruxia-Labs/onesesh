"""Scoped byte custody for an already consumed remote start admission.

This is a trusted coordinator API, not a listener, transport, worker executor or
scientific collector. Only exact admitted capabilities can read their input
bytes or deposit a complete, bounded output set. Job/invocation strings remain
claims, not provider attestation. No database or unrelated artifact is exposed.

Outputs are quarantined in the existing CAS with private metadata, NOT registered
as global artifacts, outcomes, models or local-executor provenance. All incoming
bytes (including conflicts) are verified before custody. Worker cost assertions
must remain unknown. Billing, scientific verification, acceptance, settlement
and authenticated deployment remain separate gates. Original admitted identities
can finish custody after expiry/pause/recovery; that never authorizes more compute.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import uuid

from .contracts import ContractError, canonical_json, digest
from .remote_admission import BINDING, RELEASE as ADMISSION_RELEASE, RemoteAdmission
from .remote_worker_contracts import (assess_collection, validate_receipt,
                                      validate_release, validate_request)
from .source_phase import source_hash


RELEASE = "remote.worker.io.release.v1:"
COLLECTION = "remote.worker.io.collection.v1:"
OBJECT = "remote.worker.io.object.v1:"
REFUSAL = "Remote worker I/O refused; inspect original binding and retained custody"
FALSE_FLAGS = dict(start_authorized=False, accepted=False, settlement_authorized=False,
                   reservation_released=False, provider_attested=False)
ROLE_PURPOSES = {"training": {"training"}, "development": {"development"},
                 "model": {"model", "checkpoint"}, "evidence": {"evidence", "load_receipt"}}


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _binding_id(value):
    _need(type(value) is str and re.fullmatch(r"radm_[0-9a-f]{64}", value) is not None)


def _open_store(store):
    path = Path(os.path.abspath(store.root))
    directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        return directory
    except BaseException:
        os.close(directory)
        raise


def _read_at(directory, sha256, size):
    """Bounded descriptor-relative, no-follow/single-link regular CAS read."""
    _sha(sha256)
    _need(type(size) is int and 0 <= size <= 32 * 1024 * 1024)
    fd = None
    try:
        fd = os.open(sha256, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        info = os.fstat(fd)
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size)
        with os.fdopen(fd, "rb") as source:
            fd = None
            data = source.read(size + 1)
            after = os.fstat(source.fileno())
        _need(len(data) == size and hashlib.sha256(data).hexdigest() == sha256
              and (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
              == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
              and after.st_nlink == 1)
        return data
    finally:
        if fd is not None:
            os.close(fd)


def _read_bytes(store, sha256, size):
    directory = _open_store(store)
    try:
        return _read_at(directory, sha256, size)
    finally:
        os.close(directory)


def _put_bytes(store, sha256, blob):
    """Existing CAS layout, descriptor-relative installation; no second store."""
    directory = _open_store(store)
    temporary = None
    try:
        try:
            os.stat(sha256, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            candidate = ".remote-custody-" + uuid.uuid4().hex
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            temporary = candidate
            with os.fdopen(fd, "wb") as output:
                output.write(blob)
                output.flush()
                os.fchmod(output.fileno(), 0o400)
                os.fsync(output.fileno())
            try:
                os.link(temporary, sha256, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            except FileExistsError:
                pass
            os.unlink(temporary, dir_fd=directory)
            temporary = None
            os.fsync(directory)
        _read_at(directory, sha256, len(blob))
    finally:
        try:
            if temporary is not None:
                os.unlink(temporary, dir_fd=directory)
                os.fsync(directory)
        finally:
            os.close(directory)


class _NoChange(Exception):
    def __init__(self, result):
        self.result = result


class RemoteWorkerIO:
    def __init__(self, runtime):
        self.runtime = runtime

    @staticmethod
    @_safe
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**RemoteAdmission.source_fingerprints(),
                "remote_worker_io.py": source_hash(root / "remote_worker_io.py")}

    def _release(self, connection):
        expected = dict(schema_version=1, source_sha256=self.source_fingerprints())
        sha = digest(expected)
        _need(self.runtime._meta(connection, RELEASE + sha) == expected)
        return sha

    @_safe
    def install_release(self, *, source_sha256, expected_head, command_id):
        """Private exact-source installation only; no capability or work grant."""
        _sha(expected_head)
        _need(type(command_id) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", command_id) is not None)
        _need(type(source_sha256) is dict and source_sha256 == self.source_fingerprints())
        payload = dict(schema_version=1, source_sha256=dict(source_sha256))
        sha = digest(payload)
        def action(connection):
            _need(self.runtime._meta(connection, RELEASE + sha) is None)
            connection.execute("INSERT INTO meta(key,value) VALUES(?,?)", (RELEASE + sha, canonical_json(payload).decode()))
            return dict(io_release_sha256=sha, **FALSE_FLAGS)
        return self.runtime._mutate("remote.worker_io.release_installed", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _auth(self, connection, binding_id, credentials):
        RemoteAdmission.validate_start(binding_id, **credentials)
        io_release = self._release(connection)
        binding = self.runtime._meta(connection, BINDING + binding_id)
        _need(type(binding) is dict and hmac.compare_digest(binding["token_sha256"],
                    hashlib.sha256(credentials["token"].encode("ascii")).hexdigest()))
        # Deliberately read the original immutable release, not the admission
        # current-attempt/lease/source eligibility gate. Custody is not a start.
        installed = self.runtime._meta(connection, ADMISSION_RELEASE + binding["release_id"])
        _need(type(installed) is dict)
        release = validate_release(installed["release"])
        _need(digest(release) == binding["release_sha256"])
        request = validate_request(binding["request"], release=release)
        _need(binding_id == "radm_" + request["request_sha256"]
              and binding["grant"] == dict(binding_id=binding_id, request_sha256=request["request_sha256"],
                        remote_job_id=credentials["remote_job_id"], remote_invocation_id=credentials["remote_invocation_id"]))
        run = self.runtime._row(connection, "executions", request["binding"]["execution_id"])
        attempt = self.runtime._row(connection, "attempts", request["binding"]["attempt_id"])
        _need(attempt["execution_id"] == run["id"] and run["spec_id"] == request["binding"]["spec_id"])
        return request, release, io_release

    @staticmethod
    def _registered(connection, descriptor, *, required):
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (descriptor["sha256"],)).fetchone()
        _need(not required or row is not None)
        if row is not None:
            _need(row["size_bytes"] == descriptor["size_bytes"] and row["visibility"] == descriptor["role"]
                  and row["purpose"] in ROLE_PURPOSES[descriptor["role"]])

    def _custody_role(self, connection, descriptor):
        expected = dict(size_bytes=descriptor["size_bytes"], role=descriptor["role"])
        prior = self.runtime._meta(connection, OBJECT + descriptor["sha256"])
        _need(prior is None or prior == expected)
        return expected

    @_safe
    def get_context(self, binding_id, *, token, remote_job_id, remote_invocation_id):
        credentials = dict(token=token, remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
        with self.runtime._read() as connection:
            request, release, _ = self._auth(connection, binding_id, credentials)
            return dict(request=request, release=release)

    @_safe
    def read_input(self, binding_id, *, token, remote_job_id, remote_invocation_id, name):
        _need(type(name) is str and re.fullmatch(r"[a-z_]{1,40}", name) is not None)
        credentials = dict(token=token, remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
        with self.runtime._read() as connection:
            request, _, _ = self._auth(connection, binding_id, credentials)
            inputs = {item["name"]: item for item in request["spec"]["inputs"]}
            _need(name in inputs)
            item = inputs[name]
            self._registered(connection, item, required=True)
            return _read_bytes(self.runtime.artifacts, item["sha256"], item["size_bytes"])

    @staticmethod
    def _verify_publication(receipt, blobs, request, release, credentials):
        receipt = validate_receipt(receipt, request=request, release=release)
        _need(receipt["state"] == "completed" and receipt["cost"] == {"state": "unknown", "nano_usd": None}
              and receipt["remote_job_id"] == credentials["remote_job_id"]
              and receipt["remote_invocation_id"] == credentials["remote_invocation_id"])
        _need(type(blobs) is dict and set(blobs) == {item["name"] for item in receipt["artifacts"]})
        copied = dict(blobs)
        # Always independently check incoming bytes, even when the pure assessor
        # would short-circuit on a conflicting old terminal receipt.
        for item in receipt["artifacts"]:
            blob = copied[item["name"]]
            _need(type(blob) is bytes and len(blob) == item["size_bytes"]
                  and hashlib.sha256(blob).hexdigest() == item["sha256"])
        return receipt, copied

    def _summary(self, binding_id, request_sha, io_release, stored, *, duplicate=False):
        assessment = stored["assessment"] if stored is not None else None
        conflict = assessment is not None and assessment["status"]["unresolved_conflict"]
        return dict(schema_version=1, binding_id=binding_id, request_sha256=request_sha,
                    io_release_sha256=io_release, disposition=("conflict" if conflict else "duplicate" if duplicate
                    else "candidate" if stored is not None else "pending"),
                    collection_state="bytes_verified" if stored is not None else "unverified",
                    first_receipt_sha256=digest(assessment["record"]["receipt"]) if stored is not None else None,
                    publication_count=len(stored["publications"]) if stored is not None else 0,
                    artifact_count=assessment["status"]["artifact_count"] if stored is not None else 0,
                    unresolved_conflict=bool(conflict), **FALSE_FLAGS)

    def _assessment(self, connection, binding_id, receipt, request, release, blobs):
        stored = self.runtime._meta(connection, COLLECTION + binding_id)
        previous = stored["assessment"]["record"] if stored is not None else None
        assessment = assess_collection(receipt, request=request, release=release,
                     current_binding=request["binding"], blobs=blobs, previous=previous)
        sha = digest(receipt)
        duplicate = stored is not None and sha in {item["receipt_sha256"] for item in stored["publications"]}
        return stored, assessment, sha, duplicate

    @_safe
    def publish_result(self, binding_id, *, token, remote_job_id, remote_invocation_id, receipt, blobs):
        """Retain complete byte custody only. No run/status/ledger mutation.

        Exact duplicate publication is inert. Conflicts retain first and incoming
        verified blobs/receipts, remain sticky, and never become acceptance. The
        pure contract bounds retained distinct conflicts (at most eight). A later
        capacity refusal preserves prior evidence. Physical CAS orphans can remain
        if a writer-local guard or transaction fails, never an accepted reference.
        """
        credentials = dict(token=token, remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
        with self.runtime._read() as connection:
            request, release, io_release = self._auth(connection, binding_id, credentials)
            receipt, blobs = self._verify_publication(receipt, blobs, request, release, credentials)
            for item in receipt["artifacts"]:
                self._registered(connection, item, required=False)
                self._custody_role(connection, item)
            stored, _, sha, duplicate = self._assessment(connection, binding_id, receipt, request, release, blobs)
            if duplicate:
                # Verify retained byte custody on replay without opening a writer.
                for item in receipt["artifacts"]:
                    _read_bytes(self.runtime.artifacts, item["sha256"], item["size_bytes"])
                return {**self._summary(binding_id, request["request_sha256"], io_release, stored, duplicate=True),
                        "publication_sha256": sha, "duplicate": True, "head": self.runtime._head(connection)}
        for item in receipt["artifacts"]:
            _put_bytes(self.runtime.artifacts, item["sha256"], blobs[item["name"]])
        payload = dict(binding_id=binding_id, publication_sha256=sha)
        def action(connection):
            current_request, current_release, current_io = self._auth(connection, binding_id, credentials)
            _need(current_request == request and current_release == release and current_io == io_release)
            for item in receipt["artifacts"]:
                self._registered(connection, item, required=False)
                self._custody_role(connection, item)
                _read_bytes(self.runtime.artifacts, item["sha256"], item["size_bytes"])
            previous, assessment, current_sha, duplicate = self._assessment(
                                connection, binding_id, receipt, request, release, blobs)
            if duplicate:
                result = self._summary(binding_id, request["request_sha256"], io_release, previous, duplicate=True)
                raise _NoChange({**result, "publication_sha256": sha, "duplicate": True, "head": self.runtime._head(connection)})
            publications = previous["publications"] if previous is not None else []
            stored = dict(schema_version=1, binding_id=binding_id, request_sha256=request["request_sha256"],
                          assessment=assessment, publications=[*publications,
                          dict(receipt_sha256=current_sha, io_release_sha256=current_io)])
            for item in receipt["artifacts"]:
                connection.execute("INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)",
                                   (OBJECT + item["sha256"], canonical_json(self._custody_role(connection, item)).decode()))
            connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (COLLECTION + binding_id, canonical_json(stored).decode()))
            return {**self._summary(binding_id, request["request_sha256"], io_release, stored),
                    "publication_sha256": sha, "duplicate": False}
        try:
            return self.runtime._mutate("remote.worker_io.result_retained", payload, action)
        except _NoChange as unchanged:
            return unchanged.result

    @_safe
    def status(self, binding_id):
        """Trusted inert metadata read; does not expose artifacts or a start grant."""
        _binding_id(binding_id)
        with self.runtime._read() as connection:
            binding = self.runtime._meta(connection, BINDING + binding_id)
            _need(type(binding) is dict)
            io_release = self._release(connection)
            stored = self.runtime._meta(connection, COLLECTION + binding_id)
            return {**self._summary(binding_id, binding["request"]["request_sha256"], io_release, stored),
                    "head": self.runtime._head(connection)}
