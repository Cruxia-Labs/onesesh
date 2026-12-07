"""Private operational custody for a future fixed verifier broker, not lab SQL.

Only the ORIGINAL successful claim call may precede an execution. A consumed
request without a response remains uncertain indefinitely, including after a
crash or ambiguous commit. There is no reset, lease expiry, takeover or retry.
No runner, socket, service, Runtime, scientific or financial mutation is here.

The trusted launcher must authenticate/authorize the caller BEFORE claim and
pin this module, the protocol, enrolled profiles, directory and journal_id.
Evaluation execution IDs remain correlation, not an accepted-effect join.
All rows and responses are private. Tokens are never recovered by read methods.

Storage assumes a local filesystem with working SQLite locks, atomic commits
and fsync. Root/the pinned owner is trusted not to replace or roll back storage;
this journal is not an anti-rollback system or hostile-root security boundary.
Creation is explicit provisioning, never automatic recovery. Failed creation
leaves a refused partial file in place; it does not erase evidence or repair it.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat

from .contracts import ContractError, canonical_json, digest
from .remote_verifier_broker_protocol_v1 import VerifierBrokerProtocol, MAX_RESPONSE_BYTES

REFUSAL = "Private verifier journal refused; no execution or retry authorized"
DATABASE = "verifier-journal.sqlite3"
MAX_DATABASE_BYTES = 64 * 1024**2
APPLICATION_ID = 0x56424A31
META_SQL = "CREATE TABLE journal_meta (journal_id TEXT PRIMARY KEY NOT NULL, schema_version INTEGER NOT NULL CHECK(schema_version=1))"
CLAIMS_SQL = """CREATE TABLE claims (
request_sha256 TEXT PRIMARY KEY NOT NULL,
logical_sha256 TEXT UNIQUE NOT NULL,
nonce TEXT UNIQUE NOT NULL,
binding BLOB NOT NULL,
token_sha256 TEXT NOT NULL,
response BLOB,
response_sha256 TEXT,
CHECK ((response IS NULL AND response_sha256 IS NULL) OR
       (typeof(response)='blob' AND response_sha256 IS NOT NULL)))"""
SCHEMA = {
    ("table", "journal_meta", "journal_meta", META_SQL),
    ("index", "sqlite_autoindex_journal_meta_1", "journal_meta", None),
    ("table", "claims", "claims", CLAIMS_SQL),
    *(("index", "sqlite_autoindex_claims_" + str(i), "claims", None) for i in (1, 2, 3)),
}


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


def _hex(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _identity(info):
    return info.st_dev, info.st_ino


@dataclass(frozen=True)
class Claim:
    """One original consumption result, not authenticated scientific authority."""
    request_sha256: str
    binding_sha256: str
    claim_token: str = field(repr=False)
    execution_authenticated: bool = field(default=False, init=False)
    scientific_authority_verified: bool = field(default=False, init=False)
    retry_authorized: bool = field(default=False, init=False)


class VerifierBrokerJournal:
    """Open existing custody only; use create once for explicit provisioning.

    Directory must already be private 0700, owned by expected_uid/gid, and
    contain only this database and its possible SQLite rollback journal. The
    effective process uid/gid must match. Production root policy pins both to 0;
    explicit current-user values support unprivileged isolated qualification.
    """

    @_safe
    def __init__(self, directory, *, protocol, journal_id, expected_uid=0, expected_gid=0):
        self._configure(directory, protocol, journal_id, expected_uid, expected_gid)
        self._database_identity = self._file(self._path)
        with self._transaction(write=False):
            pass

    def _configure(self, directory, protocol, journal_id, uid, gid):
        _need(type(protocol) is VerifierBrokerProtocol)
        _hex(journal_id)
        _need(type(directory) is str and Path(directory).is_absolute()
              and str(Path(directory)) == directory and ".." not in Path(directory).parts)
        _need(type(uid) is int and type(gid) is int and uid >= 0 and gid >= 0
              and os.geteuid() == uid and os.getegid() == gid)
        self._directory, self._path = Path(directory), Path(directory) / DATABASE
        self._uid, self._gid, self._protocol, self._journal_id = uid, gid, protocol, journal_id
        self._directory_identity = None
        self._directory_identity = self._directory_check()

    def _directory_check(self):
        for path in (self._directory, *self._directory.parents):
            info = path.lstat()
            _need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
            if path == self._directory:
                _need(info.st_uid == self._uid and info.st_gid == self._gid
                      and stat.S_IMODE(info.st_mode) == 0o700)
                identity = _identity(info)
                _need(self._directory_identity is None or identity == self._directory_identity)
            else:
                _need(info.st_uid in {0, self._uid})
                _need(not info.st_mode & 0o022 or info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
        for entry in self._directory.iterdir():
            _need(entry.name in {DATABASE, DATABASE + "-journal"})
            try:
                self._file(entry)
            except FileNotFoundError:
                # Another SQLite connection may just have removed its journal.
                _need(entry.name == DATABASE + "-journal")
        return identity

    def _file(self, path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                  and info.st_uid == self._uid and info.st_gid == self._gid
                  and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= MAX_DATABASE_BYTES)
            _need(_identity(path.lstat()) == _identity(info))
            return _identity(info)
        finally:
            os.close(fd)

    def _storage_check(self):
        self._directory_check()
        _need(self._file(self._path) == self._database_identity)

    def _sync_directory(self):
        fd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _need(_identity(os.fstat(fd)) == self._directory_identity)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _connect(self):
        self._storage_check()
        connection = sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True,
                                     timeout=2.0, isolation_level=None)
        try:
            self._storage_check()
            connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_RESPONSE_BYTES + 65536)
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA fullfsync=ON")
            connection.execute("PRAGMA temp_store=MEMORY")
            connection.execute("PRAGMA mmap_size=0")
            _need(connection.execute("PRAGMA max_page_count=16384").fetchone()[0] == 16384)
            _need(connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete")
            _need(connection.execute("PRAGMA synchronous").fetchone()[0] == 2)
            return connection
        except BaseException:
            connection.close()
            raise

    def _schema(self, connection):
        _need(connection.execute("PRAGMA application_id").fetchone()[0] == APPLICATION_ID
              and connection.execute("PRAGMA user_version").fetchone()[0] == 1
              and connection.execute("PRAGMA page_size").fetchone()[0] == 4096)
        _need(set(connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master")) == SCHEMA)
        _need(connection.execute("SELECT journal_id,schema_version FROM journal_meta").fetchall()
              == [(self._journal_id, 1)])

    @contextmanager
    def _transaction(self, *, write):
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            self._schema(connection)
            yield connection
            connection.execute("COMMIT")
            if write:
                # DELETE-mode commit includes removal of the rollback journal.
                # Sync that directory entry before returning the one-use token.
                self._sync_directory()
            self._storage_check()
        finally:
            try:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
            finally:
                connection.close()

    @classmethod
    @_safe
    def create(cls, directory, *, protocol, journal_id, expected_uid=0, expected_gid=0):
        """Exclusive provisioning only; no repair or reuse of an existing file."""
        instance = cls.__new__(cls)
        instance._configure(directory, protocol, journal_id, expected_uid, expected_gid)
        _need(not list(instance._directory.iterdir()))
        fd = os.open(instance._path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            instance._database_identity = _identity(os.fstat(fd))
            os.fsync(fd)
        finally:
            os.close(fd)
        instance._sync_directory()
        connection = instance._connect()
        try:
            connection.execute("PRAGMA page_size=4096")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(META_SQL)
            connection.execute(CLAIMS_SQL)
            connection.execute("INSERT INTO journal_meta VALUES (?,1)", (journal_id,))
            connection.execute("PRAGMA application_id=" + str(APPLICATION_ID))
            connection.execute("PRAGMA user_version=1")
            connection.execute("COMMIT")
            instance._schema(connection)
        finally:
            try:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
            finally:
                connection.close()
        instance._sync_directory()
        instance._storage_check()
        return instance

    def _request(self, request_bytes, expected_request_sha256):
        _hex(expected_request_sha256)
        request = self._protocol.decode_request(request_bytes)
        _need(request.request_sha256 == expected_request_sha256)
        binding = canonical_json(request.binding)
        logical = digest({k: request.binding[k] for k in
                          ("operation", "execution_id", "attempt_id", "checkpoint_name")})
        return request.request_sha256, binding, logical, request.binding["nonce"]

    @staticmethod
    def _row(connection, request):
        sha, binding, logical, nonce = request
        row = connection.execute("SELECT request_sha256,binding,logical_sha256,nonce,token_sha256,response,response_sha256 "
                                 "FROM claims WHERE request_sha256=? OR logical_sha256=? OR nonce=?",
                                 (sha, logical, nonce)).fetchall()
        if not row:
            return None
        _need(len(row) == 1 and row[0][:4] == (sha, binding, logical, nonce))
        _hex(row[0][4])
        return row[0]

    @_safe
    def claim(self, request_bytes, *, expected_request_sha256):
        """Consume atomically; only this original successful return has a token.

        A failure/timeout/ambiguous return MUST NOT precede runner invocation.
        Duplicate exact requests and nonce/logical-slot changes always refuse.
        """
        request = self._request(request_bytes, expected_request_sha256)
        token = secrets.token_hex(32)
        with self._transaction(write=True) as connection:
            _need(self._row(connection, request) is None)
            sha, binding, logical, nonce = request
            connection.execute("INSERT INTO claims VALUES (?,?,?,?,?,NULL,NULL)",
                               (sha, logical, nonce, binding, _sha(token.encode("ascii"))))
        return Claim(sha, _sha(binding), token)

    @_safe
    def publish_response(self, request_bytes, *, expected_request_sha256, claim_token, response_bytes):
        """One original claimant publication, not proof the runner actually ran."""
        request = self._request(request_bytes, expected_request_sha256)
        _hex(claim_token)
        self._protocol.decode_response(response_bytes, request_bytes=request_bytes)
        response_sha = _sha(response_bytes)
        with self._transaction(write=True) as connection:
            row = self._row(connection, request)
            _need(row is not None and hmac.compare_digest(row[4], _sha(claim_token.encode("ascii")))
                  and row[5] is None and row[6] is None)
            connection.execute("UPDATE claims SET response=?,response_sha256=? WHERE request_sha256=?",
                               (response_bytes, response_sha, request[0]))
        return response_sha

    @_safe
    def read_response(self, request_bytes, *, expected_request_sha256):
        """Exact retained private bytes, or None when consumed and uncertain.

        An unclaimed request refuses. No claim token or execution permit is read.
        """
        request = self._request(request_bytes, expected_request_sha256)
        with self._transaction(write=False) as connection:
            row = self._row(connection, request)
            _need(row is not None)
            response, response_sha = row[5:]
        if response is None:
            _need(response_sha is None)
            return None
        _need(type(response) is bytes and 0 < len(response) <= MAX_RESPONSE_BYTES
              and _sha(response) == response_sha)
        self._protocol.decode_response(response, request_bytes=request_bytes)
        return response
