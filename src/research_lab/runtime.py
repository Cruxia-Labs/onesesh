"""The sole local coordinator: explicit commands, short transactions, inert reads.

No dispatch method performs effects. ``claim`` commits permission for one send;
the caller performs that send after the method returns. A lease is diagnostic,
never permission to repeat a send. Only this module owns the SQLite schema.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, is_dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable, Mapping
import uuid

from .artifacts import ArtifactStore
from .source_phase import SourcePhase
from .contracts import (ArtifactRef, Conflict, ContractError, ModelArtifact,
                        SCHEMA_VERSION, ScientificRecord, Visibility,
                        canonical_json, digest, specification_id)

ZERO_HEAD = "0" * 64
ACTIVE = {"dispatching", "running", "uncertain"}
TERMINAL = {"completed", "failed", "refused", "cancelled_unsent"}
LIMITS = {"cpu": 2, "gpu": 1, "investigator": 2}
PURPOSE_VISIBILITY = {"evidence": "evidence", "development": "development",
                      "training": "training", "confirmation": "confirmation",
                      "checkpoint": "model", "model": "model",
                      "private_continuation": "private_continuation", "load_receipt": "evidence"}


class NotInitialized(ContractError):
    pass


class BudgetExceeded(ContractError):
    pass


class CapacityExceeded(Conflict):
    pass


class ArtifactAccessDenied(ContractError):
    pass


def _plain(value: Any) -> Any:
    return json.loads(canonical_json(asdict(value) if is_dataclass(value) else value))


def _money(value: int, name: str = "amount") -> int:
    if type(value) is not int or value < 0 or value > 9_000_000_000_000_000_000:
        raise ContractError(f"{name} must be a nonnegative integer nano-USD amount")
    return value


def _id(prefix: str) -> str:
    return prefix + "_" + uuid.uuid4().hex


SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
 kind TEXT NOT NULL, payload TEXT NOT NULL, previous_hash TEXT NOT NULL,
 hash TEXT UNIQUE NOT NULL, created_at REAL NOT NULL);
CREATE TABLE commands(id TEXT PRIMARY KEY, request_hash TEXT NOT NULL, response TEXT NOT NULL);
CREATE TABLE specifications(id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE executions(id TEXT PRIMARY KEY, spec_id TEXT NOT NULL REFERENCES specifications(id),
 resource TEXT NOT NULL, status TEXT NOT NULL, reservation_nano_usd INTEGER NOT NULL,
 original_reservation_nano_usd INTEGER NOT NULL, settled_spend_nano_usd INTEGER,
 investigator_id TEXT, accepted_result_id TEXT, replication_of TEXT REFERENCES executions(id),
 needs_reconciliation INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL);
CREATE TABLE attempts(id TEXT PRIMARY KEY, execution_id TEXT NOT NULL REFERENCES executions(id),
 ordinal INTEGER NOT NULL, status TEXT NOT NULL, worker_id TEXT, lease_expires_at REAL,
 created_at REAL NOT NULL, reservation_nano_usd INTEGER NOT NULL,
 settled INTEGER NOT NULL DEFAULT 0, UNIQUE(execution_id,ordinal));
CREATE TABLE artifacts(sha256 TEXT PRIMARY KEY, size_bytes INTEGER NOT NULL,
 media_type TEXT NOT NULL, visibility TEXT NOT NULL, purpose TEXT NOT NULL);
CREATE TABLE outcomes(id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL REFERENCES attempts(id),
 status TEXT NOT NULL, receipt TEXT NOT NULL, artifacts TEXT NOT NULL,
 fingerprint TEXT NOT NULL, accepted INTEGER NOT NULL, anomaly INTEGER NOT NULL,
 actual_cost_nano_usd INTEGER, created_at REAL NOT NULL, UNIQUE(attempt_id,fingerprint));
CREATE UNIQUE INDEX accepted_execution_result ON executions(accepted_result_id)
 WHERE accepted_result_id IS NOT NULL;
CREATE TABLE questions(id TEXT PRIMARY KEY, text TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE branches(id TEXT PRIMARY KEY, question_id TEXT NOT NULL REFERENCES questions(id),
 parent_branch_id TEXT REFERENCES branches(id), title TEXT NOT NULL,
 provider TEXT, created_at REAL NOT NULL);
CREATE TABLE records(id TEXT PRIMARY KEY, branch_id TEXT NOT NULL REFERENCES branches(id),
 body TEXT NOT NULL, needs_reassessment INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL);
CREATE TABLE branch_evidence(branch_id TEXT NOT NULL REFERENCES branches(id),
 sha256 TEXT NOT NULL REFERENCES artifacts(sha256), PRIMARY KEY(branch_id,sha256));
CREATE TABLE branch_records(branch_id TEXT NOT NULL REFERENCES branches(id),
 record_id TEXT NOT NULL REFERENCES records(id), PRIMARY KEY(branch_id,record_id));
CREATE TABLE models(id TEXT PRIMARY KEY, body TEXT NOT NULL, created_at REAL NOT NULL);
"""
STORAGE_SCHEMA_DIGEST = hashlib.sha256(SCHEMA.encode("utf-8")).hexdigest()


class Runtime:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.database_path = self.root / "lab.sqlite3"
        self.lock_path = self.root / ".coordinator.lock"
        self.artifacts = ArtifactStore(self.root / "artifacts")

    @contextmanager
    def _lock(self, *, write: bool):
        if not self.database_path.is_file() or not self.lock_path.is_file():
            raise NotInitialized("Explicit runtime initialization is required")
        with self.lock_path.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _connect(self, *, write: bool) -> sqlite3.Connection:
        if write:
            uri = self.database_path.resolve().as_uri() + "?mode=rw"
        else:
            # Shared process-independent lock excludes all coordinator writers.
            # A cleanly closed writer checkpoints its WAL. Refuse crash residue;
            # immutable mode never creates WAL/SHM files or recovers on a query.
            wal = Path(str(self.database_path) + "-wal")
            if wal.exists() and wal.stat().st_size:
                raise Conflict("Pending WAL requires an explicit storage recovery command")
            uri = self.database_path.resolve().as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=30000")
        if write:
            connection.execute("PRAGMA synchronous=FULL")
        else:
            connection.execute("PRAGMA query_only=ON")
        return connection

    @contextmanager
    def _read(self):
        with self._lock(write=False), SourcePhase() as sources:
            connection = self._connect(write=False)
            try:
                self._validate_schema(connection)
                yield connection
                sources.finish()
            finally:
                connection.close()

    @staticmethod
    def _validate_schema(connection: sqlite3.Connection):
        try:
            version = connection.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            storage_digest = connection.execute("SELECT value FROM meta WHERE key='storage_schema_digest'").fetchone()
        except sqlite3.DatabaseError as exc:
            raise ContractError("Runtime schema is unavailable") from exc
        if version is None or version[0] != canonical_json(SCHEMA_VERSION).decode():
            raise ContractError("Unsupported runtime schema; no automatic migration is permitted")
        if storage_digest is None or storage_digest[0] != canonical_json(STORAGE_SCHEMA_DIGEST).decode():
            raise ContractError("Unsupported storage schema layout; no automatic migration is permitted")

    @staticmethod
    def _meta(connection, key):
        row = connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _head(connection):
        row = connection.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else ZERO_HEAD

    @staticmethod
    def _event(connection, kind, payload):
        previous = Runtime._head(connection)
        seq = connection.execute("SELECT COALESCE(MAX(seq),0)+1 FROM events").fetchone()[0]
        event = {"seq": seq, "id": _id("event"), "kind": kind, "payload": _plain(payload),
                 "previous_hash": previous, "created_at": time.time()}
        head = hashlib.sha256(canonical_json(event)).hexdigest()
        connection.execute("INSERT INTO events(seq,id,kind,payload,previous_hash,hash,created_at) VALUES(?,?,?,?,?,?,?)",
                           (seq, event["id"], kind, canonical_json(payload).decode(), previous, head, event["created_at"]))
        return head

    def initialize(self, budget_nano_usd: int = 0) -> dict:
        _money(budget_nano_usd, "budget")
        self.root.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                if self.database_path.exists():
                    raise Conflict("Runtime already initialized; initialization never replaces a database")
                # Exclusive creation prevents replacing an existing authority.
                fd = os.open(self.database_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
                self.artifacts.initialize()
                connection = sqlite3.connect(self.database_path, isolation_level=None)
                try:
                    connection.execute("PRAGMA journal_mode=WAL")
                    connection.execute("PRAGMA synchronous=FULL")
                    connection.execute("PRAGMA foreign_keys=ON")
                    connection.executescript("BEGIN IMMEDIATE;" + SCHEMA)
                    for key, value in {"schema_version": SCHEMA_VERSION, "storage_schema_digest": STORAGE_SCHEMA_DIGEST, "paused": False,
                                       "budget_nano_usd": budget_nano_usd, "authority": None}.items():
                        connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))
                    head = self._event(connection, "runtime.initialized", {"budget_nano_usd": budget_nano_usd,
                                                                          "limits": LIMITS, "schema_version": SCHEMA_VERSION,
                                                                          "storage_schema_digest": STORAGE_SCHEMA_DIGEST})
                    connection.commit()
                finally:
                    connection.close()
                ArtifactStore._sync_directory(self.root)
                return {"schema_version": SCHEMA_VERSION, "head": head, "initialized": True}
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _mutate(self, kind: str, payload: dict, action: Callable, *, expected_head=None, command_id=None):
        from . import fixed_role_target_fence_v1 as fence
        request_hash = hashlib.sha256(canonical_json({"kind": kind, "payload": payload})).hexdigest()
        if command_id is not None and (not isinstance(command_id, str) or not command_id.strip()):
            raise ContractError("Command ID must be nonempty")
        with self._lock(write=True), SourcePhase() as sources:
            connection = self._connect(write=True)
            try:
                connection.execute("BEGIN IMMEDIATE")
                self._validate_schema(connection)
                # Fixed optional admission guard covers custom writer actions
                # as well as generic submit/claim. Authenticate before replay;
                # no kind string or wrapper can exempt actual liability deltas.
                from . import control_allocation_v3 as allocation
                allocation_state = allocation.before(self, connection, kind=kind,
                    payload=payload, command_id=command_id)
                # The finite-stage root is mutually exclusive with the older
                # prepared-control allocation. Authenticate before replay; the
                # fixed finalizer binds only actual publications before commit.
                from . import finite_stage_start_v3 as stage_hooks
                stage_state = stage_hooks.before(self, connection, kind=kind,
                    payload=payload, command_id=command_id)
                # Fresh fixed-role custody shares this writer and covers replay
                # and arbitrary custom actions. No policy means no new grant.
                from . import fixed_role_effect_ownership_v1 as ownership
                ownership_state = ownership.before(self, connection, kind=kind,
                    payload=payload, command_id=command_id)
                # One common durable target exclusion, authenticated before
                # replay. No installed policy means no new grant or adoption.
                fence_state = fence.before(self, connection, kind=kind,
                    payload=payload, command_id=command_id)
                if command_id:
                    # The owner-service pending/complete journal and original
                    # command receipts share one identity namespace. Its intake
                    # already excludes commands in this table; enforce the
                    # inverse here, in the same writer, for every original
                    # operation (including generated internal command IDs).
                    # Never repair a historical collision as a side effect.
                    if self._meta(connection, "onesesh.command_service.command.v1:" + digest(command_id)) is not None:
                        raise ContractError("Command ID already belongs to the owner lab journal")
                    existing = connection.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone()
                    if existing:
                        if existing["request_hash"] != request_hash:
                            raise Conflict("Command ID was already used for a different request")
                        connection.rollback()
                        response = json.loads(existing["response"])
                        if kind == "attempt.claimed":
                            # Replaying a claim receipt is not a second send grant.
                            response["dispatch_authorized"] = False
                            response["command_replayed"] = True
                        sources.finish()
                        return response
                if expected_head is not None and expected_head != self._head(connection):
                    raise Conflict("Expected event head is stale")
                result = action(connection)
                allocation.after(self, connection, allocation_state)
                stage_hooks.after(self, connection, stage_state)
                ownership.after(self, connection, ownership_state)
                fence.after(self, connection, fence_state)
                head = self._event(connection, kind, {**payload, "result": result})
                result = {**result, "head": head}
                if command_id:
                    connection.execute("INSERT INTO commands VALUES(?,?,?)",
                                       (command_id, request_hash, canonical_json(result).decode()))
                stage_hooks.finalize(self, connection, stage_state, result=result)
                ownership.finalize(self, connection, ownership_state, result=result)
                fence.finalize(self, connection, fence_state, result=result)
                sources.finish()
                connection.commit()
                return result
            except BaseException:
                connection.rollback()
                raise
            finally:
                try:
                    connection.close()
                finally:
                    # Local denial context only: durable holds and uncertain
                    # obligations survive replay, failures and reconstruction.
                    fence.writer_finished(self, connection)

    def install_authority(self, authority: Mapping[str, Any], *, expected_head=None, command_id=None):
        authority = _plain(authority)
        if (not isinstance(authority, dict)
                or not isinstance(authority.get("source"), str) or not authority["source"].strip()
                or not isinstance(authority.get("ref"), str) or not authority["ref"].strip()
                or authority.get("released") is not True):
            raise ContractError("Authority requires source, ref and an explicit released=true decision")
        _money(authority.get("budget_nano_usd"), "released budget")
        def action(connection):
            if self._meta(connection, "authority") is not None:
                raise Conflict("An authority is already installed")
            if authority["budget_nano_usd"] > self._meta(connection, "budget_nano_usd"):
                raise BudgetExceeded("Released amount exceeds the installed budget ceiling")
            connection.execute("UPDATE meta SET value=? WHERE key='authority'", (canonical_json(authority).decode(),))
            return {"authority": authority}
        return self._mutate("authority.installed", {"authority": authority}, action,
                            expected_head=expected_head, command_id=command_id)

    def _budget(self, connection):
        authority = self._meta(connection, "authority")
        ledger = self._ledger(connection)
        runs = connection.execute("SELECT id,reservation_nano_usd,settled_spend_nano_usd FROM executions").fetchall()
        nominal = sum(run["reservation_nano_usd"] for run in runs)
        spent = sum(run["settled_spend_nano_usd"] or 0 for run in runs)
        reserved = sum(ledger[run["id"]]["effective_hold"] for run in runs)
        ceiling = self._meta(connection, "budget_nano_usd")
        released = authority["budget_nano_usd"] if authority else 0
        return {"ceiling_nano_usd": ceiling, "released_nano_usd": released,
                "reserved_nano_usd": reserved, "spent_nano_usd": spent,
                "nominal_reservation_nano_usd": nominal, "unreserved_liability_nano_usd": reserved - nominal,
                "available_nano_usd": min(ceiling, released) - reserved - spent}

    @staticmethod
    def _known_costs(connection):
        # Each receipt reports the cumulative cost of its attempt. A late cost
        # correction cannot decrease known liability; distinct attempts add.
        # Sum in Python so truthful overruns cannot cause SQLite SUM overflow.
        costs = {}
        for row in connection.execute("SELECT a.execution_id,MAX(o.actual_cost_nano_usd) AS cost FROM outcomes o JOIN attempts a ON a.id=o.attempt_id GROUP BY a.id"):
            costs[row["execution_id"]] = costs.get(row["execution_id"], 0) + (row["cost"] or 0)
        return costs

    @staticmethod
    def _ledger(connection):
        costs = {row["attempt_id"]: row["cost"] or 0 for row in connection.execute("SELECT attempt_id,MAX(actual_cost_nano_usd) AS cost FROM outcomes GROUP BY attempt_id")}
        totals = {}
        for attempt in connection.execute("SELECT id,execution_id,reservation_nano_usd,settled FROM attempts"):
            total = totals.setdefault(attempt["execution_id"], {"known_cost": 0, "settled_known": 0, "unsettled": 0})
            cost = costs.get(attempt["id"], 0)
            total["known_cost"] += cost
            if attempt["settled"]:
                total["settled_known"] += cost
            else:
                total["unsettled"] += max(attempt["reservation_nano_usd"], cost)
        for run in connection.execute("SELECT id,reservation_nano_usd,settled_spend_nano_usd FROM executions"):
            total = totals[run["id"]]
            total["effective_hold"] = max(run["reservation_nano_usd"], total["unsettled"] + max(0, total["settled_known"] - (run["settled_spend_nano_usd"] or 0)))
        return totals

    @staticmethod
    def _row(connection, table, identifier):
        if table not in {"executions", "attempts", "questions", "branches", "records", "models"}:
            raise ContractError("Invalid coordinator entity")
        row = connection.execute(f"SELECT * FROM {table} WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ContractError(f"Unknown {table.rstrip('s')} ID")
        return dict(row)

    def submit(self, spec: Any, *, resource="cpu", reservation_nano_usd=0, replication=False,
               investigator_id=None, tool_call_id=None, expected_head=None, command_id=None):
        spec = _plain(spec)
        if not isinstance(spec, dict):
            raise ContractError("Specification must be an object")
        if {"tool_call_id", "command_id", "request_id"} & spec.keys():
            raise ContractError("Transport identities belong outside the scientific specification")
        if resource not in LIMITS or type(replication) is not bool:
            raise ContractError("Invalid execution resource or replication flag")
        _money(reservation_nano_usd, "reservation")
        spec_id = specification_id(spec)
        payload = dict(spec=spec, resource=resource, reservation_nano_usd=reservation_nano_usd,
                       replication=replication, investigator_id=investigator_id, tool_call_id=tool_call_id)
        def action(connection):
            from .deployment_capacity_v1 import guard_generic
            guard_generic(self, connection, spec=spec, resource=resource)
            previous = connection.execute("SELECT * FROM executions WHERE spec_id=? ORDER BY created_at LIMIT 1", (spec_id,)).fetchone()
            if previous and not replication:
                return {"execution_id": previous["id"], "spec_id": spec_id,
                        "status": previous["status"], "deduplicated": True}
            if self._meta(connection, "authority") is None:
                raise ContractError("Install released authority before submitting work")
            if self._budget(connection)["available_nano_usd"] < reservation_nano_usd:
                raise BudgetExceeded("Reservation exceeds remaining released authority")
            if investigator_id is not None:
                pending = connection.execute("SELECT id FROM executions WHERE investigator_id=? AND status IN ('queued','dispatching','running','uncertain')", (investigator_id,)).fetchone()
                if pending:
                    raise Conflict("Investigator already owns a pending tool batch")
            execution_id, attempt_id = _id("exec"), _id("attempt")
            now = time.time()
            connection.execute("INSERT OR IGNORE INTO specifications VALUES(?,?)", (spec_id, canonical_json(spec).decode()))
            connection.execute("INSERT INTO executions(id,spec_id,resource,status,reservation_nano_usd,original_reservation_nano_usd,investigator_id,replication_of,created_at) VALUES(?,?,?,'queued',?,?,?,?,?)",
                               (execution_id, spec_id, resource, reservation_nano_usd, reservation_nano_usd,
                                investigator_id, previous["id"] if previous else None, now))
            connection.execute("INSERT INTO attempts(id,execution_id,ordinal,status,created_at,reservation_nano_usd) VALUES(?,?,1,'queued',?,?)", (attempt_id, execution_id, now, reservation_nano_usd))
            return {"execution_id": execution_id, "attempt_id": attempt_id, "spec_id": spec_id,
                    "status": "queued", "deduplicated": False}
        return self._mutate("execution.submitted", payload, action, expected_head=expected_head, command_id=command_id)

    def claim(self, execution_id: str, worker_id: str, *, lease_seconds=60, expected_head=None, command_id=None):
        if not isinstance(worker_id, str) or not worker_id.strip() or type(lease_seconds) not in {int, float} or not 0 < lease_seconds <= 86400:
            raise ContractError("Claim requires a worker and a finite lease up to one day")
        def action(connection):
            if self._meta(connection, "paused"):
                raise Conflict("Coordinator is paused; no new dispatch claims are permitted")
            if self._meta(connection, "authority") is None:
                raise ContractError("Released authority is required")
            run = self._row(connection, "executions", execution_id)
            from .deployment_capacity_v1 import guard_generic
            claim_spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            guard_generic(self, connection, spec=claim_spec, resource=run["resource"])
            if run["status"] != "queued":
                raise Conflict("Execution has no unclaimed, explicitly authorized attempt")
            if self._budget(connection)["available_nano_usd"] < 0:
                raise BudgetExceeded("Unresolved obligations exceed released authority")
            count = connection.execute("SELECT COUNT(*) FROM attempts a JOIN executions e ON e.id=a.execution_id WHERE e.resource=? AND a.status IN ('dispatching','running','uncertain')", (run["resource"],)).fetchone()[0]
            if count >= LIMITS[run["resource"]]:
                raise CapacityExceeded("Resource concurrency limit reached, including uncertain work")
            attempt = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal DESC LIMIT 1", (execution_id,)).fetchone()
            if attempt["status"] != "queued":
                raise Conflict("Attempt has already been claimed")
            expiry = time.time() + lease_seconds
            connection.execute("UPDATE attempts SET status='dispatching',worker_id=?,lease_expires_at=? WHERE id=?", (worker_id, expiry, attempt["id"]))
            connection.execute("UPDATE executions SET status='dispatching' WHERE id=?", (execution_id,))
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            return {"execution_id": execution_id, "attempt_id": attempt["id"], "spec_id": run["spec_id"],
                    "status": "dispatching", "lease_expires_at": expiry, "spec": spec,
                    "dispatch_authorized": True, "command_replayed": False}
        return self._mutate("attempt.claimed", {"execution_id": execution_id, "worker_id": worker_id, "lease_seconds": lease_seconds},
                            action, expected_head=expected_head, command_id=command_id)

    def set_paused(self, paused: bool, *, expected_head=None, command_id=None):
        if type(paused) is not bool:
            raise ContractError("Pause must be a boolean")
        def action(connection):
            connection.execute("UPDATE meta SET value=? WHERE key='paused'", (canonical_json(paused).decode(),))
            return {"paused": paused}
        return self._mutate("runtime.pause_changed", {"paused": paused}, action, expected_head=expected_head, command_id=command_id)

    def register_artifact(self, data: bytes, *, purpose: str, media_type="application/octet-stream", expected_head=None, command_id=None):
        """Trusted coordinator ingestion only; never expose purpose choice to workers/UI.

        Purpose comes from the route that produced the bytes. The first registered
        role is immutable for a digest, including across subsequent executions.
        """
        if purpose not in PURPOSE_VISIBILITY or not isinstance(media_type, str) or not media_type:
            raise ContractError("Unknown artifact purpose or media type")
        sha256 = self.artifacts.put(data)
        ref = {"sha256": sha256, "size_bytes": len(data), "media_type": media_type,
               "visibility": PURPOSE_VISIBILITY[purpose], "schema_version": SCHEMA_VERSION}
        def action(connection):
            self.artifacts.verify(sha256)
            existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
            if existing and (existing["visibility"] != ref["visibility"] or existing["purpose"] != purpose):
                raise ArtifactAccessDenied("Artifact role is immutable; reclassification is prohibited")
            if existing and existing["media_type"] != media_type:
                raise Conflict("Artifact media type is immutable")
            connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)", (sha256, len(data), media_type, ref["visibility"], purpose))
            return {"artifact": ref}
        return self._mutate("artifact.registered", {"artifact": ref, "purpose": purpose}, action,
                            expected_head=expected_head, command_id=command_id)

    def _artifact_refs(self, connection, refs, *, visible=False, model=False):
        result = []
        for ref in refs:
            ref = _plain(ref)
            sha256 = ref if isinstance(ref, str) else ref["sha256"]
            row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
            if row is None:
                raise ContractError("Artifact reference is not coordinator-registered")
            if visible and row["visibility"] not in {"evidence", "development"}:
                raise ArtifactAccessDenied("Restricted artifact cannot be investigator evidence")
            if model and row["visibility"] != "model":
                raise ArtifactAccessDenied("Model state requires the model artifact role")
            verified = self.artifacts.verify(sha256)
            if verified["size_bytes"] != row["size_bytes"]:
                raise ContractError("Artifact size mismatch")
            if isinstance(ref, dict) and any(ref.get(key, row[key]) != row[key] for key in ("size_bytes", "visibility", "media_type")):
                raise ArtifactAccessDenied("Supplied artifact metadata does not match coordinator classification")
            result.append(sha256)
        return result

    def evidence_info(self, sha256: str):
        with self._read() as connection:
            self._artifact_refs(connection, [sha256], visible=True)
            result = dict(connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone())
            return {**result, "head": self._head(connection)}

    def evidence(self, sha256: str) -> bytes:
        self.evidence_info(sha256)
        return self.artifacts.read(sha256)

    def record_outcome(self, attempt_id: str, status: str, *, receipt=None, artifacts=(), actual_cost_nano_usd=None, expected_head=None, command_id=None):
        return self._outcome("attempt.outcome_recorded", attempt_id, status, receipt=receipt, artifacts=artifacts,
                             actual_cost_nano_usd=actual_cost_nano_usd, expected_head=expected_head, command_id=command_id)

    def reconcile(self, attempt_id: str, *, status="uncertain", receipt=None, artifacts=(), actual_cost_nano_usd=None, expected_head=None, command_id=None):
        return self._outcome("attempt.reconciled", attempt_id, status, receipt=receipt, artifacts=artifacts,
                             actual_cost_nano_usd=actual_cost_nano_usd, expected_head=expected_head, command_id=command_id)

    def _outcome(self, kind, attempt_id, status, *, receipt, artifacts, actual_cost_nano_usd, expected_head, command_id):
        if status not in ACTIVE | TERMINAL or status == "dispatching":
            raise ContractError("Unknown outcome status")
        if actual_cost_nano_usd is not None:
            _money(actual_cost_nano_usd, "actual cost")
        receipt = _plain(receipt or {})
        artifacts = _plain(list(artifacts))
        payload = dict(attempt_id=attempt_id, status=status, receipt=receipt, artifacts=artifacts, actual_cost_nano_usd=actual_cost_nano_usd)
        fingerprint = hashlib.sha256(canonical_json(payload)).hexdigest()
        def action(connection):
            attempt = self._row(connection, "attempts", attempt_id)
            run = self._row(connection, "executions", attempt["execution_id"])
            existing = connection.execute("SELECT * FROM outcomes WHERE attempt_id=? AND fingerprint=?", (attempt_id, fingerprint)).fetchone()
            if existing:
                return {"execution_id": run["id"], "outcome_id": existing["id"], "accepted": bool(existing["accepted"]),
                        "anomaly": bool(existing["anomaly"]), "duplicate": True, "status": run["status"]}
            if attempt["status"] == "queued" and status != "cancelled_unsent":
                raise Conflict("An unclaimed attempt cannot have an execution outcome")
            if status == "cancelled_unsent" and attempt["status"] != "queued":
                raise Conflict("A committed dispatch cannot be assumed unsent")
            digests = self._artifact_refs(connection, artifacts)
            # A later billing receipt for exactly the same terminal receipt and
            # bytes enriches the known cost, without publishing a second result.
            enrichment = attempt["status"] in TERMINAL and attempt["status"] == status and connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=? AND status=? AND receipt=? AND artifacts=? AND anomaly=0", (attempt_id, status, canonical_json(receipt).decode(), canonical_json(digests).decode())).fetchone() is not None
            anomaly = (attempt["status"] in TERMINAL or run["accepted_result_id"] is not None) and not enrichment
            accepted = status == "completed" and not anomaly and not enrichment
            outcome_id = _id("outcome")
            connection.execute("INSERT INTO outcomes VALUES(?,?,?,?,?,?,?,?,?,?)", (outcome_id, attempt_id, status,
                               canonical_json(receipt).decode(), canonical_json(digests).decode(), fingerprint,
                               int(accepted), int(anomaly), actual_cost_nano_usd, time.time()))
            if anomaly:
                # Conflicting late facts remain visible and restore an obligation
                # even if an earlier terminal receipt had already been settled.
                connection.execute("UPDATE executions SET needs_reconciliation=1,reservation_nano_usd=MAX(reservation_nano_usd,original_reservation_nano_usd) WHERE id=?", (run["id"],))
            elif not enrichment:
                connection.execute("UPDATE attempts SET status=? WHERE id=?", (status, attempt_id))
                connection.execute("UPDATE executions SET status=?,accepted_result_id=COALESCE(?,accepted_result_id) WHERE id=?", (status, outcome_id if accepted else None, run["id"]))
            return {"execution_id": run["id"], "outcome_id": outcome_id, "accepted": accepted,
                    "anomaly": anomaly, "duplicate": False, "enrichment": enrichment,
                    "status": run["status"] if anomaly or enrichment else status}
        return self._mutate(kind, payload, action, expected_head=expected_head, command_id=command_id)

    def authorize_recovery(self, execution_id: str, *, reason: str, additional_reservation_nano_usd=0, expected_head=None, command_id=None):
        if not isinstance(reason, str) or not reason.strip():
            raise ContractError("Recovery requires an explicit reason")
        _money(additional_reservation_nano_usd, "additional reservation")
        def action(connection):
            run = self._row(connection, "executions", execution_id)
            if run["status"] not in {"failed", "refused", "cancelled_unsent"} or run["needs_reconciliation"]:
                raise Conflict("Recovery requires a known nonambiguous terminal failure or refusal")
            if connection.execute("SELECT 1 FROM attempts WHERE execution_id=? AND status IN ('queued','dispatching','running','uncertain')", (execution_id,)).fetchone():
                raise Conflict("An unresolved attempt prohibits recovery")
            # Settled spend remains cumulative. A new attempt requires a fresh
            # reservation at least as large as this execution's original bound.
            extra = max(additional_reservation_nano_usd, run["original_reservation_nano_usd"])
            if self._budget(connection)["available_nano_usd"] < extra:
                raise BudgetExceeded("Recovery exceeds released authority")
            attempt_id = _id("attempt")
            ordinal = connection.execute("SELECT MAX(ordinal)+1 FROM attempts WHERE execution_id=?", (execution_id,)).fetchone()[0]
            effective = self._ledger(connection)[execution_id]["effective_hold"]
            connection.execute("INSERT INTO attempts(id,execution_id,ordinal,status,created_at,reservation_nano_usd) VALUES(?,?,?,'queued',?,?)", (attempt_id, execution_id, ordinal, time.time(), extra))
            # Preserve already known overruns while adding a fresh attempt bound.
            new_reservation = _money(effective + extra, "recovery obligation")
            connection.execute("UPDATE executions SET status='queued',reservation_nano_usd=? WHERE id=?", (new_reservation, execution_id))
            return {"execution_id": execution_id, "attempt_id": attempt_id, "status": "queued", "added_reservation_nano_usd": extra}
        return self._mutate("recovery.authorized", {"execution_id": execution_id, "reason": reason,
                            "additional_reservation_nano_usd": additional_reservation_nano_usd}, action,
                            expected_head=expected_head, command_id=command_id)

    def settle(self, execution_id: str, actual_cost_nano_usd: int, *, expected_head=None, command_id=None):
        _money(actual_cost_nano_usd, "actual cost")
        def action(connection):
            run = self._row(connection, "executions", execution_id)
            if run["status"] not in TERMINAL or run["needs_reconciliation"]:
                raise Conflict("Only nonambiguous terminal work can release its reservation")
            if connection.execute("SELECT 1 FROM attempts WHERE execution_id=? AND status IN ('queued','dispatching','running','uncertain')", (execution_id,)).fetchone():
                raise Conflict("An unresolved attempt retains its reservation")
            prior = run["settled_spend_nano_usd"] or 0
            known = self._known_costs(connection).get(execution_id, 0)
            if actual_cost_nano_usd < known:
                raise BudgetExceeded("Settlement cannot discard already recorded cost")
            effective = self._ledger(connection)[execution_id]["effective_hold"]
            if actual_cost_nano_usd < prior or actual_cost_nano_usd - prior > effective:
                raise BudgetExceeded("Cumulative settlement exceeds the held reservation or reverses known spend")
            connection.execute("UPDATE executions SET reservation_nano_usd=0,settled_spend_nano_usd=? WHERE id=?", (actual_cost_nano_usd, execution_id))
            connection.execute("UPDATE attempts SET settled=1 WHERE execution_id=?", (execution_id,))
            return {"execution_id": execution_id, "settled_spend_nano_usd": actual_cost_nano_usd}
        return self._mutate("execution.settled", {"execution_id": execution_id, "actual_cost_nano_usd": actual_cost_nano_usd}, action,
                            expected_head=expected_head, command_id=command_id)

    def create_question(self, text: str, *, expected_head=None, command_id=None):
        if not isinstance(text, str) or not text.strip():
            raise ContractError("Question text is required")
        def action(connection):
            question_id = _id("question")
            connection.execute("INSERT INTO questions VALUES(?,?,?)", (question_id, text, time.time()))
            return {"question_id": question_id}
        return self._mutate("question.created", {"text": text}, action, expected_head=expected_head, command_id=command_id)

    def create_branch(self, question_id: str, title: str, *, parent_branch_id=None, provider=None, expected_head=None, command_id=None):
        if not isinstance(title, str) or not title.strip():
            raise ContractError("Branch title is required")
        def action(connection):
            self._row(connection, "questions", question_id)
            if parent_branch_id:
                parent = self._row(connection, "branches", parent_branch_id)
                if parent["question_id"] != question_id:
                    raise Conflict("A branch fork must remain within its question")
                for row in connection.execute("SELECT e.status,e.needs_reconciliation,s.body FROM executions e JOIN specifications s ON s.id=e.spec_id"):
                    if json.loads(row["body"]).get("branch_id") == parent_branch_id and (row["status"] not in TERMINAL or row["needs_reconciliation"]):
                        raise Conflict("A branch with unresolved work cannot be forked")
            branch_id = _id("branch")
            connection.execute("INSERT INTO branches VALUES(?,?,?,?,?,?)", (branch_id, question_id, parent_branch_id, title, provider, time.time()))
            if parent_branch_id:
                connection.execute("INSERT INTO branch_evidence SELECT ?,sha256 FROM branch_evidence WHERE branch_id=?", (branch_id, parent_branch_id))
                connection.execute("INSERT INTO branch_records SELECT ?,record_id FROM branch_records WHERE branch_id=?", (branch_id, parent_branch_id))
            return {"branch_id": branch_id, "question_id": question_id, "parent_branch_id": parent_branch_id}
        return self._mutate("branch.created", dict(question_id=question_id, title=title, parent_branch_id=parent_branch_id, provider=provider),
                            action, expected_head=expected_head, command_id=command_id)

    def fork_branch(self, parent_branch_id: str, title: str, *, provider=None, expected_head=None, command_id=None):
        with self._read() as connection:
            parent = self._row(connection, "branches", parent_branch_id)
        return self.create_branch(parent["question_id"], title, parent_branch_id=parent_branch_id, provider=provider,
                                  expected_head=expected_head, command_id=command_id)

    def publish_record(self, record: ScientificRecord | Mapping, *, expected_head=None, command_id=None):
        body = _plain(record)
        validated = ScientificRecord(**{**body, "evidence": tuple(ArtifactRef(**r) for r in body.get("evidence", [])),
                                        "dependencies": tuple(body.get("dependencies", []))})
        body = _plain(validated)
        def action(connection):
            self._row(connection, "branches", body["branch_id"])
            self._artifact_refs(connection, body["evidence"], visible=True)
            for dependency in body["dependencies"]:
                self._row(connection, "records", dependency)
            if body["revises"]:
                previous = self._row(connection, "records", body["revises"])
                if previous["branch_id"] != body["branch_id"]:
                    raise Conflict("Revision must name a record in the same branch")
            record_id = _id("record")
            connection.execute("INSERT INTO records(id,branch_id,body,created_at) VALUES(?,?,?,?)", (record_id, body["branch_id"], canonical_json(body).decode(), time.time()))
            connection.execute("INSERT INTO branch_records VALUES(?,?)", (body["branch_id"], record_id))
            for ref in body["evidence"]:
                connection.execute("INSERT OR IGNORE INTO branch_evidence VALUES(?,?)", (body["branch_id"], ref["sha256"]))
            affected = set()
            if body["revises"]:
                frontier = {body["revises"]}
                existing = connection.execute("SELECT id,body FROM records WHERE id!=?", (record_id,)).fetchall()
                while frontier:
                    next_frontier = set()
                    for row in existing:
                        if row["id"] not in affected and frontier.intersection(json.loads(row["body"])["dependencies"]):
                            affected.add(row["id"])
                            next_frontier.add(row["id"])
                    frontier = next_frontier
                for identifier in affected:
                    connection.execute("UPDATE records SET needs_reassessment=1 WHERE id=?", (identifier,))
            return {"record_id": record_id, "reassessment_ids": sorted(affected)}
        return self._mutate("record.published", {"record": body}, action, expected_head=expected_head, command_id=command_id)

    def publish_model(self, model: ModelArtifact | Mapping, *, expected_head=None, command_id=None):
        body = _plain(model)
        validated = ModelArtifact(**{**body, "payload": ArtifactRef(**body["payload"]) if body.get("payload") else None,
                                     "verified_load_receipt": ArtifactRef(**body["verified_load_receipt"]) if body.get("verified_load_receipt") else None})
        body = _plain(validated)
        def action(connection):
            if body["payload"]:
                self._artifact_refs(connection, [body["payload"]], model=True)
            if body["verified_load_receipt"]:
                self._artifact_refs(connection, [body["verified_load_receipt"]], visible=True)
                receipt_ref = body["verified_load_receipt"]
                metadata = connection.execute("SELECT purpose,media_type FROM artifacts WHERE sha256=?", (receipt_ref["sha256"],)).fetchone()
                if metadata["purpose"] != "load_receipt" or metadata["media_type"] != "application/json":
                    raise ContractError("Verified model loading requires a coordinator load receipt")
                try:
                    receipt = json.loads(self.artifacts.read(receipt_ref["sha256"]))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise ContractError("Load receipt must be valid JSON") from exc
                expected = {"schema_version": SCHEMA_VERSION, "verified": True,
                            "backend": body["backend"], "tensor_digest": body["tensor_digest"],
                            "runtime_digest": body["runtime_digest"],
                            "payload_sha256": body["payload"]["sha256"] if body["payload"] else None}
                if body["backend_reference"] is not None:
                    expected["backend_reference_digest"] = hashlib.sha256(canonical_json(body["backend_reference"])).hexdigest()
                if (not isinstance(receipt, dict) or type(receipt.get("schema_version")) is not int
                        or receipt.get("verified") is not True
                        or any(receipt.get(key) != value for key, value in expected.items())):
                    raise ContractError("Load receipt does not bind this backend, runtime and model state")
            for parent in body["parents"]:
                self._row(connection, "models", parent)
            connection.execute("INSERT OR IGNORE INTO models VALUES(?,?,?)", (validated.id, canonical_json(body).decode(), time.time()))
            return {"model_id": validated.id}
        return self._mutate("model.published", {"model": body}, action, expected_head=expected_head, command_id=command_id)

    def snapshot(self) -> dict:
        with self._read() as connection:
            runs = [dict(row) for row in connection.execute("SELECT * FROM executions ORDER BY created_at,id")]
            ledger = self._ledger(connection)
            for run in runs:
                run["known_cost_nano_usd"] = ledger[run["id"]]["known_cost"]
                run["nominal_reservation_nano_usd"] = run["reservation_nano_usd"]
                run["reservation_nano_usd"] = ledger[run["id"]]["effective_hold"]
                run["spec"] = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
                for key in ("branch_id", "question_id", "model_id"):
                    run[key] = run["spec"].get(key)
                run["attempts"] = [dict(row) for row in connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (run["id"],))]
                run["outcomes"] = []
                for row in connection.execute("SELECT o.* FROM outcomes o JOIN attempts a ON a.id=o.attempt_id WHERE a.execution_id=? ORDER BY o.created_at,o.id", (run["id"],)):
                    value = dict(row)
                    value["receipt"] = json.loads(value["receipt"])
                    value["artifacts"] = json.loads(value["artifacts"])
                    value["visible_artifacts"] = [sha for sha in value["artifacts"] if connection.execute("SELECT 1 FROM artifacts WHERE sha256=? AND visibility IN ('evidence','development')", (sha,)).fetchone()]
                    value["accepted"] = bool(value["accepted"])
                    value["anomaly"] = bool(value["anomaly"])
                    run["outcomes"].append(value)
            records = [{"id": row["id"], **json.loads(row["body"]), "needs_reassessment": bool(row["needs_reassessment"]), "created_at": row["created_at"]}
                       for row in connection.execute("SELECT * FROM records ORDER BY created_at,id")]
            models = [{"id": row["id"], **json.loads(row["body"]), "created_at": row["created_at"]}
                      for row in connection.execute("SELECT * FROM models ORDER BY created_at,id")]
            for model in models:
                model["load_status"] = "verified" if model.get("verified_load_receipt") else "unverified"
            branches = [dict(row) for row in connection.execute("SELECT * FROM branches ORDER BY created_at,id")]
            for branch in branches:
                branch["visible_evidence"] = [row[0] for row in connection.execute("SELECT sha256 FROM branch_evidence WHERE branch_id=? ORDER BY sha256", (branch["id"],))]
                branch["record_ids"] = [row[0] for row in connection.execute("SELECT record_id FROM branch_records WHERE branch_id=? ORDER BY record_id", (branch["id"],))]
            return {"schema_version": SCHEMA_VERSION, "head": self._head(connection), "paused": self._meta(connection, "paused"),
                    "budget": self._budget(connection), "authority": self._meta(connection, "authority"), "runs": runs,
                    "questions": [dict(row) for row in connection.execute("SELECT * FROM questions ORDER BY created_at,id")],
                    "branches": branches,
                    "models": models, "records": records}

    def verify_events(self) -> dict:
        with self._read() as connection:
            previous, count = ZERO_HEAD, 0
            for row in connection.execute("SELECT * FROM events ORDER BY seq"):
                count += 1
                event = {"seq": row["seq"], "id": row["id"], "kind": row["kind"], "payload": json.loads(row["payload"]),
                         "previous_hash": row["previous_hash"], "created_at": row["created_at"]}
                calculated = hashlib.sha256(canonical_json(event)).hexdigest()
                if row["seq"] != count or row["previous_hash"] != previous or row["hash"] != calculated:
                    raise ContractError("Event hash chain verification failed")
                previous = calculated
            return {"valid": True, "event_count": count, "head": previous}

    def recover_storage(self, *, expected_head=None, command_id=None):
        """Explicitly open WAL recovery and record that action; never retry work."""
        return self._mutate("storage.recovered", {}, lambda connection: {"recovered": True},
                            expected_head=expected_head, command_id=command_id)
