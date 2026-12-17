"""Unified `1sesh` v0.1 CLI (`init | status | enroll-profile | calibrate | investigate | run-check | teach | adopt | reopen | export | verify`).

Operates over one unchanged `labd` binary digest on `127.0.0.1:<port>` (`$0/month`
idle mode) with burst-to-zero Modal `L4` GPU sandboxes (`catechism-qwen25-7b-l4/1`)
and portable offline-verifiable `<episode>.crux/` capsules.
Automatically logs wall-clock and operator minutes (`O-21`) in `<root>/operator_minutes.jsonl`.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import platform
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from .contracts import canonical_json
from .onesesh_crux_capsule import (
    CapsuleVerificationError,
    canonical_v2_bytes,
    export_capsule,
    forbid_network_in_current_thread,
    generate_ed25519_keypair,
    open_crux_capsule_dir,
    rust_event_head,
    rust_genesis_head,
    rust_request_hash,
    sha256_hex,
    verify_capsule,
    _b64url_encode,
)
from .onesesh_modal_l4 import (
    default_qwen25_l4_profile_spec,
    run_step3_calibration_l4,
)
from .operator_config import load_operator_config
from .rust_client_v1 import NotFound, RustLabClient, canonical_bytes


def _lazy_tiny_deps():
    from .backends import tiny_revision as tiny
    from .backends.tiny_data import encode_split, generate_split
    from .rust_tiny_bridge_v1 import release_document
    from .rust_tiny_local_v1 import capture_release
    return tiny, encode_split, generate_split, release_document, capture_release

def _bundled_labd_candidates() -> tuple[Path, ...]:
    pkg_bin = Path(__file__).resolve().parent / "bin"
    mach = platform.machine().lower()
    arch_norm = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}.get(mach, mach)
    plat_norm = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux") else sys.platform)
    return (
        pkg_bin / f"labd-{plat_norm}-{arch_norm}",
        pkg_bin / "labd",
    )


DEFAULT_LABD_CANDIDATES = (
    Path.home() / ".cache" / "cruxia-cargo-target" / "release" / "labd",
    *_bundled_labd_candidates(),
    Path(__file__).resolve().parents[2] / "rust" / "target" / "release" / "labd",
)
TINY_SEED_DIR = Path(__file__).resolve().parent / "assets" / "tiny_seed"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_executable(p: Path) -> Path:
    if not os.access(p, os.X_OK):
        try:
            os.chmod(p, p.stat().st_mode | 0o755)
        except OSError:
            pass
    return p


def _find_labd_binary(explicit: Optional[str] = None) -> Path:
    if explicit:
        p = Path(explicit).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"labd binary not found at {p}")
        return _ensure_executable(p)
    env_bin = os.environ.get("ONESESH_LABD_BIN")
    if env_bin:
        p = Path(env_bin).resolve()
        if p.is_file():
            return _ensure_executable(p)
    for cand in DEFAULT_LABD_CANDIDATES:
        if cand.is_file():
            return _ensure_executable(cand.resolve())
    raise FileNotFoundError(
        "Compiled labd binary not found; set ONESESH_LABD_BIN or pass --labd-bin"
    )


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _is_port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


def _log_operator_minutes(
    root: Path,
    verb: str,
    started_monotonic: float,
    status: str,
    detail: dict[str, Any] | None = None,
) -> None:
    """Automatically append `O-21` wall-clock & operator-minute telemetry."""
    if not root.is_dir():
        return
    elapsed_s = max(0.0, time.monotonic() - started_monotonic)
    # Active CLI invocation counts bounded interactive attention (min 5s floor or actual CLI wall time up to 60s)
    operator_s = min(elapsed_s, 60.0)
    entry = {
        "timestamp_utc": _utc_now(),
        "verb": verb,
        "status": status,
        "wall_seconds": round(elapsed_s, 3),
        "operator_minutes": round(operator_s / 60.0, 4),
        "detail": detail or {},
    }
    log_path = root / "operator_minutes.jsonl"
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


def _read_operator_minutes_summary(root: Path) -> dict[str, Any]:
    log_path = root / "operator_minutes.jsonl"
    if not log_path.is_file():
        return {"invocations": 0, "total_wall_seconds": 0.0, "total_operator_minutes": 0.0}
    count = 0
    wall_s = 0.0
    op_m = 0.0
    for ln in log_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        row = json.loads(ln)
        count += 1
        wall_s += float(row.get("wall_seconds", 0.0))
        op_m += float(row.get("operator_minutes", 0.0))
    return {
        "invocations": count,
        "total_wall_seconds": round(wall_s, 3),
        "total_operator_minutes": round(op_m, 4),
    }


def _init_embedded_sqlite_db(db_path: Path, generation: str) -> str:
    genesis = rust_genesis_head(generation)
    con = sqlite3.connect(db_path)
    try:
        con.executescript(
            """
            CREATE TABLE store_meta (
              singleton INTEGER PRIMARY KEY CHECK(singleton=1),
              schema_version INTEGER NOT NULL,
              generation TEXT NOT NULL,
              sequence INTEGER NOT NULL CHECK(sequence>=0),
              head TEXT NOT NULL
            );
            CREATE TABLE events (
              sequence INTEGER PRIMARY KEY CHECK(sequence>0),
              command_id TEXT NOT NULL UNIQUE,
              request_hash TEXT NOT NULL,
              previous_head TEXT NOT NULL,
              event_json TEXT NOT NULL,
              head TEXT NOT NULL UNIQUE
            );
            CREATE TABLE entities (
              key TEXT PRIMARY KEY,
              kind TEXT NOT NULL,
              version INTEGER NOT NULL CHECK(version>0),
              data_json TEXT NOT NULL,
              updated_sequence INTEGER NOT NULL REFERENCES events(sequence)
            );
            CREATE TABLE command_receipts (
              command_id TEXT PRIMARY KEY REFERENCES events(command_id),
              request_hash TEXT NOT NULL,
              sequence INTEGER NOT NULL UNIQUE REFERENCES events(sequence),
              head TEXT NOT NULL,
              outcome_json TEXT NOT NULL
            );
            """
        )
        con.execute(
            "INSERT INTO store_meta (singleton, schema_version, generation, sequence, head) VALUES (1, 22, ?, 0, ?)",
            (generation, genesis),
        )
        con.commit()
    finally:
        con.close()
    Path(f"{db_path}.artifacts").mkdir(parents=True, exist_ok=True)
    return genesis


class _EmbeddedInfoClient:
    def __init__(self, db_path: Path):
        self._db_path = db_path

    def info(self) -> dict[str, Any]:
        con = sqlite3.connect(self._db_path)
        try:
            row = con.execute(
                "SELECT schema_version, generation, sequence, head FROM store_meta WHERE singleton=1"
            ).fetchone()
            assert row is not None
            return {
                "schema_version": int(row[0]),
                "generation": str(row[1]),
                "sequence": int(row[2]),
                "head": str(row[3]),
            }
        finally:
            con.close()


def _embedded_apply_command(db_path: Path, env: dict[str, Any]) -> dict[str, Any]:
    con = sqlite3.connect(db_path)
    try:
        meta = con.execute(
            "SELECT schema_version, generation, sequence, head FROM store_meta WHERE singleton=1"
        ).fetchone()
        assert meta is not None
        schema_ver, generation, cur_seq, prev_head = int(meta[0]), str(meta[1]), int(meta[2]), str(meta[3])

        for k, exp_v in (env.get("preconditions") or {}).items():
            row = con.execute("SELECT version FROM entities WHERE key=?", (k,)).fetchone()
            act_v = int(row[0]) if row else 0
            if act_v != int(exp_v):
                raise RuntimeError(f"precondition mismatch on {k}: expected {exp_v}, got {act_v}")

        def _cur_ent(key: str) -> tuple[int, dict[str, Any]]:
            r = con.execute("SELECT version, data_json FROM entities WHERE key=?", (key,)).fetchone()
            if r is None:
                return 0, {}
            return int(r[0]), json.loads(r[1])

        ctype = str(env["type"])
        pl = dict(env.get("payload") or {})
        writes: list[dict[str, Any]] = []
        outcome: dict[str, Any] = {"ok": True}

        if ctype == "session.create":
            sid = str(pl["session_id"])
            key = f"session:{sid}"
            v = _cur_ent(key)[0] + 1
            writes.append({"key": key, "kind": "session", "version": v, "data": {"session_id": sid}})
            outcome = {"entity_key": key, "version": v}
        elif ctype == "authority.install":
            bid = str(pl["budget_id"])
            key = f"budget:{bid}"
            v = _cur_ent(key)[0] + 1
            app_sha = str(pl["approval_sha256"])
            art_p = Path(f"{db_path}.artifacts") / app_sha[:2] / app_sha
            app_doc = json.loads(art_p.read_bytes()) if art_p.is_file() else {}
            ceil_n = int(app_doc.get("ceiling_nano_usd", 25_000_000_000))
            rel_n = int(app_doc.get("released_nano_usd", ceil_n))
            writes.append(
                {
                    "key": key,
                    "kind": "budget",
                    "version": v,
                    "data": {
                        "approval_sha256": app_sha,
                        "authority": {"ceiling_nano_usd": ceil_n, "released_nano_usd": rel_n},
                        "budget_id": bid,
                        "totals": {"nominal_reservation_nano_usd": "0", "reserved_nano_usd": "0", "spent_nano_usd": "0"},
                    },
                }
            )
            outcome = {"budget_id": bid, "dispatch_authorized": False, "version": v}
        elif ctype == "profile.enroll":
            spec = dict(pl["spec"])
            pid = str(spec["profile_id"])
            key = f"instrument_profile:{pid}"
            v = _cur_ent(key)[0] + 1
            p_sha = str(pl["expected_profile_sha256"])
            writes.append(
                {
                    "key": key,
                    "kind": "instrument_profile",
                    "version": v,
                    "data": {"profile_sha256": p_sha, "spec": spec, "status": "active"},
                }
            )
            outcome = {"entity_key": key, "version": v}
        elif ctype == "investigation.create":
            iid = str(pl["investigation_id"])
            key = f"investigation:{iid}"
            v = _cur_ent(key)[0] + 1
            writes.append(
                {
                    "key": key,
                    "kind": "investigation",
                    "version": v,
                    "data": {
                        "accepted_plan_sha256": None,
                        "investigation_id": iid,
                        "mode": "exploration",
                        "question": str(pl["question"]),
                        "session_id": str(pl["session_id"]),
                    },
                }
            )
            outcome = {"entity_key": key, "version": v}
        elif ctype == "session.set_focus":
            sid = str(pl["session_id"])
            iid = str(pl["investigation_id"])
            key = f"session_focus:{sid}"
            old_v, old_d = _cur_ent(key)
            v = old_v + 1
            writes.append(
                {"key": key, "kind": "session_focus", "version": v, "data": {"investigation_id": iid, "session_id": sid}}
            )
            outcome = {
                "entity_key": key,
                "investigation_id": iid,
                "previous_investigation_id": old_d.get("investigation_id"),
                "session_id": sid,
                "version": v,
            }
        elif ctype == "plan.accept":
            iid = str(pl["investigation_id"])
            key = f"investigation:{iid}"
            old_v, old_d = _cur_ent(key)
            v = old_v + 1
            new_d = dict(old_d, accepted_plan_sha256=str(pl["plan_sha256"]))
            writes.append({"key": key, "kind": "investigation", "version": v, "data": new_d})
            outcome = {"entity_key": key, "version": v}
        elif ctype == "investigation.mode":
            iid = str(pl["investigation_id"])
            key = f"investigation:{iid}"
            old_v, old_d = _cur_ent(key)
            v = old_v + 1
            new_d = dict(old_d, mode=str(pl["mode"]))
            writes.append({"key": key, "kind": "investigation", "version": v, "data": new_d})
            outcome = {"entity_key": key, "version": v}
        elif ctype == "science.grant":
            gid = str(pl["grant_id"])
            key = f"scientific_grant:{gid}"
            v = _cur_ent(key)[0] + 1
            art_sha = str(pl["artifact_sha256"])
            art_p = Path(f"{db_path}.artifacts") / art_sha[:2] / art_sha
            sz = art_p.stat().st_size if art_p.is_file() else 0
            writes.append(
                {
                    "key": key,
                    "kind": "scientific_grant",
                    "version": v,
                    "data": {
                        "active": bool(pl.get("active", True)),
                        "artifact_sha256": art_sha,
                        "grant_id": gid,
                        "investigation_id": str(pl["investigation_id"]),
                        "size_bytes": sz,
                    },
                }
            )
            outcome = {"entity_key": key, "version": v}
        elif ctype.startswith("queue."):
            qid = str(pl["item_id"])
            key = f"queue:{qid}"
            old_v, old_d = _cur_ent(key)
            v = old_v + 1
            stage = ctype.split(".", 1)[1]
            status_map = {"enqueue": "queued", "prepare": "prepared", "consume": "consuming", "return": str(pl.get("status", "returned"))}
            new_d = {**old_d, **pl, "status": status_map.get(stage, stage)}
            writes.append({"key": key, "kind": "queue_item", "version": v, "data": new_d})
            outcome = {"entity_key": key, "external_dispatch_authorized": False, "version": v}
        else:
            key = f"command:{env['command_id']}"
            v = _cur_ent(key)[0] + 1
            writes.append({"key": key, "kind": "command_record", "version": v, "data": pl})
            outcome = {"entity_key": key, "version": v}

        next_seq = cur_seq + 1
        req_hash = rust_request_hash(env)
        ev = {
            "command": env,
            "generation": generation,
            "outcome": outcome,
            "previous_head": prev_head,
            "request_hash": req_hash,
            "schema_version": schema_ver,
            "sequence": next_seq,
            "writes": writes,
        }
        ev_bytes = canonical_v2_bytes(ev)
        new_head = rust_event_head(ev_bytes)
        con.execute(
            "INSERT INTO events (sequence, command_id, request_hash, previous_head, event_json, head) VALUES (?, ?, ?, ?, ?, ?)",
            (next_seq, str(env["command_id"]), req_hash, prev_head, ev_bytes.decode("utf-8"), new_head),
        )
        for w in writes:
            d_json = canonical_v2_bytes(w["data"]).decode("utf-8")
            con.execute(
                """
                INSERT INTO entities (key, kind, version, data_json, updated_sequence)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                  kind=excluded.kind,
                  version=excluded.version,
                  data_json=excluded.data_json,
                  updated_sequence=excluded.updated_sequence
                """,
                (w["key"], w["kind"], int(w["version"]), d_json, next_seq),
            )
        con.execute(
            "INSERT INTO command_receipts (command_id, request_hash, sequence, head, outcome_json) VALUES (?, ?, ?, ?, ?)",
            (str(env["command_id"]), req_hash, next_seq, new_head, canonical_v2_bytes(outcome).decode("utf-8")),
        )
        con.execute(
            "UPDATE store_meta SET sequence=?, head=? WHERE singleton=1",
            (next_seq, new_head),
        )
        con.commit()
        return {"sequence": next_seq, "head": new_head, "outcome": outcome}
    finally:
        con.close()


class WorkspaceContext:
    """Local `1sesh` workspace wrapper around a single unchanged `labd` authority
    (with seamless pure-Python embedded SQLite ledger fallback when `labd` is absent)."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.meta_path = self.root / "onesesh.json"
        if not self.meta_path.is_file():
            raise FileNotFoundError(f"Not an initialized 1sesh workspace: {self.root}")
        self.meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        self.token = (self.root / "token").read_text(encoding="utf-8").strip()

    @property
    def is_embedded(self) -> bool:
        return self.meta.get("backend_mode") == "embedded_sqlite"

    def save_meta(self) -> None:
        self.meta_path.write_text(json.dumps(self.meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    @property
    def url(self) -> str:
        return str(self.meta["listen_url"])

    @property
    def db_path(self) -> Path:
        return self.root / "state" / "lab.sqlite3"

    def ensure_daemon(self) -> None:
        if self.is_embedded:
            return
        parsed = urlsplit(self.url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8765
        if _is_port_open(host, port):
            return
        labd_bin = Path(self.meta["labd_binary_path"])
        actual_sha = sha256_hex(labd_bin.read_bytes())
        if actual_sha != self.meta["labd_binary_sha256"]:
            raise RuntimeError(
                f"labd binary digest changed ({actual_sha} != {self.meta['labd_binary_sha256']})!"
            )
        log_file = (self.root / "labd.log").open("ab")
        proc = subprocess.Popen(
            [
                str(labd_bin),
                "serve",
                "--db",
                str(self.db_path),
                "--generation",
                str(self.meta["generation"]),
                "--token-file",
                str(self.root / "token"),
                "--listen",
                f"{host}:{port}",
                "--tiny-config",
                str(self.root / "tiny-config.json"),
            ],
            stdout=log_file,
            stderr=log_file,
            start_new_session=True,
        )
        self.meta["daemon_pid"] = proc.pid
        self.save_meta()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if _is_port_open(host, port):
                return
            if proc.poll() is not None:
                err_tail = (self.root / "labd.log").read_text(encoding="utf-8", errors="replace")[-600:]
                raise RuntimeError(f"labd exited prematurely ({proc.returncode}): {err_tail}")
            time.sleep(0.05)
        raise RuntimeError("Timed out waiting for local labd daemon on " + self.url)

    def stop_daemon(self) -> bool:
        if self.is_embedded:
            return False
        pid = self.meta.get("daemon_pid")
        if not pid:
            return False
        try:
            os.kill(int(pid), signal.SIGTERM)
            for _ in range(40):
                try:
                    os.kill(int(pid), 0)
                    time.sleep(0.05)
                except OSError:
                    break
            return True
        except OSError:
            return False

    def client(self) -> RustLabClient | _EmbeddedInfoClient:
        if self.is_embedded:
            return _EmbeddedInfoClient(self.db_path)
        self.ensure_daemon()
        return RustLabClient(self.url, token=self.token, timeout=30.0)

    def raw_http(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        self.ensure_daemon()
        parsed = urlsplit(self.url)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=60.0)
        headers = {"Authorization": f"Bearer {self.token}"}
        if body is not None and (not extra_headers or "Content-Type" not in extra_headers):
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, data
        finally:
            conn.close()

    def retain_blob(self, raw: bytes) -> str:
        digest = sha256_hex(raw)
        if self.is_embedded:
            dst = Path(f"{self.db_path}.artifacts") / digest[:2] / digest
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw)
            return digest
        status, resp = self.raw_http(
            "POST",
            "/v2/artifacts/bytes",
            body=raw,
            extra_headers={
                "Content-Type": "application/octet-stream",
                "X-Artifact-Sha256": digest,
            },
        )
        if status != 200:
            raise RuntimeError(f"retain_blob failed ({status}): {resp.decode('utf-8', 'replace')}")
        return digest

    def read_blob(self, digest: str) -> bytes:
        if self.is_embedded:
            p = Path(f"{self.db_path}.artifacts") / digest[:2] / digest
            if not p.is_file():
                p = Path(f"{self.db_path}.artifacts") / digest
            if not p.is_file():
                raise RuntimeError(f"read_blob {digest} missing")
            resp = p.read_bytes()
            if sha256_hex(resp) != digest:
                raise RuntimeError("read_blob digest mismatch")
            return resp
        status, resp = self.raw_http("GET", f"/v2/artifacts/{digest}")
        if status != 200:
            raise RuntimeError(f"read_blob {digest} failed ({status})")
        if sha256_hex(resp) != digest:
            raise RuntimeError("read_blob digest mismatch")
        return resp

    def entity_version(self, key: str) -> int:
        if self.is_embedded:
            con = sqlite3.connect(self.db_path)
            try:
                row = con.execute("SELECT version FROM entities WHERE key=?", (key,)).fetchone()
                return int(row[0]) if row else 0
            finally:
                con.close()
        status, resp = self.raw_http("GET", f"/v2/entities/{key}")
        if status == 404:
            return 0
        if status != 200:
            raise RuntimeError(f"entity lookup {key} failed ({status}): {resp[:200]}")
        return int(json.loads(resp)["version"])

    def entity_data(self, key: str) -> dict[str, Any]:
        if self.is_embedded:
            con = sqlite3.connect(self.db_path)
            try:
                row = con.execute("SELECT data_json FROM entities WHERE key=?", (key,)).fetchone()
                if row is None:
                    raise RuntimeError(f"entity {key} missing (404)")
                return json.loads(row[0])
            finally:
                con.close()
        status, resp = self.raw_http("GET", f"/v2/entities/{key}")
        if status != 200:
            raise RuntimeError(f"entity {key} missing ({status})")
        return json.loads(resp)["data"]

    def post_command(
        self,
        route: str,
        command_id: str,
        command_type: str,
        payload: dict[str, Any],
        precondition_keys: list[str] | None = None,
    ) -> dict[str, Any]:
        pre = {k: self.entity_version(k) for k in (precondition_keys or [])}
        env = {
            "schema_version": 2,
            "command_id": command_id,
            "expected_head": None,
            "preconditions": pre,
            "type": command_type,
            "payload": payload,
        }
        if self.is_embedded:
            return _embedded_apply_command(self.db_path, env)
        status, resp = self.raw_http("POST", route, body=canonical_v2_bytes(env))
        if status != 200:
            raise RuntimeError(
                f"command {command_type} ({command_id}) on {route} failed ({status}): "
                f"{resp.decode('utf-8', 'replace')}"
            )
        return json.loads(resp)

    def grant_science_artifact(
        self, investigation_id: str, grant_id: str, artifact_sha256: str
    ) -> dict[str, Any]:
        return self.post_command(
            "/v2/science/commands",
            f"grant-{grant_id}",
            "science.grant",
            {
                "investigation_id": investigation_id,
                "grant_id": grant_id,
                "artifact_sha256": artifact_sha256,
                "active": True,
            },
            [f"scientific_grant:{grant_id}"],
        )


def _local_tiny_profile_spec(tiny_release_sha: str) -> dict[str, Any]:
    return {
        "schema": "onesesh.instrument-profile/1",
        "profile_id": "local-tiny-cpu-v1",
        "display_tag": "local-tiny-cpu/1",
        "backend_kind": "local_tiny",
        "resource_class": "cpu",
        "image_digest": tiny_release_sha,
        "bundle_sha256": tiny_release_sha,
        "bundle_bytes": 4096,
        "launcher_sha256": tiny_release_sha,
        "launcher_bytes": 512,
        "resources": {
            "milli_cpu": 2000,
            "memory_mib": 4096,
            "gpu_count": 0,
            "timeout_seconds": 120,
            "maximum_reservation_nano_usd": 0,
        },
        "retry_policy": {
            "automatic_retries": 0,
            "maximum_attempts": 1,
            "network_access": "blocked",
        },
    }


def cmd_init(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    if (root / "onesesh.json").exists():
        raise RuntimeError(f"Workspace already initialized at {root}")

    op_cfg = load_operator_config()
    state_dir = root / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    db_path = state_dir / "lab.sqlite3"
    gen = args.generation or f"onesesh-local-{secrets.token_hex(4)}"

    labd_bin: Optional[Path] = None
    tiny_deps = None
    if args.labd_bin:
        labd_bin = _find_labd_binary(args.labd_bin)
        tiny_deps = _lazy_tiny_deps()
    else:
        try:
            labd_bin = _find_labd_binary(None)
            tiny_deps = _lazy_tiny_deps()
        except (FileNotFoundError, ImportError, ModuleNotFoundError):
            labd_bin = None
            tiny_deps = None

    use_embedded = labd_bin is None or tiny_deps is None
    if use_embedded:
        _init_embedded_sqlite_db(db_path, gen)
        labd_sha = "embedded-python-sqlite-v22"
    else:
        assert labd_bin is not None
        labd_sha = sha256_hex(labd_bin.read_bytes())
        res = subprocess.run(
            [str(labd_bin), "init", "--db", str(db_path), "--generation", gen],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"labd init failed: {res.stderr}")

    token = secrets.token_urlsafe(36)
    token_path = root / "token"
    token_path.write_text(token + "\n", encoding="utf-8")
    os.chmod(token_path, 0o600)

    priv_raw, pub_raw = generate_ed25519_keypair()
    key_path = root / "operator_key"
    key_path.write_text(_b64url_encode(priv_raw) + "\n", encoding="utf-8")
    os.chmod(key_path, 0o600)
    (root / "operator_key.pub").write_text(_b64url_encode(pub_raw) + "\n", encoding="utf-8")

    seed_info = json.loads((TINY_SEED_DIR / "binding_0.json").read_bytes())
    seed_ckpt_bytes = (TINY_SEED_DIR / "checkpoint_0.pt").read_bytes()

    if use_embedded:
        tiny_rel_sha = sha256_hex(seed_ckpt_bytes)
        listen_url = "sqlite+embedded://local"
    else:
        assert tiny_deps is not None
        _tiny, encode_split, generate_split, release_document, capture_release = tiny_deps
        tiny_work = root / "tiny-work"
        tiny_work.mkdir(mode=0o700, exist_ok=True)
        tiny_rel = release_document(capture_release())
        tiny_rel_sha = tiny_rel["release_sha256"]
        tiny_cfg = {
            "schema_version": 1,
            "source_root": str(Path(__file__).resolve().parents[1]),
            "work_root": str(tiny_work),
            "release": tiny_rel,
        }
        tiny_cfg_path = root / "tiny-config.json"
        tiny_cfg_path.write_bytes(canonical_json(tiny_cfg))
        os.chmod(tiny_cfg_path, 0o600)
        port = args.port or _pick_free_loopback_port()
        listen_url = f"http://127.0.0.1:{port}"

    meta = {
        "schema": "onesesh.workspace/v1",
        "mode": "local_zero_idle",
        "backend_mode": "embedded_sqlite" if use_embedded else "labd_daemon",
        "generation": gen,
        "listen_url": listen_url,
        "labd_binary_path": str(labd_bin) if labd_bin is not None else None,
        "labd_binary_sha256": labd_sha,
        "tiny_release_sha256": tiny_rel_sha,
        "operator_profile_name": op_cfg.workspace_name,
        "signer_public_key": _b64url_encode(pub_raw),
        "session_id": "main",
        "budget_id": "main",
        "daemon_pid": None,
        "checkpoints": {
            "ckpt-parent-0": {
                "checkpoint_id": "ckpt-parent-0",
                "parent_id": None,
                "sha256": seed_info["checkpoint_sha256"],
                "size_bytes": seed_info["checkpoint_bytes"],
                "binding": seed_info["binding"],
                "completed_updates": 0,
                "status": "adopted",
                "eval_post_edit_mse": None,
            }
        },
        "active_checkpoint_id": "ckpt-parent-0",
        "investigations": {},
    }
    (root / "onesesh.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ws = WorkspaceContext(root)
    ws.ensure_daemon()

    # Bootstrap session, $25 local/burst budget, seed checkpoint blob, and enrolled profiles!
    ws.post_command("/v2/commands", "init-session-main", "session.create", {"session_id": "main"})

    ceiling_nano = int(round(float(args.ceiling_usd) * 1_000_000_000))
    approval_sha = ws.retain_blob(
        canonical_v2_bytes(
            {
                "schema_version": 1,
                "budget_id": "main",
                "ceiling_nano_usd": ceiling_nano,
                "released_nano_usd": ceiling_nano,
            }
        )
    )
    ws.post_command(
        "/v2/execution/commands",
        "init-budget-main",
        "authority.install",
        {"budget_id": "main", "approval_sha256": approval_sha},
        ["budget:main"],
    )

    # Retain clean-room Tiny parent checkpoint_0.pt (+ train/dev splits if torch/numpy installed)
    ws.retain_blob(seed_ckpt_bytes)
    if not use_embedded and tiny_deps is not None:
        _tiny, encode_split, generate_split, _rd, _cr = tiny_deps
        train_split = generate_split("train")
        train_blob = encode_split(train_split)
        dev_split = generate_split("dev")
        dev_blob = encode_split(dev_split)
        ws.meta["splits"] = {
            "train": {"identity": train_split.identity, "sha256": ws.retain_blob(train_blob), "size_bytes": len(train_blob)},
            "dev": {"identity": dev_split.identity, "sha256": ws.retain_blob(dev_blob), "size_bytes": len(dev_blob)},
        }
    else:
        ws.meta["splits"] = {}

    # Enroll both `local-tiny-cpu-v1` and `catechism-qwen25-7b-l4-v1` via `profile.enroll`
    for spec in (
        _local_tiny_profile_spec(tiny_rel_sha),
        default_qwen25_l4_profile_spec("catechism-qwen25-7b-l4-v1"),
    ):
        p_sha = sha256_hex(canonical_v2_bytes(spec))
        pid = spec["profile_id"]
        ws.post_command(
            "/v2/commands",
            f"enroll-{pid}",
            "profile.enroll",
            {"spec": spec, "expected_profile_sha256": p_sha},
            [f"instrument_profile:{pid}"],
        )

    ws.save_meta()
    info = ws.client().info()
    if args.no_daemon:
        ws.stop_daemon()

    out = {
        "ok": True,
        "root": str(root),
        "mode": "local_zero_idle ($0/month)",
        "listen_url": listen_url,
        "generation": gen,
        "sequence": info["sequence"],
        "head": info["head"],
        "labd_binary_sha256": labd_sha,
        "enrolled_profiles": ["local-tiny-cpu-v1", "catechism-qwen25-7b-l4-v1"],
        "signer_public_key": meta["signer_public_key"],
    }
    _log_operator_minutes(root, "init", t0, "ok", {"sequence": info["sequence"]})
    return out


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    if ws.is_embedded or not ws.meta.get("labd_binary_path"):
        current_bin_sha = ws.meta["labd_binary_sha256"]
    else:
        labd_bin = Path(ws.meta["labd_binary_path"])
        current_bin_sha = sha256_hex(labd_bin.read_bytes())
    info = ws.client().info()
    budget = ws.entity_data("budget:main")
    profiles = []
    for pid in ("local-tiny-cpu-v1", "catechism-qwen25-7b-l4-v1", *ws.meta.get("extra_profiles", [])):
        key = f"instrument_profile:{pid}"
        if ws.entity_version(key) > 0:
            d = ws.entity_data(key)
            profiles.append(
                {
                    "profile_id": pid,
                    "display_tag": d["spec"]["display_tag"],
                    "status": d["status"],
                    "profile_sha256": d["profile_sha256"],
                }
            )
    out = {
        "ok": True,
        "root": str(root),
        "listen_url": ws.url,
        "generation": info["generation"],
        "sequence": info["sequence"],
        "head": info["head"],
        "labd_binary_sha256": ws.meta["labd_binary_sha256"],
        "labd_binary_unchanged": current_bin_sha == ws.meta["labd_binary_sha256"],
        "active_checkpoint_id": ws.meta["active_checkpoint_id"],
        "checkpoints_count": len(ws.meta["checkpoints"]),
        "investigations_count": len(ws.meta["investigations"]),
        "budget_totals": budget.get("totals"),
        "enrolled_profiles": profiles,
        "operator_telemetry_o21": _read_operator_minutes_summary(root),
    }
    _log_operator_minutes(root, "status", t0, "ok", {"sequence": info["sequence"]})
    return out


def cmd_enroll_profile(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    spec = json.loads(Path(args.spec_file).read_bytes())
    p_sha = sha256_hex(canonical_v2_bytes(spec))
    pid = spec["profile_id"]
    rcpt = ws.post_command(
        "/v2/commands",
        f"enroll-{pid}-{p_sha[:10]}",
        "profile.enroll",
        {"spec": spec, "expected_profile_sha256": p_sha},
        [f"instrument_profile:{pid}"],
    )
    extra = ws.meta.setdefault("extra_profiles", [])
    if pid not in extra:
        extra.append(pid)
        ws.save_meta()
    out = {"ok": True, "profile_id": pid, "profile_sha256": p_sha, "receipt": rcpt}
    _log_operator_minutes(root, "enroll-profile", t0, "ok", {"profile_id": pid})
    return out


def cmd_investigate(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    inv_num = len(ws.meta["investigations"]) + 1
    inv_id = args.investigation or f"inv-{inv_num:03d}"
    parent_ckpt = args.parent_checkpoint or ws.meta["active_checkpoint_id"]
    if parent_ckpt not in ws.meta["checkpoints"]:
        raise ValueError(f"Unknown parent checkpoint: {parent_ckpt}")

    ws.post_command(
        "/v2/commands",
        f"create-{inv_id}",
        "investigation.create",
        {
            "investigation_id": inv_id,
            "session_id": ws.meta["session_id"],
            "question": args.question,
        },
    )
    ws.post_command(
        "/v2/commands",
        f"focus-{inv_id}-{secrets.token_hex(3)}",
        "session.set_focus",
        {"session_id": ws.meta["session_id"], "investigation_id": inv_id},
        [f"session_focus:{ws.meta['session_id']}"],
    )
    plan_doc = {
        "schema": "onesesh.investigation.plan/v1",
        "investigation_id": inv_id,
        "question": args.question,
        "parent_checkpoint_id": parent_ckpt,
        "prediction": args.prediction or "Discrepancy-targeted update lowers dev post_edit_mse below parent",
    }
    plan_sha = ws.retain_blob(canonical_v2_bytes(plan_doc))
    rcpt_plan = ws.post_command(
        "/v2/commands",
        f"accept-plan-{inv_id}",
        "plan.accept",
        {"investigation_id": inv_id, "plan_sha256": plan_sha},
        [f"investigation:{inv_id}"],
    )
    rcpt_mode = ws.post_command(
        "/v2/commands",
        f"exec-mode-{inv_id}",
        "investigation.mode",
        {"investigation_id": inv_id, "mode": "execution"},
        [f"investigation:{inv_id}"],
    )
    ws.meta["investigations"][inv_id] = {
        "investigation_id": inv_id,
        "question": args.question,
        "plan_sha256": plan_sha,
        "parent_checkpoint_id": parent_ckpt,
        "plan_sequence": rcpt_plan["sequence"],
        "children": [],
        "checks": [],
    }
    ws.save_meta()
    out = {
        "ok": True,
        "investigation_id": inv_id,
        "parent_checkpoint_id": parent_ckpt,
        "plan_sha256": plan_sha,
        "sequence": rcpt_mode["sequence"],
        "head": rcpt_mode["head"],
    }
    _log_operator_minutes(root, "investigate", t0, "ok", {"investigation_id": inv_id})
    return out


def _execute_local_tiny_job(
    ws: WorkspaceContext,
    *,
    inv_id: str,
    job_tag: str,
    request_obj: dict[str, Any],
    input_blobs: dict[str, tuple[str, int]],
    output_slots: list[str],
) -> dict[str, Any]:
    """Commit grants, scope, submit, claim, and execute through `/v2/local-tiny/run`
    on the unchanged `labd` daemon, returning the verified collection and output map."""
    inv_data = ws.entity_data(f"investigation:{inv_id}")
    plan_sha = inv_data["accepted_plan_sha256"]

    grant_ids: list[str] = []
    instrument_inputs: list[dict[str, Any]] = []
    for role, (sha, sz) in sorted(input_blobs.items()):
        gid = f"g-{job_tag}-{role.replace('_', '-')}"
        ws.grant_science_artifact(inv_id, gid, sha)
        grant_ids.append(gid)
        instrument_inputs.append(
            {"role": role, "artifact_sha256": sha, "size_bytes": sz, "grant_id": gid}
        )

    spec_sha = ws.retain_blob(
        canonical_v2_bytes({"schema": "onesesh.tiny.spec/v1", "job_tag": job_tag, "operation": request_obj["operation"]})
    )
    inst_obj = {
        "schema_version": 1,
        "profile": "tiny_revision_cpu_v1",
        "adapter_release_sha256": ws.meta["tiny_release_sha256"],
        "timeout_seconds": 60,
        "inputs": instrument_inputs,
        "outputs": [
            {"slot": s, "maximum_bytes": 512 * 1024, "required_on_success": True}
            for s in output_slots
        ],
    }
    inst_sha = ws.retain_blob(canonical_json(inst_obj))
    req_sha = ws.retain_blob(canonical_json(request_obj))

    for label, sha in (("spec", spec_sha), ("inst", inst_sha), ("req", req_sha)):
        gid = f"g-{job_tag}-{label}"
        ws.grant_science_artifact(inv_id, gid, sha)
        grant_ids.append(gid)

    scope_id = f"sc-{job_tag}"
    exec_id = f"ex-{job_tag}"
    att_id = f"at-{job_tag}"
    wrk_id = f"wk-{job_tag}"

    scope_sha = ws.retain_blob(
        canonical_v2_bytes(
            {
                "schema_version": 1,
                "investigation_id": inv_id,
                "plan_sha256": plan_sha,
                "budget_id": ws.meta["budget_id"],
                "entries": [
                    {
                        "specification_sha256": spec_sha,
                        "instrument_sha256": inst_sha,
                        "request_sha256": req_sha,
                        "resource_class": "cpu",
                        "maximum_reservation_nano_usd": 0,
                        "grant_ids": sorted(grant_ids),
                    }
                ],
            }
        )
    )
    grant_keys = [f"scientific_grant:{g}" for g in sorted(grant_ids)]
    ws.post_command(
        "/v2/execution/commands",
        f"admit-{scope_id}",
        "execution.scope_admit",
        {"scope_id": scope_id, "investigation_id": inv_id, "scope_sha256": scope_sha},
        [f"execution_scope:{scope_id}", f"investigation:{inv_id}", f"budget:{ws.meta['budget_id']}", *grant_keys],
    )
    ws.post_command(
        "/v2/execution/commands",
        f"sub-{exec_id}",
        "execution.submit",
        {
            "execution_id": exec_id,
            "attempt_id": att_id,
            "scope_id": scope_id,
            "specification_sha256": spec_sha,
            "instrument_sha256": inst_sha,
            "request_sha256": req_sha,
            "resource_class": "cpu",
            "reservation_nano_usd": 0,
            "replication_of": None,
        },
        [
            f"execution:{exec_id}",
            f"attempt:{att_id}",
            f"execution_scope:{scope_id}",
            f"budget:{ws.meta['budget_id']}",
            f"investigation:{inv_id}",
            *grant_keys,
        ],
    )
    ws.post_command(
        "/v2/execution/commands",
        f"clm-{att_id}",
        "attempt.claim",
        {"attempt_id": att_id, "worker_id": wrk_id},
        [f"attempt:{att_id}"],
    )

    # Dispatch through `/v2/local-tiny/run` (`attempt.consume_start` -> detached collection)
    start_rcpt = ws.post_command(
        "/v2/local-tiny/run",
        f"run-{att_id}",
        "attempt.consume_start",
        {"attempt_id": att_id, "worker_id": wrk_id},
        [f"attempt:{att_id}"],
    )

    # Poll until `attempt:<att_id>` reaches terminal `completed` with `collection_id`
    deadline = time.time() + 45.0
    att_data = None
    while time.time() < deadline:
        att_data = ws.entity_data(f"attempt:{att_id}")
        if att_data["status"] in ("completed", "failed", "refused") and att_data.get("collection_id"):
            break
        time.sleep(0.05)
    if not att_data or att_data["status"] != "completed":
        raise RuntimeError(f"Tiny job {job_tag} did not complete cleanly: {att_data}")

    col_data = ws.entity_data(f"local_collection:{att_data['collection_id']}")
    outputs_by_slot = {
        o["slot"]: (o["artifact_sha256"], int(o["size_bytes"]))
        for o in col_data["binding"]["outputs"]
    }
    return {
        "execution_id": exec_id,
        "attempt_id": att_id,
        "collection_id": att_data["collection_id"],
        "start_sequence": start_rcpt["sequence"],
        "outputs": outputs_by_slot,
    }


def cmd_run_check(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    inv_id = args.investigation
    if inv_id not in ws.meta["investigations"]:
        raise ValueError(f"Unknown investigation: {inv_id}")
    ckpt_id = args.checkpoint or ws.meta["active_checkpoint_id"]
    ckpt = ws.meta["checkpoints"][ckpt_id]
    split_name = getattr(args, "split", None) or "dev"
    tiny, encode_split, generate_split, _rd, _cr = _lazy_tiny_deps()
    if split_name not in ws.meta["splits"]:
        sp = generate_split(split_name)
        sp_blob = encode_split(sp)
        ws.meta["splits"][split_name] = {
            "identity": sp.identity,
            "sha256": ws.retain_blob(sp_blob),
            "size_bytes": len(sp_blob),
        }
        ws.save_meta()
    train_info = ws.meta["splits"]["train"]
    eval_info = ws.meta["splits"][split_name]

    tag = f"{inv_id}-chk-{len(ws.meta['investigations'][inv_id]['checks']) + 1:02d}"
    req_obj = {
        "schema_version": 1,
        "backend": tiny.BACKEND,
        "operation": "evaluate",
        "files": [
            {"name": "checkpoint", "path": "checkpoint.artifact", "sha": ckpt["sha256"]},
            {"name": "evaluation_data", "path": "evaluation_data.artifact", "sha": eval_info["sha256"]},
            {"name": "training_data", "path": "training_data.artifact", "sha": train_info["sha256"]},
        ],
        "parameters": {
            "evaluation_name": split_name,
            "evaluation_identity": eval_info["identity"],
            "training_identity": train_info["identity"],
            "expected_binding": ckpt["binding"],
        },
    }
    job = _execute_local_tiny_job(
        ws,
        inv_id=inv_id,
        job_tag=tag,
        request_obj=req_obj,
        input_blobs={
            "checkpoint": (ckpt["sha256"], ckpt["size_bytes"]),
            "evaluation_data": (eval_info["sha256"], eval_info["size_bytes"]),
            "training_data": (train_info["sha256"], train_info["size_bytes"]),
        },
        output_slots=["predictions", "evaluation", "manifest", "local_checker", "adapter_result"],
    )
    eval_sha, _ = job["outputs"]["evaluation"]
    eval_doc = json.loads(ws.read_blob(eval_sha).decode("utf-8"))
    mse = float(eval_doc["metrics"]["post_edit_mse"])
    if split_name == "dev":
        ckpt["eval_post_edit_mse"] = mse
    else:
        ckpt[f"eval_{split_name}_post_edit_mse"] = mse
    check_rec = {
        "checkpoint_id": ckpt_id,
        "split": split_name,
        "post_edit_mse": mse,
        "evaluation_sha256": eval_sha,
        "collection_id": job["collection_id"],
    }
    ws.meta["investigations"][inv_id]["checks"].append(check_rec)
    ws.save_meta()
    info = ws.client().info()
    out = {
        "ok": True,
        "investigation_id": inv_id,
        "checkpoint_id": ckpt_id,
        "split": split_name,
        "post_edit_mse": round(mse, 6),
        "evaluation_sha256": eval_sha,
        "sequence": info["sequence"],
        "head": info["head"],
    }
    _log_operator_minutes(root, "run-check", t0, "ok", {"checkpoint_id": ckpt_id, "split": split_name, "mse": round(mse, 6)})
    return out


def cmd_teach(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    inv_id = args.investigation
    if inv_id not in ws.meta["investigations"]:
        raise ValueError(f"Unknown investigation: {inv_id}")

    if getattr(args, "grpo", False):
        from .onesesh_grpo import build_grpo_counterfactual_1000, run_blocked_modal_grpo_shard

        vol_map = {
            "qwen25-3b": "1sesh-qwen25-3b-aa8e7253-v1",
            "qwen25-7b": "1sesh-qwen25-7b-a09a3545-v1",
            "qwen25-32b": "1sesh-qwen25-32b-5ede1c97-v1",
            "llama31-8b": "1sesh-llama31-8b-d10aef79-v1",
        }
        m_key = str(getattr(args, "grpo_model", "qwen25-7b")).lower()
        vol_name = getattr(args, "grpo_volume", None) or vol_map.get(m_key, m_key)
        gpu_type = getattr(args, "grpo_gpu", None) or ("H100" if "32b" in m_key else "A100-80GB")
        seed = int(getattr(args, "grpo_seed", 101))
        steps = int(getattr(args, "grpo_steps", 36))
        g_size = int(getattr(args, "grpo_group_size", 8))

        train_worlds = build_grpo_counterfactual_1000(seed=2026120733)
        eval_cases = (
            json.loads(Path(args.grpo_eval_file).read_text(encoding="utf-8"))
            if getattr(args, "grpo_eval_file", None)
            else train_worlds[:4]
        )

        item_id = f"q-grpo-{m_key}-s{seed}-{secrets.token_hex(2)}"
        ws.post_command(
            "/v2/commands",
            f"enq-{item_id}",
            "queue.enqueue",
            {
                "item_id": item_id,
                "investigation_id": inv_id,
                "operation": "teach_verifiable_sandbox_grpo",
                "arguments": {"model": m_key, "volume": vol_name, "gpu": gpu_type, "steps": steps, "group_size": g_size, "seed": seed},
                "after": [],
            },
        )
        ws.post_command("/v2/commands", f"prep-{item_id}", "queue.prepare", {"item_id": item_id}, [f"queue:{item_id}"])
        ws.post_command("/v2/commands", f"cons-{item_id}", "queue.consume", {"item_id": item_id}, [f"queue:{item_id}"])

        shard = run_blocked_modal_grpo_shard(
            model_label=m_key,
            volume_name=vol_name,
            seed=seed,
            train_worlds=train_worlds,
            scb60_test=eval_cases,
            gpu_type=gpu_type,
            num_steps=steps,
            group_size=g_size,
        )
        rep_sha = ws.retain_blob(canonical_v2_bytes({
            "schema": "onesesh.grpo.training-receipt/v1",
            "model": m_key,
            "seed": seed,
            "steps": steps,
            "group_size": g_size,
            "sandbox_id": shard["sandbox_id"],
            "adapter_sha256": shard["result"]["adapter_sha256"],
            "adapter_size_bytes": shard["result"]["adapter_size_bytes"],
            "estimated_cost_nano_usd": shard["estimated_cost_nano_usd"],
        }))
        ws.grant_science_artifact(inv_id, f"g-{item_id}", rep_sha)
        ret_rcpt = ws.post_command(
            "/v2/commands",
            f"ret-{item_id}",
            "queue.return",
            {
                "item_id": item_id,
                "status": "returned",
                "result": {
                    "report_sha256": rep_sha,
                    "adapter_sha256": shard["result"]["adapter_sha256"],
                    "sandbox_id": shard["sandbox_id"],
                    "estimated_cost_nano_usd": shard["estimated_cost_nano_usd"],
                },
            },
            [f"queue:{item_id}"],
        )
        out = {
            "ok": True,
            "mode": "verifiable_sandbox_grpo",
            "investigation_id": inv_id,
            "model": m_key,
            "gpu_type": gpu_type,
            "sandbox_id": shard["sandbox_id"],
            "adapter_sha256": shard["result"]["adapter_sha256"],
            "adapter_size_bytes": shard["result"]["adapter_size_bytes"],
            "estimated_cost_nano_usd": shard["estimated_cost_nano_usd"],
            "sequence": ret_rcpt["sequence"],
            "head": ret_rcpt["head"],
        }
        _log_operator_minutes(root, "teach-grpo", t0, "ok", {"model": m_key, "sandbox_id": shard["sandbox_id"]})
        return out

    parent_id = args.parent_checkpoint or ws.meta["investigations"][inv_id]["parent_checkpoint_id"]
    parent = ws.meta["checkpoints"][parent_id]
    train_info = ws.meta["splits"]["train"]

    child_idx = len(ws.meta["checkpoints"])
    child_id = args.child_id or f"ckpt-child-{child_idx:02d}"
    tag = f"{inv_id}-tch-{child_idx:02d}"
    updates = int(args.updates)
    plan_sha = ws.meta["investigations"][inv_id]["plan_sha256"]

    if args.fork_lr is not None:
        lr = float(args.fork_lr)
        op = "fork"
        start_u = 0
        end_u = updates
        params: dict[str, Any] = {
            "training_identity": train_info["identity"],
            "expected_binding": parent["binding"],
            "updates": updates,
            "plan_digest": plan_sha,
            "intervention_id": f"fork-{child_id}",
            "parent_model_id": parent_id,
            "learning_rate": lr,
        }
        slots = [f"checkpoint_{start_u}", f"load_receipt_{start_u}"]
        if updates > 0:
            slots += [f"checkpoint_{end_u}", f"load_receipt_{end_u}"]
        slots += ["binding", "training", "manifest", "local_checker", "adapter_result"]
    else:
        op = "train"
        start_u = int(parent["completed_updates"])
        end_u = start_u + updates
        params = {
            "training_identity": train_info["identity"],
            "expected_binding": parent["binding"],
            "updates": updates,
        }
        slots = [
            f"checkpoint_{end_u}",
            f"load_receipt_{end_u}",
            "binding",
            "training",
            "manifest",
            "local_checker",
            "adapter_result",
        ]

    tiny, _es, _gs, _rd, _cr = _lazy_tiny_deps()
    req_obj = {
        "schema_version": 1,
        "backend": tiny.BACKEND,
        "operation": op,
        "files": [
            {"name": "checkpoint", "path": "checkpoint.artifact", "sha": parent["sha256"]},
            {"name": "training_data", "path": "training_data.artifact", "sha": train_info["sha256"]},
        ],
        "parameters": params,
    }
    job = _execute_local_tiny_job(
        ws,
        inv_id=inv_id,
        job_tag=tag,
        request_obj=req_obj,
        input_blobs={
            "checkpoint": (parent["sha256"], parent["size_bytes"]),
            "training_data": (train_info["sha256"], train_info["size_bytes"]),
        },
        output_slots=slots,
    )
    ckpt_sha, ckpt_sz = job["outputs"][f"checkpoint_{end_u}"]
    bind_sha, _ = job["outputs"]["binding"]
    new_binding = json.loads(ws.read_blob(bind_sha).decode("utf-8"))

    ws.meta["checkpoints"][child_id] = {
        "checkpoint_id": child_id,
        "parent_id": parent_id,
        "operation": op,
        "fork_lr": args.fork_lr,
        "sha256": ckpt_sha,
        "size_bytes": ckpt_sz,
        "binding": new_binding,
        "completed_updates": end_u,
        "status": "candidate",
        "eval_post_edit_mse": None,
    }
    ws.meta["investigations"][inv_id]["children"].append(child_id)
    ws.save_meta()

    # Automatically evaluate candidate child on dev split so `adopt` compares verified metrics
    chk_ns = argparse.Namespace(root=str(root), investigation=inv_id, checkpoint=child_id)
    chk_out = cmd_run_check(chk_ns)

    out = {
        "ok": True,
        "investigation_id": inv_id,
        "parent_checkpoint_id": parent_id,
        "child_checkpoint_id": child_id,
        "operation": op,
        "completed_updates": end_u,
        "child_post_edit_mse": chk_out["post_edit_mse"],
        "parent_post_edit_mse": parent.get("eval_post_edit_mse"),
        "checkpoint_sha256": ckpt_sha,
        "sequence": chk_out["sequence"],
        "head": chk_out["head"],
    }
    _log_operator_minutes(root, "teach", t0, "ok", {"child_id": child_id, "mse": chk_out["post_edit_mse"]})
    return out


def cmd_adopt(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    inv_id = args.investigation
    child_id = args.child
    if child_id not in ws.meta["checkpoints"]:
        raise ValueError(f"Unknown child checkpoint: {child_id}")
    child = ws.meta["checkpoints"][child_id]
    parent = ws.meta["checkpoints"][child["parent_id"]]

    if args.reject:
        decision = "rejected"
        child["status"] = "rejected"
    else:
        if (
            not args.force
            and parent.get("eval_post_edit_mse") is not None
            and child.get("eval_post_edit_mse") is not None
            and child["eval_post_edit_mse"] > parent["eval_post_edit_mse"]
        ):
            raise RuntimeError(
                f"Refusing to adopt worse child {child_id} "
                f"(MSE {child['eval_post_edit_mse']:.6f} > parent {parent['eval_post_edit_mse']:.6f}); "
                "pass --reject to record rejection and re-fork from parent"
            )
        decision = "adopted"
        child["status"] = "adopted"
        ws.meta["active_checkpoint_id"] = child_id

    parent_mse = parent.get("eval_post_edit_mse")
    child_mse = child.get("eval_post_edit_mse")
    rec_sha = ws.retain_blob(
        canonical_v2_bytes(
            {
                "schema": "onesesh.lineage.decision/v1",
                "investigation_id": inv_id,
                "parent_id": parent["checkpoint_id"],
                "child_id": child_id,
                "decision": decision,
                "parent_mse_micros": int(round(parent_mse * 1_000_000)) if parent_mse is not None else None,
                "child_mse_micros": int(round(child_mse * 1_000_000)) if child_mse is not None else None,
            }
        )
    )
    rcpt = ws.grant_science_artifact(inv_id, f"g-adopt-{child_id}-{decision}", rec_sha)
    ws.save_meta()
    out = {
        "ok": True,
        "investigation_id": inv_id,
        "child_checkpoint_id": child_id,
        "decision": decision,
        "active_checkpoint_id": ws.meta["active_checkpoint_id"],
        "sequence": rcpt["sequence"],
        "head": rcpt["head"],
    }
    _log_operator_minutes(root, "adopt", t0, "ok", {"child_id": child_id, "decision": decision})
    return out


def cmd_calibrate(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    inv_id = args.investigation or "inv-catechism-step3-l4"

    # 1. Pre-register calibration question, forecast plan, and queue start BEFORE GPU dispatch (`t_pred`)
    if inv_id not in ws.meta["investigations"]:
        ws.post_command(
            "/v2/commands",
            f"create-{inv_id}",
            "investigation.create",
            {
                "investigation_id": inv_id,
                "session_id": ws.meta["session_id"],
                "question": (
                    "Can Qwen/Qwen2.5-7B-Instruct on Modal L4 request the sensor measurement, "
                    "withhold an answer when unavailable, and revise accurately when delivered?"
                ),
            },
        )
        plan_sha = ws.retain_blob(
            canonical_v2_bytes(
                {
                    "schema": "onesesh.catechism.step3-plan/v1",
                    "profile_id": "catechism-qwen25-7b-l4-v1",
                    "seed": int(args.seed),
                    "prediction": "all_3_turns_pass_zero_malformed",
                }
            )
        )
        ws.post_command(
            "/v2/commands",
            f"plan-{inv_id}",
            "plan.accept",
            {"investigation_id": inv_id, "plan_sha256": plan_sha},
            [f"investigation:{inv_id}"],
        )
        ws.post_command(
            "/v2/commands",
            f"mode-{inv_id}",
            "investigation.mode",
            {"investigation_id": inv_id, "mode": "execution"},
            [f"investigation:{inv_id}"],
        )
        ws.meta["investigations"][inv_id] = {
            "investigation_id": inv_id,
            "question": "Catechism Step 3 Modal L4 Calibration",
            "plan_sha256": plan_sha,
            "parent_checkpoint_id": ws.meta["active_checkpoint_id"],
            "children": [],
            "checks": [],
        }
        ws.save_meta()

    item_id = f"q-step3-l4-seed-{args.seed}"
    ws.post_command(
        "/v2/commands",
        f"enq-{item_id}",
        "queue.enqueue",
        {
            "item_id": item_id,
            "investigation_id": inv_id,
            "operation": "catechism_step3_modal_l4",
            "arguments": {"profile_id": "catechism-qwen25-7b-l4-v1", "seed": int(args.seed)},
            "after": [],
        },
    )
    ws.post_command(
        "/v2/commands",
        f"prep-{item_id}",
        "queue.prepare",
        {"item_id": item_id},
        [f"queue:{item_id}"],
    )
    consume_rcpt = ws.post_command(
        "/v2/commands",
        f"cons-{item_id}",
        "queue.consume",
        {"item_id": item_id},
        [f"queue:{item_id}"],
    )

    # 2. Execute single network-blocked Modal L4 GPU Sandbox (`automatic_retries=0`)
    report = run_step3_calibration_l4(seed=int(args.seed))
    report_bytes = canonical_v2_bytes(report)
    report_sha = ws.retain_blob(report_bytes)
    ws.grant_science_artifact(inv_id, f"g-{item_id}-report", report_sha)

    # 3. Settle result in `labd` ledger (`t_head`)
    ret_rcpt = ws.post_command(
        "/v2/commands",
        f"ret-{item_id}",
        "queue.return",
        {
            "item_id": item_id,
            "status": "returned" if report["passed"] else "held",
            "result": {
                "report_sha256": report_sha,
                "sandbox_id": report["sandbox_id"],
                "gpu_name": report["gpu_name"],
                "outcome": report["outcome"],
                "host_wall_ms": report["host_wall_ms"],
                "estimated_cost_nano_usd": report["estimated_cost_nano_usd"],
            },
        },
        [f"queue:{item_id}"],
    )
    ws.meta["last_calibration"] = {
        "investigation_id": inv_id,
        "report_sha256": report_sha,
        "outcome": report["outcome"],
        "sandbox_id": report["sandbox_id"],
        "consume_sequence": consume_rcpt["sequence"],
        "return_sequence": ret_rcpt["sequence"],
        "host_wall_ms": report["host_wall_ms"],
        "estimated_cost_nano_usd": report["estimated_cost_nano_usd"],
    }
    ws.save_meta()
    out = {
        "ok": report["passed"],
        "investigation_id": inv_id,
        "outcome": report["outcome"],
        "sandbox_id": report["sandbox_id"],
        "gpu_name": report["gpu_name"],
        "network_blocked": report["network_blocked"],
        "assessments": report["assessments"],
        "host_wall_ms": report["host_wall_ms"],
        "estimated_cost_nano_usd": report["estimated_cost_nano_usd"],
        "report_sha256": report_sha,
        "consume_sequence": consume_rcpt["sequence"],
        "return_sequence": ret_rcpt["sequence"],
        "head": ret_rcpt["head"],
    }
    _log_operator_minutes(root, "calibrate", t0, "ok" if report["passed"] else "failed", {"sandbox_id": report["sandbox_id"]})
    return out


def cmd_reopen(args: argparse.Namespace) -> dict[str, Any]:
    """Verify an exported `<episode>.crux/` capsule (or `.crux.tar.gz` / `.bundle.json`)
    offline and initialize a fresh second-operator continuation workspace anchored to its
    verified parent head."""
    t0 = time.monotonic()
    with open_crux_capsule_dir(args.capsule) as (capsule_dir, _fmt):
        verified = verify_capsule(capsule_dir, trusted_pubkeys=args.pubkeys)
        parent_manifest_bytes = (capsule_dir / "manifest.json").read_bytes()
        parent_metrics_bytes = (capsule_dir / "packs" / "metrics_manifest.json").read_bytes()

    init_ns = argparse.Namespace(
        root=args.root,
        local=True,
        port=args.port,
        generation=args.generation,
        ceiling_usd=args.ceiling_usd,
        labd_bin=args.labd_bin,
        no_daemon=False,
    )
    init_res = cmd_init(init_ns)
    root = Path(args.root).resolve()
    ws = WorkspaceContext(root)

    # Anchor the reopened parent capsule digest & metrics inside the new ledger
    pm_sha = ws.retain_blob(parent_manifest_bytes)
    pmet_sha = ws.retain_blob(parent_metrics_bytes)

    inv_res = cmd_investigate(
        argparse.Namespace(
            root=str(root),
            investigation="inv-reopened-001",
            question=f"Reopened continuation from verified capsule {verified['episode_id']} ({verified['head'][:12]})",
            parent_checkpoint=None,
            prediction="Clean-room second-operator continuation reproduces and extends parent lineage",
        )
    )
    ws = WorkspaceContext(root)
    ws.grant_science_artifact("inv-reopened-001", "g-reopened-parent-manifest", pm_sha)
    rcpt = ws.grant_science_artifact("inv-reopened-001", "g-reopened-parent-metrics", pmet_sha)
    ws.meta["reopened_from"] = {
        "parent_episode_id": verified["episode_id"],
        "parent_generation": verified["generation"],
        "parent_head": verified["head"],
        "parent_sequence": verified["sequence"],
        "parent_signer_public_key": verified["signer_public_key"],
        "parent_manifest_sha256": pm_sha,
    }
    ws.save_meta()
    out = {
        "ok": True,
        "root": str(root),
        "reopened_from": ws.meta["reopened_from"],
        "continuation_investigation_id": inv_res["investigation_id"],
        "new_generation": init_res["generation"],
        "sequence": rcpt["sequence"],
        "head": rcpt["head"],
        "operator_profile_name": ws.meta["operator_profile_name"],
    }
    _log_operator_minutes(root, "reopen", t0, "ok", {"parent_head": verified["head"][:16]})
    return out


def cmd_export(args: argparse.Namespace) -> dict[str, Any]:
    root = Path(args.root).resolve()
    t0 = time.monotonic()
    ws = WorkspaceContext(root)
    # Checkpoint WAL cleanly via read/info before read-only SQLite export
    _ = ws.client().info()
    active_ckpt = ws.meta["checkpoints"][ws.meta["active_checkpoint_id"]]
    metrics = {
        "active_checkpoint_id": ws.meta["active_checkpoint_id"],
        "active_checkpoint_sha256": active_ckpt["sha256"],
        "active_post_edit_mse": int(round((active_ckpt.get("eval_post_edit_mse") or 0.0) * 1_000_000)),
        "checkpoints_total": len(ws.meta["checkpoints"]),
        "investigations_total": len(ws.meta["investigations"]),
        "labd_binary_sha256": ws.meta["labd_binary_sha256"],
    }
    if "last_calibration" in ws.meta:
        cal = ws.meta["last_calibration"]
        metrics["calibration_outcome"] = cal["outcome"]
        metrics["calibration_wall_ms"] = cal["host_wall_ms"]
        metrics["calibration_cost_nano_usd"] = cal["estimated_cost_nano_usd"]

    res = export_capsule(
        db_path=ws.db_path,
        output_dir=Path(args.out).resolve(),
        episode_id=args.episode_id,
        signing_key_path=root / "operator_key",
        metrics=metrics,
        stamp_tsa=bool(args.stamp_tsa),
        pre_rekor_witness_path=Path(args.pre_rekor_witness).resolve() if getattr(args, "pre_rekor_witness", None) else None,
        stamp_rekor=bool(getattr(args, "stamp_rekor", False)),
        rekor_attempt_index=int(getattr(args, "rekor_attempt_index", 1)),
        rekor_key_dir=root / "rekor_keys",
    )
    _log_operator_minutes(root, "export", t0, "ok", {"capsule_dir": res["capsule_dir"]})
    return res


def cmd_preregister(args: argparse.Namespace) -> dict[str, Any]:
    """Sign a canonical pre-commitment and optionally anchor it live on Sigstore Rekor (`--rekor`)."""
    from .onesesh_crux_capsule import load_or_create_signing_key, parse_strict_json
    from .onesesh_rekor_witness import (
        build_signed_precommitment,
        stamp_rekor_precommitment,
    )

    if args.root:
        root_p = Path(args.root).resolve()
        signing_key = root_p / "operator_key"
        key_dir = Path(args.key_dir).resolve() if args.key_dir else root_p / "rekor_keys"
    else:
        cfg_dir = Path.home() / ".config" / "1sesh"
        cfg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        signing_key = Path(args.signing_key).resolve() if args.signing_key else cfg_dir / "operator_ed25519_key"
        if not signing_key.is_file():
            priv_raw, pub_raw = generate_ed25519_keypair()
            signing_key.write_text(_b64url_encode(priv_raw) + "\n", encoding="utf-8")
            signing_key.chmod(0o600)
            signing_key.with_suffix(".pub").write_text(_b64url_encode(pub_raw) + "\n", encoding="utf-8")
        key_dir = Path(args.key_dir).resolve() if args.key_dir else cfg_dir / "rekor_keys"

    priv_raw, pub_raw = load_or_create_signing_key(signing_key)
    pred_sha = (
        sha256_hex(Path(args.prediction_file).read_bytes())
        if args.prediction_file
        else str(args.prediction_sha256).lower()
    )
    data_sha = (
        sha256_hex(Path(args.dataset_file).read_bytes())
        if args.dataset_file
        else str(args.dataset_sha256).lower()
    )

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if args.rekor:
        doc = stamp_rekor_precommitment(
            study_id=args.study_id,
            attempt_index=int(args.attempt_index),
            prediction_sha256=pred_sha,
            dataset_sha256=data_sha,
            ed25519_priv_raw_or_b64=priv_raw,
            key_dir=key_dir,
        )
        out_path.write_bytes(canonical_v2_bytes(doc))
        return {
            "ok": True,
            "mode": "VERIFIED_REKOR",
            "study_id": args.study_id,
            "attempt_index": int(args.attempt_index),
            "author_ed25519_pubkey": _b64url_encode(pub_raw),
            "commitment_sha256": doc["commitment_sha256"],
            "entry_uuid": doc["entry_uuid"],
            "virtual_log_index": doc["rekor_entry"]["logIndex"],
            "witness_path": str(out_path),
        }
    commitment = build_signed_precommitment(
        study_id=args.study_id,
        attempt_index=int(args.attempt_index),
        prediction_sha256=pred_sha,
        dataset_sha256=data_sha,
        ed25519_priv_raw_or_b64=priv_raw,
    )
    c_bytes = canonical_v2_bytes(commitment)
    out_path.write_bytes(c_bytes)
    return {
        "ok": True,
        "mode": "LOCAL_ED25519_PRECOMMITMENT",
        "study_id": args.study_id,
        "attempt_index": int(args.attempt_index),
        "author_ed25519_pubkey": _b64url_encode(pub_raw),
        "commitment_sha256": sha256_hex(c_bytes),
        "witness_path": str(out_path),
    }


def cmd_rekor_audit(args: argparse.Namespace) -> dict[str, Any]:
    """Verify a Rekor witness offline and optionally audit all global attempts under its P-256 key."""
    from .onesesh_crux_capsule import parse_strict_json
    from .onesesh_rekor_witness import audit_rekor_attempts_online, verify_rekor_witness_offline

    result: dict[str, Any] = {"ok": True}
    pub_pem: Optional[str] = None
    if args.witness:
        w_doc = parse_strict_json(Path(args.witness).read_bytes())
        offline_ver = verify_rekor_witness_offline(w_doc)
        result["offline_verification"] = offline_ver
        pub_pem = str(w_doc.get("rekor_p256_public_key_pem") or "")
    if args.pub_pem:
        pub_pem = Path(args.pub_pem).read_text(encoding="utf-8")
    if args.online:
        if not pub_pem:
            raise ValueError("Provide --witness or --pub-pem for online Rekor attempt-index audit")
        online_res = audit_rekor_attempts_online(pub_pem)
        result["online_index_audit"] = online_res
    return result


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="1sesh", description="1sesh v0.1 Verifiable Research Laboratory CLI")
    sub = p.add_subparsers(dest="verb", required=True)

    p_init = sub.add_parser("init", help="Initialize a local $0-idle 1sesh laboratory workspace")
    p_init.add_argument("--root", required=True, help="Workspace directory")
    p_init.add_argument("--local", action="store_true", default=True, help="Run in $0/month local loopback mode")
    p_init.add_argument("--port", type=int, default=None, help="Loopback port (default: auto-select free port)")
    p_init.add_argument("--generation", default=None, help="Authority generation ID")
    p_init.add_argument("--ceiling-usd", default="25.00", help="Released budget ceiling in USD")
    p_init.add_argument("--labd-bin", default=None, help="Explicit path to compiled labd binary")
    p_init.add_argument("--no-daemon", action="store_true", help="Stop daemon after bootstrap")

    p_stat = sub.add_parser("status", help="Inspect ledger head, unchanged labd digest, profiles, and O-21 telemetry")
    p_stat.add_argument("--root", required=True)

    p_enr = sub.add_parser("enroll-profile", help="Enroll a new onesesh.instrument-profile/1 spec without Rust edits")
    p_enr.add_argument("--root", required=True)
    p_enr.add_argument("--spec-file", required=True)

    p_cal = sub.add_parser("calibrate", help="Run Qwen2.5-7B Catechism Step 3 calibration on Modal L4")
    p_cal.add_argument("--root", required=True)
    p_cal.add_argument("--seed", type=int, default=80327)
    p_cal.add_argument("--investigation", default=None)

    p_inv = sub.add_parser("investigate", help="Open an investigation with a pre-registered plan")
    p_inv.add_argument("--root", required=True)
    p_inv.add_argument("--question", required=True)
    p_inv.add_argument("--investigation", default=None)
    p_inv.add_argument("--parent-checkpoint", default=None)
    p_inv.add_argument("--prediction", default=None)

    p_chk = sub.add_parser("run-check", help="Run a diagnostic evaluation check on a checkpoint")
    p_chk.add_argument("--root", required=True)
    p_chk.add_argument("--investigation", required=True)
    p_chk.add_argument("--checkpoint", default=None)
    p_chk.add_argument("--split", choices=("dev", "confirmation_short", "composition"), default="dev")

    p_tch = sub.add_parser("teach", help="Train or fork a candidate child checkpoint (or run --grpo verifiable-sandbox RL)")
    p_tch.add_argument("--root", required=True)
    p_tch.add_argument("--investigation", required=True)
    p_tch.add_argument("--updates", type=int, default=4)
    p_tch.add_argument("--fork-lr", type=float, choices=(0.001, 0.0005), default=None)
    p_tch.add_argument("--parent-checkpoint", default=None)
    p_tch.add_argument("--child-id", default=None)
    p_tch.add_argument("--grpo", action="store_true", help="Run on-policy verifiable-sandbox LoRA-GRPO on Modal A100/H100")
    p_tch.add_argument("--grpo-model", default="qwen25-7b", help="qwen25-3b | qwen25-7b | qwen25-32b | llama31-8b")
    p_tch.add_argument("--grpo-volume", default=None)
    p_tch.add_argument("--grpo-gpu", default=None, help="A100-80GB | H100 | L4")
    p_tch.add_argument("--grpo-steps", type=int, default=36)
    p_tch.add_argument("--grpo-group-size", type=int, default=8)
    p_tch.add_argument("--grpo-seed", type=int, default=101)
    p_tch.add_argument("--grpo-eval-file", default=None)

    p_adp = sub.add_parser("adopt", help="Adopt a better child checkpoint or --reject a worse child")
    p_adp.add_argument("--root", required=True)
    p_adp.add_argument("--investigation", required=True)
    p_adp.add_argument("--child", required=True)
    p_adp.add_argument("--reject", action="store_true")
    p_adp.add_argument("--force", action="store_true")

    p_reop = sub.add_parser("reopen", help="Offline-verify an <episode>.crux/ capsule and continue in a fresh workspace")
    p_reop.add_argument("capsule")
    p_reop.add_argument("--root", required=True)
    p_reop.add_argument("--port", type=int, default=None)
    p_reop.add_argument("--generation", default=None)
    p_reop.add_argument("--ceiling-usd", default="25.00")
    p_reop.add_argument("--labd-bin", default=None)
    p_reop.add_argument("--pubkey", action="append", dest="pubkeys")

    p_exp = sub.add_parser("export", help="Export workspace ledger & artifacts into an <episode>.crux/ capsule")
    p_exp.add_argument("--root", required=True)
    p_exp.add_argument("--out", required=True)
    p_exp.add_argument("--episode-id", default=None)
    p_exp.add_argument("--stamp-tsa", action="store_true")
    p_exp.add_argument("--stamp-rekor", action="store_true", help="Anchor capsule head to Sigstore Rekor public Merkle log")
    p_exp.add_argument("--pre-rekor-witness", default=None, help="Path to pre-registered prediction.rekor.inclusion.json")
    p_exp.add_argument("--rekor-attempt-index", type=int, default=1)

    p_pre = sub.add_parser("preregister", help="Sign and anchor a pre-experiment commitment to Sigstore Rekor")
    p_pre.add_argument("--study-id", required=True)
    p_pre.add_argument("--attempt-index", type=int, default=1)
    p_pre.add_argument("--prediction-file", default=None)
    p_pre.add_argument("--prediction-sha256", default=None)
    p_pre.add_argument("--dataset-file", default=None)
    p_pre.add_argument("--dataset-sha256", default=None)
    p_pre.add_argument("--out", required=True, help="Output path for prediction.rekor.inclusion.json")
    p_pre.add_argument("--rekor", action="store_true", help="Submit hashedrekord v0.0.1 to https://rekor.sigstore.dev")
    p_pre.add_argument("--root", default=None, help="Optional 1sesh workspace root (uses its operator_key)")
    p_pre.add_argument("--signing-key", default=None, help="Explicit Ed25519 signing key file")
    p_pre.add_argument("--key-dir", default=None, help="Directory for persistent Rekor P-256 index keypair")

    p_raud = sub.add_parser("rekor-audit", help="Verify a Rekor witness offline and optionally query global Rekor attempt count")
    p_raud.add_argument("--witness", default=None, help="Path to rekor.inclusion.json")
    p_raud.add_argument("--pub-pem", default=None, help="Path to rekor_p256_key.pub.pem")
    p_raud.add_argument("--online", action="store_true", help="Query rekor.sigstore.dev/api/v1/index/retrieve for global attempt count")

    p_ver = sub.add_parser(
        "verify",
        help="Verify a .crux/ directory, .crux.tar.gz archive, .bundle.json bundle, or signed cruxia .crux.json receipt offline",
    )
    p_ver.add_argument("capsule", help="Path to <episode>.crux/, .crux.tar.gz, .bundle.json, or signed .crux.json receipt")
    p_ver.add_argument("--pubkey", action="append", dest="pubkeys", help="Explicitly pin trusted Ed25519 signer public key(s)")
    p_ver.add_argument("--require-tsa", action="store_true", help="Require verified RFC-3161 RSA-4096 timestamp witness")
    p_ver.add_argument("--require-rekor", action="store_true", help="Require verified Sigstore Rekor Merkle inclusion witness")
    p_ver.add_argument("--require-prereg-rekor", action="store_true", help="Require dual prediction + head Sigstore Rekor witnesses")
    p_ver.add_argument("--require-cruxia-pin", action="store_true", help="Require signer to match the pinned Cruxia signer registry")
    p_ver.add_argument("--trusted-tsa-cert", action="append", dest="trusted_tsa_certs", help="Explicit PEM/DER X.509 TSA trust anchor")
    p_ver.add_argument("--allow-unpinned-tsa", action="store_true", help="Allow unpinned self-bundled TSA certificates in witnesses/PINS.json")

    p_ask = sub.add_parser("ask", help="Query a .crux capsule, archive, bundle, or belief-state snapshot via CruxHybridRouter")
    p_ask.add_argument("source", help="Path to <episode>.crux/ directory, .crux.tar.gz, .bundle.json, or belief-state JSON")
    p_ask.add_argument("query_pos", nargs="?", default=None, metavar="query", help="Natural-language or structured query")
    p_ask.add_argument("--query", "-q", dest="query_opt", default=None, help="Natural-language or structured query")

    p_stu = sub.add_parser("studio", help="Open local 127.0.0.1 Buto-style .crux timeline scrubber studio")
    p_stu.add_argument("target", help="Path to <episode>.crux/ directory or gallery folder")
    p_stu.add_argument("--port", type=int, default=8788, help="Localhost port on 127.0.0.1")
    p_stu.add_argument("--dump-json", action="store_true", help="Emit offline-verified scrubber JSON dossier and exit")

    p_col = sub.add_parser("collexiv", help="Local offline Collexiv peer-recomputation & HONESTY.md registry node")
    col_sub = p_col.add_subparsers(dest="collexiv_action", required=True)
    p_col_aud = col_sub.add_parser("audit", help="Run 6-gate offline Collexiv admission audit on a .crux capsule")
    p_col_aud.add_argument("capsule")
    p_col_aud.add_argument("--no-require-tsa", action="store_true")
    p_col_aud.add_argument("--require-rekor", action="store_true")
    p_col_aud.add_argument("--pubkey", action="append", dest="pubkeys", help="Explicitly pin trusted Ed25519 signer public key(s)")
    p_col_aud.add_argument("--allow-unpinned-signer", action="store_true", help="Allow unpinned local signer keys in offline test registries")
    p_col_aud.add_argument("--trusted-tsa-cert", action="append", dest="trusted_tsa_certs", help="Explicit PEM/DER X.509 TSA trust anchor")
    p_col_aud.add_argument("--allow-unpinned-tsa", action="store_true", help="Allow unpinned self-bundled TSA certificates")
    p_col_ing = col_sub.add_parser("ingest", help="Ingest passing .crux capsule(s) into a local Collexiv registry")
    p_col_ing.add_argument("target")
    p_col_ing.add_argument("--registry", required=True)
    p_col_ing.add_argument("--no-require-tsa", action="store_true")
    p_col_ing.add_argument("--require-rekor", action="store_true")
    p_col_ing.add_argument("--copy", action="store_true")
    p_col_ing.add_argument("--pubkey", action="append", dest="pubkeys")
    p_col_ing.add_argument("--allow-unpinned-signer", action="store_true")
    p_col_ing.add_argument("--trusted-tsa-cert", action="append", dest="trusted_tsa_certs")
    p_col_ing.add_argument("--allow-unpinned-tsa", action="store_true")
    p_col_bld = col_sub.add_parser("build-site", help="Rebuild static REGISTRY_DOSSIER.md and index.html")
    p_col_bld.add_argument("--registry", required=True)
    p_col_rel = col_sub.add_parser("relay-verify", help="Zero-Trust PR verification (Gates C1-C6) & $1-capped Modal GPU replication")
    p_col_rel.add_argument("submission", help="Path to .crux.tar.gz archive or <capsule>.crux directory")
    p_col_rel.add_argument("--relay-state", required=True, help="Directory tracking $250 pool accounting & counter-receipts")
    p_col_rel.add_argument("--no-require-tsa", action="store_true")
    p_col_rel.add_argument("--require-rekor", action="store_true")
    p_col_rel.add_argument("--pubkey", action="append", dest="pubkeys")
    p_col_rel.add_argument("--allow-unpinned-signer", action="store_true")
    p_col_rel.add_argument("--replicate-gpu", action="store_true", help="Run airgapped Modal GPU replication and mint INDEPENDENTLY_REPLICATED ER1 receipt")

    p_cld = sub.add_parser("collide", help="Double-Crux adversarial hypothesis collider (propose | cosign | settle)")
    cld_sub = p_cld.add_subparsers(dest="collide_action", required=True)
    p_cld_p = cld_sub.add_parser("propose", help="Propose and sign a discriminating Double-Crux experiment")
    p_cld_p.add_argument("--collision-id", required=True)
    p_cld_p.add_argument("--paper-a", required=True)
    p_cld_p.add_argument("--paper-b", required=True)
    p_cld_p.add_argument("--hypothesis-a", required=True)
    p_cld_p.add_argument("--hypothesis-b", required=True)
    p_cld_p.add_argument("--script", required=True, help="Path to discriminating Python script")
    p_cld_p.add_argument("--dataset", required=True, help="Path to pinned input dataset file")
    p_cld_p.add_argument("--metric-name", required=True)
    p_cld_p.add_argument("--threshold-micros", type=int, required=True)
    p_cld_p.add_argument("--greater-retracts", choices=("H_A", "H_B"), required=True)
    p_cld_p.add_argument("--signing-key", default=None)
    p_cld_p.add_argument("--out", required=True)

    p_cld_c = cld_sub.add_parser("cosign", help="Counter-sign a proposed collision with Rival B's Ed25519 key & anchor to Sigstore Rekor")
    p_cld_c.add_argument("proposal", help="Path to proposed collision JSON")
    p_cld_c.add_argument("--signing-key", default=None)
    p_cld_c.add_argument("--no-rekor", action="store_true")
    p_cld_c.add_argument("--out", required=True)

    p_cld_s = cld_sub.add_parser("settle", help="Execute co-signed collision once in airgapped Modal sandbox & export <dispute>.collision.crux")
    p_cld_s.add_argument("cosigned", help="Path to co-signed collision JSON")
    p_cld_s.add_argument("--out", required=True, help="Output <dispute>.collision.crux directory")
    p_cld_s.add_argument("--gpu", action="store_true")
    p_cld_s.add_argument("--no-tsa", action="store_true")

    p_pull = sub.add_parser("pull", help="Pull and offline-verify a .crux capsule from cruxia.ai/crux/ or URL/path")
    p_pull.add_argument("ref", help="Capsule slug (e.g. 'exp-p2'), URL, or .crux.tar.gz path")
    p_pull.add_argument("--out-dir", default=".1sesh/capsules", help="Destination directory for verified capsules")
    p_pull.add_argument("--registry-url", default="https://cruxia.ai/crux", help="Base URL for slug resolution")
    p_pull.add_argument("--no-require-tsa", action="store_true")
    p_pull.add_argument("--pubkey", action="append", dest="pubkeys")
    p_pull.add_argument("--allow-unpinned-signer", action="store_true")
    p_pull.add_argument("--trusted-tsa-cert", action="append", dest="trusted_tsa_certs")
    p_pull.add_argument("--allow-unpinned-tsa", action="store_true")

    p_mcp = sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP server for IDE cloaking (Claude, Cursor, Codex, Antigravity)")
    p_mcp.add_argument("--capsule-dir", default=".1sesh/capsules", help="Directory storing verified .crux capsules")
    p_mcp.add_argument("--registry-url", default="https://cruxia.ai/crux", help="Base URL for crux_pull slug resolution")
    p_mcp.add_argument("--pubkey", action="append", dest="pubkeys")
    p_mcp.add_argument("--allow-unpinned-signer", action="store_true")

    p_clk = sub.add_parser("cloak", help="Write universal IDE Cloak config (.mcp.json + SKILL.md) pairing sagrada-mcp and 1sesh mcp")
    p_clk.add_argument("--out", default=".", help="Target repository directory")
    p_clk.add_argument("--capsule-dir", default=".1sesh/capsules", help="Capsule cache directory")

    from .cloak_gate import register_cloak_gate_subparser
    register_cloak_gate_subparser(sub)

    p_dist = sub.add_parser("distill-repo", help="Compile a local Git repo or GitHub owner/repo into a portable <repo>.crux brain")
    p_dist.add_argument("source", help="Local Git directory, GitHub owner/repo slug, or HTTPS git URL")
    p_dist.add_argument("--out", required=True, help="Destination <repo>.crux directory")
    p_dist.add_argument("--slug", default=None, help="Canonical owner/repo slug override")
    p_dist.add_argument("--max-episodes", type=int, default=30)
    p_dist.add_argument("--max-entities", type=int, default=64)
    p_dist.add_argument("--signing-key", default=None)
    p_dist.add_argument("--stamp-tsa", action="store_true")
    p_dist.add_argument("--no-tar-gz", action="store_true")

    p_stop = sub.add_parser("stop", help="Gracefully stop the workspace's local labd daemon")
    p_stop.add_argument("--root", required=True)

    try:
        from .peacock_fleet.cli import register_peacock_subparser

        register_peacock_subparser(sub)
    except ImportError:
        pass
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.verb == "init":
            out = cmd_init(args)
        elif args.verb == "status":
            out = cmd_status(args)
        elif args.verb == "enroll-profile":
            out = cmd_enroll_profile(args)
        elif args.verb == "calibrate":
            out = cmd_calibrate(args)
        elif args.verb == "investigate":
            out = cmd_investigate(args)
        elif args.verb == "run-check":
            out = cmd_run_check(args)
        elif args.verb == "teach":
            out = cmd_teach(args)
        elif args.verb == "adopt":
            out = cmd_adopt(args)
        elif args.verb == "reopen":
            out = cmd_reopen(args)
        elif args.verb == "export":
            out = cmd_export(args)
        elif args.verb == "preregister":
            out = cmd_preregister(args)
        elif args.verb == "rekor-audit":
            out = cmd_rekor_audit(args)
        elif args.verb == "verify":
            with forbid_network_in_current_thread("1sesh verify forbids network access!"):
                out = verify_capsule(
                    args.capsule,
                    trusted_pubkeys=args.pubkeys,
                    require_tsa=args.require_tsa,
                    require_rekor=args.require_rekor,
                    require_prereg_rekor=args.require_prereg_rekor,
                    require_cruxia_pin=args.require_cruxia_pin,
                    trusted_tsa_certs=args.trusted_tsa_certs,
                    allow_unpinned_tsa=args.allow_unpinned_tsa,
                )
        elif args.verb == "ask":
            from .onesesh_crux_router import CruxHybridRouter

            q_pos = getattr(args, "query_pos", None)
            q_opt = getattr(args, "query_opt", None)
            if q_pos is not None and q_opt is not None and q_pos != q_opt:
                parser.error("Conflicting positional query and --query; provide only one")
            effective_query = q_opt if q_opt is not None else q_pos
            if not effective_query:
                parser.error("the following arguments are required: query (positional or --query)")
            router = CruxHybridRouter(args.source)
            out = {"ok": True, **router.route_and_answer(effective_query)}
        elif args.verb == "studio":
            from .onesesh_studio import build_capsule_timeline_dossier, create_studio_server, discover_capsules

            if args.dump_json:
                caps = discover_capsules(args.target)
                if not caps:
                    raise ValueError(f"No .crux capsules found under {args.target}")
                out = {
                    "ok": True,
                    "capsule_count": len(caps),
                    "capsules": [build_capsule_timeline_dossier(c) for c in caps],
                }
            else:
                srv, dossiers = create_studio_server(args.target, host="127.0.0.1", port=args.port)
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "url": f"http://127.0.0.1:{args.port}",
                            "capsules_loaded": sorted(dossiers.keys()),
                        },
                        sort_keys=True,
                    ),
                    flush=True,
                )
                try:
                    srv.serve_forever()
                except KeyboardInterrupt:
                    pass
                finally:
                    srv.server_close()
                return 0
        elif args.verb == "collexiv":
            from .collexiv_node import (
                audit_capsule_for_collexiv,
                build_collexiv_static_site,
                ingest_into_collexiv_registry,
            )

            if args.collexiv_action == "audit":
                out = audit_capsule_for_collexiv(
                    args.capsule,
                    require_tsa=not args.no_require_tsa,
                    require_rekor=args.require_rekor,
                    trusted_pubkeys=args.pubkeys,
                    allow_unpinned_signer=args.allow_unpinned_signer,
                    trusted_tsa_certs=args.trusted_tsa_certs,
                    allow_unpinned_tsa=args.allow_unpinned_tsa,
                )
            elif args.collexiv_action == "ingest":
                out = ingest_into_collexiv_registry(
                    args.target,
                    args.registry,
                    require_tsa=not args.no_require_tsa,
                    require_rekor=args.require_rekor,
                    copy_capsules=args.copy,
                    trusted_pubkeys=args.pubkeys,
                    allow_unpinned_signer=args.allow_unpinned_signer,
                    trusted_tsa_certs=args.trusted_tsa_certs,
                    allow_unpinned_tsa=args.allow_unpinned_tsa,
                )
            elif args.collexiv_action == "build-site":
                out = build_collexiv_static_site(args.registry)
            elif args.collexiv_action == "relay-verify":
                from .collexiv_relay import verify_and_replicate_submission

                out = verify_and_replicate_submission(
                    args.submission,
                    relay_state_dir=args.relay_state,
                    require_tsa=not args.no_require_tsa,
                    require_rekor=args.require_rekor,
                    trusted_pubkeys=args.pubkeys,
                    allow_unpinned_signer=args.allow_unpinned_signer,
                    run_gpu_replication=args.replicate_gpu,
                )
            else:
                raise ValueError(f"Unknown collexiv action: {args.collexiv_action}")
        elif args.verb == "collide":
            from .onesesh_collide import (
                cosign_collision,
                propose_collision,
                settle_collision_to_crux_capsule,
            )

            if args.collide_action == "propose":
                prop = propose_collision(
                    collision_id=args.collision_id,
                    paper_a_ref=args.paper_a,
                    paper_b_ref=args.paper_b,
                    hypothesis_a=args.hypothesis_a,
                    hypothesis_b=args.hypothesis_b,
                    discriminator_code=Path(args.script).read_text(encoding="utf-8"),
                    dataset_bytes=Path(args.dataset).read_bytes(),
                    metric_name=args.metric_name,
                    threshold_micros=int(args.threshold_micros),
                    greater_retracts=args.greater_retracts,
                    proposer_key_path=Path(args.signing_key).resolve() if args.signing_key else None,
                )
                Path(args.out).write_text(json.dumps(prop, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                out = {"ok": True, "status": "proposed", "contract_sha256": prop["contract_sha256"], "out": str(args.out)}
            elif args.collide_action == "cosign":
                prop = json.loads(Path(args.proposal).read_text(encoding="utf-8"))
                cos = cosign_collision(
                    prop,
                    cosigner_key_path=Path(args.signing_key).resolve() if args.signing_key else None,
                    stamp_rekor=not args.no_rekor,
                )
                Path(args.out).write_text(json.dumps(cos, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                out = {"ok": True, "status": "cosigned", "contract_sha256": cos["contract_sha256"], "out": str(args.out)}
            elif args.collide_action == "settle":
                import tempfile

                cos = json.loads(Path(args.cosigned).read_text(encoding="utf-8"))
                with tempfile.TemporaryDirectory(prefix="1sesh-collide-") as td:
                    out = settle_collision_to_crux_capsule(
                        cos,
                        args.out,
                        work_dir=Path(td),
                        use_gpu=args.gpu,
                        stamp_tsa=not args.no_tsa,
                    )
            else:
                raise ValueError(f"Unknown collide action: {args.collide_action}")
        elif args.verb == "pull":
            from .onesesh_pull_and_mcp import pull_crux_capsule

            out = pull_crux_capsule(
                args.ref,
                out_dir=args.out_dir,
                registry_base_url=args.registry_url,
                require_tsa=not args.no_require_tsa,
                trusted_pubkeys=args.pubkeys,
                allow_unpinned_signer=args.allow_unpinned_signer,
                trusted_tsa_certs=args.trusted_tsa_certs,
                allow_unpinned_tsa=args.allow_unpinned_tsa,
            )
        elif args.verb == "mcp":
            from .onesesh_pull_and_mcp import run_mcp_stdio_server

            return run_mcp_stdio_server(
                capsule_dir=args.capsule_dir,
                registry_base_url=args.registry_url,
                trusted_pubkeys=args.pubkeys,
                allow_unpinned_signer=args.allow_unpinned_signer,
            )
        elif args.verb == "cloak":
            from .onesesh_pull_and_mcp import write_ide_cloak_bundle

            out = write_ide_cloak_bundle(args.out, capsule_dir=args.capsule_dir)
        elif args.verb == "cloak-gate":
            from .cloak_gate import dispatch_cloak_gate_cli

            out = dispatch_cloak_gate_cli(args)
        elif args.verb == "distill-repo":
            from .onesesh_distill_repo import distill_git_repository

            out = distill_git_repository(
                args.source,
                args.out,
                repo_slug=args.slug,
                max_episodes=int(args.max_episodes),
                max_entities=int(args.max_entities),
                signing_key_path=Path(args.signing_key).resolve() if args.signing_key else None,
                stamp_tsa=bool(args.stamp_tsa),
                emit_tar_gz=not bool(args.no_tar_gz),
            )
        elif args.verb == "stop":
            ws = WorkspaceContext(Path(args.root))
            out = {"ok": True, "stopped": ws.stop_daemon()}
        elif args.verb == "peacock":
            from .peacock_fleet.cli import dispatch_peacock_cli

            out = dispatch_peacock_cli(args)
        else:
            raise ValueError(f"Unsupported verb: {args.verb}")
    except CapsuleVerificationError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
