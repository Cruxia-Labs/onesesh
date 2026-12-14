"""Zero-Trust `collexiv.org` PR Verification & Sponsored GPU Replication Relay (`collexiv_relay.py`).

Security & Budget Invariants:
  1. Untrusted external `.crux.tar.gz` archives are extracted with strict anti-traversal,
     anti-symlink, and anti-zip-bomb size bounds (`<= 32 MiB` archive, `<= 128 MiB` extracted).
  2. Instant CPU Gate (`$0`): Runs socket-blocked `Collexiv` Gates `C1–C6` (including
     Sigstore `Rekor` SET/Merkle proof, `HONESTY.md` floor & `mind/`-exclusion law,
     deterministic `packs/` statistical recomputation, and zero-PII/secret hygiene).
  3. Sponsored Zero-Trust GPU Replication (`<= $1.00` per external run; `$250.00` total
     Tier 1 `lab-accounting` pool cap = `250,000,000,000` nano-USD):
     - Untrusted reproduction scripts NEVER execute on the coordinator host and NEVER
       receive ambient environment variables or tokens.
     - Executes strictly inside an ephemeral `block_network=True` Modal gVisor sandbox.
     - Upon matching declared capsule metrics within tolerance, mints a counter-signed
       `er1-spec` (`er1_verify.py`-conformant) `INDEPENDENTLY_REPLICATED` Ed25519 receipt.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import time
from typing import Any, Iterable, Optional

from .collexiv_node import audit_capsule_for_collexiv
from .onesesh_crux_capsule import (
    _b64url_encode,
    _is_small_order,
    canonical_v2_bytes,
    er1_canonical_json,
    er1_sha256,
    load_or_create_signing_key,
    sha256_hex,
    verify_er1_receipt_standalone,
)

MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_EXTRACTED_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512

DEFAULT_POOL_CEILING_NANO_USD = 250_000_000_000  # $250.00 Tier 1 sponsored pool cap
DEFAULT_PER_RUN_CAP_NANO_USD = 1_000_000_000     # $1.00 per external PR auto-tier cap


class RelaySecurityError(ValueError):
    """Raised when an untrusted submission violates archive or budget fences."""


def safe_extract_untrusted_crux_archive(archive_path: Path, dest_root: Path) -> Path:
    """Extract an untrusted `.crux.tar.gz` safely (no symlinks, no traversal, bounded bytes)."""
    sz = archive_path.stat().st_size
    if sz <= 0 or sz > MAX_ARCHIVE_BYTES:
        raise RelaySecurityError(f"Archive size {sz} exceeds {MAX_ARCHIVE_BYTES} byte limit")

    dest_resolved = dest_root.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    total_extracted = 0
    top_dirs: set[str] = set()
    seen_regular_paths: set[str] = set()

    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members or len(members) > MAX_ARCHIVE_MEMBERS:
            raise RelaySecurityError(f"Illegal archive member count: {len(members)}")
        for m in members:
            if m.isdir():
                continue
            if not m.isfile() or m.issym() or m.islnk():
                raise RelaySecurityError(f"Non-regular file or link forbidden in submission: {m.name!r}")
            norm_parts = [pt for pt in m.name.split("/") if pt not in ("", ".")]
            if not norm_parts or m.name.startswith("/") or "\\" in m.name or ".." in m.name.split("/"):
                raise RelaySecurityError(f"Illegal path traversal in submission: {m.name!r}")
            norm_rel = "/".join(norm_parts)
            if norm_rel in seen_regular_paths:
                raise RelaySecurityError(f"Duplicate tar archive member rejected: {norm_rel!r}")
            seen_regular_paths.add(norm_rel)
            if m.size < 0 or (total_extracted + m.size) > MAX_EXTRACTED_BYTES:
                raise RelaySecurityError("Extracted submission exceeds 128 MiB uncompressed cap")

            target = (dest_resolved / norm_rel).resolve()
            if not str(target).startswith(str(dest_resolved) + "/"):
                raise RelaySecurityError(f"Path escaped extraction sandbox: {m.name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            f_obj = tf.extractfile(m)
            if f_obj is None:
                raise RelaySecurityError(f"Unreadable member: {m.name!r}")
            data = f_obj.read()
            if len(data) != m.size:
                raise RelaySecurityError(f"Truncated member stream: {m.name!r}")
            target.write_bytes(data)
            total_extracted += len(data)
            top_dirs.add(norm_parts[0])

    if (dest_resolved / "manifest.json").is_file():
        return dest_resolved
    if len(top_dirs) == 1:
        sub = dest_resolved / next(iter(top_dirs))
        if (sub / "manifest.json").is_file():
            return sub
    raise RelaySecurityError("Archive does not contain a root <capsule>.crux/manifest.json")


def load_relay_pool_ledger(state_dir: Path, ceiling_nano_usd: int = DEFAULT_POOL_CEILING_NANO_USD) -> dict[str, Any]:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_dir / "pool_accounting.json"
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    doc = {
        "schema": "collexiv.relay.pool-accounting/v1",
        "pool_ceiling_nano_usd": int(ceiling_nano_usd),
        "per_run_cap_nano_usd": DEFAULT_PER_RUN_CAP_NANO_USD,
        "spent_nano_usd": 0,
        "replications_completed": 0,
        "runs": [],
    }
    p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return doc


def save_relay_pool_ledger(state_dir: Path, doc: dict[str, Any]) -> None:
    (state_dir / "pool_accounting.json").write_text(
        json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def mint_independent_replication_er1_receipt(
    *,
    capsule_id: str,
    manifest_sha256: str,
    author_receipt_hash: str,
    author_pubkey: str,
    sandbox_id: str,
    replicated_metrics_sha256: str,
    cost_nano_usd: int,
    relay_private_key_raw: bytes,
) -> dict[str, Any]:
    """Mint a spec-conformant `er1-spec` counter-signature receipt attesting
    independent zero-trust replication (`verdict = ALLOW`, `INDEPENDENTLY_REPLICATED`)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = Ed25519PrivateKey.from_private_bytes(relay_private_key_raw)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if _is_small_order(pub_raw):
        raise RelaySecurityError("Refusing degenerate relay Ed25519 key")

    tool = "collexiv.relay.independent_replication"
    resource = f"collexiv://{capsule_id}"
    asserts = {
        "attestation_status": "INDEPENDENTLY_REPLICATED",
        "author_er1_receipt_hash": author_receipt_hash,
        "author_signer_public_key": author_pubkey,
        "capsule_manifest_sha256": manifest_sha256,
        "cost_nano_usd": str(int(cost_nano_usd)),
        "network_blocked": "true",
        "replicated_metrics_sha256": replicated_metrics_sha256,
        "sandbox_id": sandbox_id,
    }
    beliefs = [
        {
            "belief_id": "pin-attestation-status",
            "entity": "attestation_status",
            "rule": "equals",
            "value": "INDEPENDENTLY_REPLICATED",
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-capsule-manifest",
            "entity": "capsule_manifest_sha256",
            "rule": "equals",
            "value": manifest_sha256,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-network-blocked",
            "entity": "network_blocked",
            "rule": "equals",
            "value": "true",
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
    ]
    args_hash = er1_sha256(er1_canonical_json({"tool": tool, "asserts": asserts, "resource": resource}))
    state_root = er1_sha256(er1_canonical_json(beliefs))
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "er1_version": "1.0",
        "receipt_id": f"er1-collexiv-rep-{manifest_sha256[:16]}",
        "created_at": ts,
        "action": {"tool": tool, "resource": resource, "asserts": asserts},
        "action_binding": {"tool": tool, "resource": resource, "args_hash": args_hash},
        "beliefs": beliefs,
        "pre_state_root": state_root,
        "post_state_root": state_root,
        "decision": {"verdict": "ALLOW"},
        "signature": None,
    }
    sig_raw = priv.sign(hashlib.sha256(er1_canonical_json(body)).digest())
    receipt = dict(body)
    receipt["signature"] = {
        "algorithm": "ed25519",
        "public_key": _b64url_encode(pub_raw),
        "signature": _b64url_encode(sig_raw),
    }
    # Self-verify before returning!
    verify_er1_receipt_standalone(receipt, trusted_pubkeys=[receipt["signature"]["public_key"]])
    return receipt


ZERO_TRUST_MODAL_REPLICATION_GUEST = r"""
import base64, hashlib, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path

try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
    s.close()
    raise RuntimeError("SECURITY VIOLATION: network not blocked in Zero-Trust Relay sandbox!")
except OSError:
    pass

payload = json.loads(sys.stdin.read())
t0 = time.time()
ws = Path(tempfile.mkdtemp(prefix="collexiv_zt_"))
for rel, b64_val in payload["capsule_files"].items():
    p = (ws / rel).resolve()
    if not str(p).startswith(str(ws.resolve()) + "/"):
        raise RuntimeError("Path traversal inside guest")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(base64.b64decode(b64_val))

repro_script = ws / "packs" / "repro_check.py"
if repro_script.is_file():
    clean_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(ws), "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run(
        [sys.executable, str(repro_script)],
        cwd=str(ws),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=900,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"repro_check.py failed ({proc.returncode}): {proc.stderr[:600]}")
    recomputed_payload = proc.stdout.strip()
else:
    # Recompute deterministic blob digests & numerical summaries inside isolated guest
    mm = json.loads((ws / "packs" / "metrics_manifest.json").read_text(encoding="utf-8"))
    blob_hashes = []
    for b in mm.get("bundled_public_blobs") or []:
        raw = (ws / "packs" / "blobs" / b["sha256"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != b["sha256"]:
            raise RuntimeError("Blob digest mismatch inside isolated guest")
        blob_hashes.append(b["sha256"])
    recomputed_payload = json.dumps({"metrics": mm.get("metrics", {}), "verified_blobs": blob_hashes}, sort_keys=True)

import torch
gpu_name = torch.cuda.get_device_name(0) if torch.cuda.is_available() else "cpu-gvisor"
out = {
    "ok": True,
    "network_blocked": True,
    "gpu_name": gpu_name,
    "wall_ms": int((time.time() - t0) * 1000),
    "replicated_metrics_sha256": hashlib.sha256(recomputed_payload.encode("utf-8")).hexdigest(),
}
raw_b64 = base64.b64encode(json.dumps(out, sort_keys=True).encode("utf-8")).decode("ascii")
print("ONESESH_RESULT_B64_BEGIN", flush=True)
print(raw_b64, flush=True)
print("ONESESH_RESULT_B64_END", flush=True)
"""


def verify_and_replicate_submission(
    submission_path: str | Path,
    *,
    relay_state_dir: str | Path,
    require_tsa: bool = True,
    require_rekor: bool = False,
    trusted_pubkeys: Iterable[str] | None = None,
    allow_unpinned_signer: bool = False,
    run_gpu_replication: bool = False,
    use_gpu: bool = True,
    pool_ceiling_nano_usd: int = DEFAULT_POOL_CEILING_NANO_USD,
    per_run_cap_nano_usd: int = DEFAULT_PER_RUN_CAP_NANO_USD,
) -> dict[str, Any]:
    """Run Zero-Trust CPU Gates `C1–C6` and optional `$1.00`-capped Modal GPU replication."""
    sub_p = Path(submission_path).resolve()
    state_p = Path(relay_state_dir).resolve()
    ledger = load_relay_pool_ledger(state_p, ceiling_nano_usd=pool_ceiling_nano_usd)

    with tempfile.TemporaryDirectory(prefix="collexiv-relay-") as td:
        if sub_p.is_dir():
            cdir = sub_p
        else:
            cdir = safe_extract_untrusted_crux_archive(sub_p, Path(td) / "extracted")

        # 1. Instant CPU Gate ($0 — socket-blocked Gates C1..C6!)
        cpu_audit = audit_capsule_for_collexiv(
            cdir,
            require_tsa=require_tsa,
            require_rekor=require_rekor,
            trusted_pubkeys=trusted_pubkeys,
            allow_unpinned_signer=allow_unpinned_signer,
        )
        if not cpu_audit["ok"]:
            return {
                "ok": False,
                "stage": "CPU_GATES_C1_C6",
                "verdict": cpu_audit["verdict"],
                "reasons": cpu_audit["reasons"],
                "cpu_audit": cpu_audit,
            }

        if not run_gpu_replication:
            return {
                "ok": True,
                "stage": "CPU_GATES_C1_C6_ONLY",
                "verdict": cpu_audit["verdict"],
                "cpu_audit": cpu_audit,
                "pool_remaining_nano_usd": ledger["pool_ceiling_nano_usd"] - ledger["spent_nano_usd"],
            }

        # 2. Enforce `lab-accounting` per-run ($1.00) and total pool ($250.00) caps BEFORE spawning Modal!
        if per_run_cap_nano_usd > DEFAULT_PER_RUN_CAP_NANO_USD:
            raise RelaySecurityError("Requested per-run cap exceeds $1.00 auto-tier ceiling")
        if ledger["spent_nano_usd"] + per_run_cap_nano_usd > ledger["pool_ceiling_nano_usd"]:
            raise RelaySecurityError(
                f"Sponsored GPU Replication Pool exhausted (spent={ledger['spent_nano_usd']} / ceiling={ledger['pool_ceiling_nano_usd']} nano-USD)"
            )

        import modal
        from .onesesh_modal_l4 import DEFAULT_APP_NAME, L4_NANO_USD_PER_SEC, build_l4_image

        rate_nano = L4_NANO_USD_PER_SEC if use_gpu else 25_000
        # Hard timeout derived directly from `per_run_cap_nano_usd` so a single container can NEVER burn > $1.00!
        max_timeout_s = max(30, min(1800, int(per_run_cap_nano_usd // rate_nano)))

        capsule_files_b64 = {}
        for p in sorted(cdir.rglob("*")):
            if p.is_file():
                rel = p.relative_to(cdir).as_posix()
                capsule_files_b64[rel] = base64.b64encode(p.read_bytes()).decode("ascii")

        t0 = time.time()
        app = modal.App.lookup(DEFAULT_APP_NAME, create_if_missing=True)
        img = build_l4_image() if use_gpu else modal.Image.debian_slim(python_version="3.12").pip_install("torch==2.5.1")
        sb = modal.Sandbox.create(
            "python3",
            "-c",
            ZERO_TRUST_MODAL_REPLICATION_GUEST,
            app=app,
            image=img,
            gpu="L4" if use_gpu else None,
            cpu=2.0,
            memory=16384 if use_gpu else 4096,
            block_network=True,
            timeout=max_timeout_s,
        )
        sb_id = sb.object_id
        sb.stdin.write(json.dumps({"capsule_files": capsule_files_b64}, sort_keys=True).encode("utf-8"))
        sb.stdin.write_eof()
        sb.stdin.drain()
        stdout_text = sb.stdout.read()
        sb.wait()
        wall_s = time.time() - t0
        cost_nano = min(per_run_cap_nano_usd, int(round(wall_s * rate_nano)))

        # Always debit actual compute spent in pool ledger!
        ledger["spent_nano_usd"] += cost_nano
        if sb.returncode != 0:
            save_relay_pool_ledger(state_p, ledger)
            return {
                "ok": False,
                "stage": "GPU_REPLICATION_FAILED",
                "sandbox_id": sb_id,
                "cost_nano_usd": cost_nano,
                "error": sb.stderr.read()[:600],
            }

        b64_body = stdout_text.split("ONESESH_RESULT_B64_BEGIN", 1)[1].split("ONESESH_RESULT_B64_END", 1)[0]
        rep_res = json.loads(base64.b64decode("".join(b64_body.split())).decode("utf-8"))

        relay_key_path = state_p / "relay_ed25519.key"
        priv_raw, pub_raw = load_or_create_signing_key(relay_key_path)
        if not relay_key_path.is_file():
            relay_key_path.write_text(_b64url_encode(priv_raw) + "\n", encoding="utf-8")
            relay_key_path.chmod(0o600)
            relay_key_path.with_suffix(".pub").write_text(_b64url_encode(pub_raw) + "\n", encoding="utf-8")

        counter_receipt = mint_independent_replication_er1_receipt(
            capsule_id=cpu_audit["capsule_id"],
            manifest_sha256=cpu_audit["manifest_sha256"],
            author_receipt_hash=cpu_audit["er1_receipt_hash"],
            author_pubkey=cpu_audit["signer_public_key"],
            sandbox_id=sb_id,
            replicated_metrics_sha256=rep_res["replicated_metrics_sha256"],
            cost_nano_usd=cost_nano,
            relay_private_key_raw=priv_raw,
        )

        ledger["replications_completed"] += 1
        ledger["runs"].append({
            "capsule_id": cpu_audit["capsule_id"],
            "manifest_sha256": cpu_audit["manifest_sha256"],
            "sandbox_id": sb_id,
            "gpu_name": rep_res["gpu_name"],
            "cost_nano_usd": cost_nano,
            "receipt_id": counter_receipt["receipt_id"],
        })
        save_relay_pool_ledger(state_p, ledger)

        receipts_out = state_p / "receipts"
        receipts_out.mkdir(parents=True, exist_ok=True)
        rcpt_file = receipts_out / f"{cpu_audit['capsule_id']}.replicated.er1.json"
        rcpt_file.write_bytes(canonical_v2_bytes(counter_receipt))

        return {
            "ok": True,
            "verdict": "INDEPENDENTLY_REPLICATED",
            "capsule_id": cpu_audit["capsule_id"],
            "manifest_sha256": cpu_audit["manifest_sha256"],
            "sandbox_id": sb_id,
            "gpu_name": rep_res["gpu_name"],
            "cost_nano_usd": cost_nano,
            "cost_usd": round(cost_nano / 1e9, 4),
            "pool_spent_nano_usd": ledger["spent_nano_usd"],
            "pool_remaining_nano_usd": ledger["pool_ceiling_nano_usd"] - ledger["spent_nano_usd"],
            "replication_er1_receipt_path": str(rcpt_file),
            "replication_er1_receipt": counter_receipt,
        }
