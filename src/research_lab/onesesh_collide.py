"""Double-Crux Adversarial Collider (`onesesh_collide.py` — `1sesh collide`).

Matches `lab-core::collision` (`onesesh.collision.contract/1`, `collision.{propose,cosign,settle}`):
  1. `propose_collision`: Agent A (representing `paper_a_ref` / `H_A`) signs a canonical
     discriminating experiment (`discriminator_python`, `dataset_bytes`, `metric_name`,
     `threshold_micros`, `greater_retracts`).
  2. `cosign_collision`: Agent B (`cosigner_ed25519_pubkey != proposer_ed25519_pubkey`,
     representing `paper_b_ref` / `H_B`) counter-signs the exact `contract_sha256` and
     anchors the co-signed contract to Linux Foundation Sigstore `Rekor` (`Attempt 1 of 1`)
     + DigiCert RFC-3161 TSA BEFORE any execution runs.
  3. `settle_collision`: Executes the co-signed Python/GPU discriminator ONCE inside an
     airgapped `block_network=True` Modal sandbox (`automatic_retries=0`), extracts
     `observed_metric_micros`, deterministically retracts the falsified claim
     (`observed > threshold => retract greater_retracts`), and exports a 6-Gate
     `Collexiv` `PEER_VERIFIED` & Browser-WebCrypto-verifiable `<dispute>.collision.crux`
     capsule (`causal_turns = 1`: `prediction < consume_start < result`).
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
import shutil
import time
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .onesesh_crux_capsule import (
    _b64url_decode_strict,
    _b64url_encode,
    canonical_v2_bytes,
    export_capsule,
    load_or_create_signing_key,
    sha256_hex,
)
from .onesesh_rekor_witness import stamp_rekor_precommitment, verify_rekor_witness_offline

COLLISION_CONTRACT_SCHEMA = "onesesh.collision.contract/1"
COLLISION_BUNDLE_SCHEMA = "onesesh.collision.bundle/1"


def _ed25519_sign_canonical(priv_raw: bytes, obj: dict[str, Any]) -> tuple[str, str]:
    priv = Ed25519PrivateKey.from_private_bytes(priv_raw)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig_raw = priv.sign(canonical_v2_bytes(obj))
    return _b64url_encode(pub_raw), _b64url_encode(sig_raw)


def _ed25519_verify_canonical(pub_b64: str, sig_b64: str, obj: dict[str, Any]) -> None:
    pub_raw = _b64url_decode_strict(pub_b64, 32)
    sig_raw = _b64url_decode_strict(sig_b64, 64)
    Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, canonical_v2_bytes(obj))


def compute_falsification(threshold_micros: int, greater_retracts: str, observed_metric_micros: int) -> tuple[str, str]:
    if greater_retracts not in ("H_A", "H_B"):
        raise ValueError("greater_retracts must be 'H_A' or 'H_B'")
    is_greater = int(observed_metric_micros) > int(threshold_micros)
    retract_b = is_greater if greater_retracts == "H_B" else (not is_greater)
    return ("H_B", "H_A") if retract_b else ("H_A", "H_B")


def propose_collision(
    *,
    collision_id: str,
    paper_a_ref: str,
    paper_b_ref: str,
    hypothesis_a: str,
    hypothesis_b: str,
    discriminator_code: str,
    dataset_bytes: bytes,
    metric_name: str,
    threshold_micros: int,
    greater_retracts: str,
    proposer_key_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Step 1 (`collision.propose`): Rival A proposes and signs a Double-Crux discriminator."""
    if paper_a_ref == paper_b_ref:
        raise ValueError("paper_a_ref and paper_b_ref must be distinct")
    if greater_retracts not in ("H_A", "H_B"):
        raise ValueError("greater_retracts must be 'H_A' or 'H_B'")

    code_bytes = discriminator_code.encode("utf-8")
    spec = {
        "schema": COLLISION_CONTRACT_SCHEMA,
        "collision_id": collision_id,
        "paper_a_ref": paper_a_ref,
        "paper_b_ref": paper_b_ref,
        "hypothesis_a": hypothesis_a,
        "hypothesis_b": hypothesis_b,
        "discriminator_sha256": sha256_hex(code_bytes),
        "dataset_sha256": sha256_hex(dataset_bytes),
        "metric_name": metric_name,
        "threshold_micros": int(threshold_micros),
        "greater_retracts": greater_retracts,
    }
    contract_sha = sha256_hex(canonical_v2_bytes(spec))
    priv_a, _ = load_or_create_signing_key(proposer_key_path)
    pub_a_b64, sig_a_b64 = _ed25519_sign_canonical(priv_a, spec)
    return {
        "schema": COLLISION_BUNDLE_SCHEMA,
        "status": "proposed",
        "spec": spec,
        "contract_sha256": contract_sha,
        "proposer_ed25519_pubkey": pub_a_b64,
        "proposer_ed25519_sig": sig_a_b64,
        "cosigner_ed25519_pubkey": None,
        "cosigner_ed25519_sig": None,
        "discriminator_code": discriminator_code,
        "dataset_b64": base64.b64encode(dataset_bytes).decode("ascii"),
    }


def cosign_collision(
    proposal: dict[str, Any],
    *,
    cosigner_key_path: Optional[Path] = None,
    rekor_key_dir: Optional[Path] = None,
    stamp_rekor: bool = True,
    attempt_index: int = 1,
) -> dict[str, Any]:
    """Step 2 (`collision.cosign`): Rival B verifies Rival A's proposal, counter-signs with a
    distinct Ed25519 key, and optionally anchors the co-signed contract to Sigstore `Rekor`."""
    if proposal.get("status") != "proposed":
        raise ValueError("Collision must be in 'proposed' state to cosign")
    spec = proposal["spec"]
    expected_sha = sha256_hex(canonical_v2_bytes(spec))
    if proposal.get("contract_sha256") != expected_sha:
        raise ValueError("Proposal contract_sha256 mismatch")
    _ed25519_verify_canonical(
        proposal["proposer_ed25519_pubkey"],
        proposal["proposer_ed25519_sig"],
        spec,
    )

    priv_b, _ = load_or_create_signing_key(cosigner_key_path)
    pub_b_b64, sig_b_b64 = _ed25519_sign_canonical(priv_b, spec)
    if pub_b_b64 == proposal["proposer_ed25519_pubkey"]:
        raise ValueError("Adversarial collision requires distinct proposer and cosigner Ed25519 keys!")

    cosigned = dict(proposal)
    cosigned["status"] = "cosigned"
    cosigned["cosigner_ed25519_pubkey"] = pub_b_b64
    cosigned["cosigner_ed25519_sig"] = sig_b_b64

    if stamp_rekor:
        rk_dir = rekor_key_dir or (Path.home() / ".config" / "1sesh" / "collision_rekor_keys")
        rekor_doc = stamp_rekor_precommitment(
            study_id=spec["collision_id"],
            attempt_index=int(attempt_index),
            prediction_sha256=expected_sha,
            dataset_sha256=spec["dataset_sha256"],
            ed25519_priv_raw_or_b64=priv_b,
            key_dir=rk_dir,
        )
        cosigned["rekor_precommitment"] = rekor_doc
    return cosigned


def verify_cosigned_collision(bundle: dict[str, Any]) -> dict[str, Any]:
    """Verify both rival Ed25519 signatures, code/dataset SHA-256 digests, and offline Rekor witness."""
    spec = bundle["spec"]
    contract_sha = sha256_hex(canonical_v2_bytes(spec))
    if bundle.get("contract_sha256") != contract_sha:
        raise ValueError("contract_sha256 mismatch")
    if bundle.get("proposer_ed25519_pubkey") == bundle.get("cosigner_ed25519_pubkey"):
        raise ValueError("proposer and cosigner Ed25519 public keys must be distinct")
    _ed25519_verify_canonical(bundle["proposer_ed25519_pubkey"], bundle["proposer_ed25519_sig"], spec)
    _ed25519_verify_canonical(bundle["cosigner_ed25519_pubkey"], bundle["cosigner_ed25519_sig"], spec)

    code_bytes = bundle["discriminator_code"].encode("utf-8")
    data_bytes = base64.b64decode(bundle["dataset_b64"])
    if sha256_hex(code_bytes) != spec["discriminator_sha256"]:
        raise ValueError("discriminator_code SHA-256 does not match co-signed contract")
    if sha256_hex(data_bytes) != spec["dataset_sha256"]:
        raise ValueError("dataset_bytes SHA-256 does not match co-signed contract")

    rekor_ver = None
    if bundle.get("rekor_precommitment"):
        rekor_ver = verify_rekor_witness_offline(
            bundle["rekor_precommitment"],
            expected_prediction_sha256=contract_sha,
            expected_ed25519_pubkey=bundle["cosigner_ed25519_pubkey"],
        )
    return {
        "ok": True,
        "collision_id": spec["collision_id"],
        "contract_sha256": contract_sha,
        "proposer_ed25519_pubkey": bundle["proposer_ed25519_pubkey"],
        "cosigner_ed25519_pubkey": bundle["cosigner_ed25519_pubkey"],
        "rekor_verification": rekor_ver,
    }


COLLISION_MODAL_GUEST_RUNNER = r"""
import base64, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path

try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
    s.close()
    raise RuntimeError("SECURITY VIOLATION: network not blocked in collision sandbox!")
except OSError:
    pass

payload = json.loads(sys.stdin.read())
code_str = payload["discriminator_code"]
dataset_raw = base64.b64decode(payload["dataset_b64"])

t0 = time.time()
ws = Path(tempfile.mkdtemp(prefix="collide_ws_"))
(ws / "dataset.bin").write_bytes(dataset_raw)
(ws / "discriminator.py").write_text(code_str, encoding="utf-8")

proc = subprocess.run(
    [sys.executable, "discriminator.py", "dataset.bin"],
    cwd=str(ws),
    capture_output=True,
    text=True,
    timeout=600,
)
wall_ms = int((time.time() - t0) * 1000)
if proc.returncode != 0:
    raise RuntimeError(f"Discriminator exited {proc.returncode}: {proc.stderr[:800]}")

# Parse last JSON line containing `observed_metric_micros`
obs_obj = None
for ln in reversed([x.strip() for x in proc.stdout.splitlines() if x.strip()]):
    try:
        cand = json.loads(ln)
        if isinstance(cand, dict) and "observed_metric_micros" in cand:
            obs_obj = cand
            break
    except Exception:
        continue
if obs_obj is None:
    raise RuntimeError(f"Discriminator stdout missing JSON with observed_metric_micros: {proc.stdout[-500:]}")

out = {
    "network_blocked": True,
    "wall_ms": wall_ms,
    "observed_metric_micros": int(obs_obj["observed_metric_micros"]),
    "detail": obs_obj.get("detail", {}),
    "stdout_tail": proc.stdout[-1200:],
}
raw_b64 = base64.b64encode(json.dumps(out, sort_keys=True).encode("utf-8")).decode("ascii")
print("ONESESH_RESULT_B64_BEGIN", flush=True)
print(raw_b64, flush=True)
print("ONESESH_RESULT_B64_END", flush=True)
"""


def execute_collision_in_modal_sandbox(
    cosigned_bundle: dict[str, Any],
    *,
    use_gpu: bool = False,
    volumes: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    """Execute a verified co-signed discriminator once inside an airgapped `block_network=True`
    Modal sandbox (`automatic_retries=0`)."""
    import modal
    from .onesesh_modal_l4 import DEFAULT_APP_NAME, L4_NANO_USD_PER_SEC, build_l4_image

    verify_cosigned_collision(cosigned_bundle)
    t0 = time.time()
    app = modal.App.lookup(DEFAULT_APP_NAME, create_if_missing=True)
    img = build_l4_image() if use_gpu else modal.Image.debian_slim(python_version="3.12").pip_install("numpy==2.1.3", "scipy==1.14.1")
    vol_mounts = {
        mp: modal.Volume.from_name(vn, create_if_missing=False).read_only()
        for mp, vn in (volumes or {}).items()
    }
    sb = modal.Sandbox.create(
        "python3",
        "-c",
        COLLISION_MODAL_GUEST_RUNNER,
        app=app,
        image=img,
        gpu="L4" if use_gpu else None,
        cpu=4.0 if use_gpu else 2.0,
        memory=32768 if use_gpu else 4096,
        volumes=vol_mounts,
        block_network=True,
        timeout=900,
    )
    sb_id = sb.object_id
    raw_in = json.dumps(
        {
            "discriminator_code": cosigned_bundle["discriminator_code"],
            "dataset_b64": cosigned_bundle["dataset_b64"],
        },
        sort_keys=True,
    ).encode("utf-8")
    for off in range(0, len(raw_in), 262_144):
        sb.stdin.write(raw_in[off : off + 262_144])
        sb.stdin.drain()
    sb.stdin.write_eof()
    sb.stdin.drain()
    stdout_text = sb.stdout.read()
    sb.wait()
    wall_s = time.time() - t0
    if sb.returncode != 0:
        raise RuntimeError(f"Collision Modal sandbox {sb_id} failed ({sb.returncode}): {sb.stderr.read()}")

    b64_body = stdout_text.split("ONESESH_RESULT_B64_BEGIN", 1)[1].split("ONESESH_RESULT_B64_END", 1)[0]
    res = json.loads(base64.b64decode("".join(b64_body.split())).decode("utf-8"))
    rate_nano = L4_NANO_USD_PER_SEC if use_gpu else 25_000  # CPU ~$0.09/hr
    return {
        "sandbox_id": sb_id,
        "host_wall_ms": int(wall_s * 1000),
        "estimated_cost_nano_usd": int(round(wall_s * rate_nano)),
        "result": res,
    }


def settle_collision_to_crux_capsule(
    cosigned_bundle: dict[str, Any],
    output_capsule_dir: str | Path,
    *,
    work_dir: Path,
    execution_observation: Optional[dict[str, Any]] = None,
    use_gpu: bool = False,
    volumes: Optional[dict[str, str]] = None,
    stamp_tsa: bool = True,
    stamp_rekor_head: bool = False,
) -> dict[str, Any]:
    """Step 3 (`collision.settle`): Commit co-signed prediction -> consume -> Modal sandbox
    result in `1sesh` and export a 6-Gate `PEER_VERIFIED` `<dispute>.collision.crux` capsule."""
    from .onesesh_cli import WorkspaceContext, main as onesesh

    ver_info = verify_cosigned_collision(cosigned_bundle)
    spec = cosigned_bundle["spec"]
    cid = spec["collision_id"]
    out_cap = Path(output_capsule_dir).resolve()
    ws_root = work_dir / f"ws-{cid}"
    if ws_root.exists():
        try:
            onesesh(["stop", "--root", str(ws_root)])
        except Exception:
            pass
        shutil.rmtree(ws_root)
    if out_cap.exists():
        shutil.rmtree(out_cap)

    assert onesesh(["init", "--local", "--root", str(ws_root)]) == 0
    # If cosigned_bundle carries a Rekor precommitment signed by cosigner, align capsule signing key
    # or pass Rekor witness signed by workspace operator if requested
    assert (
        onesesh([
            "investigate",
            "--root", str(ws_root),
            "--investigation", f"inv-{cid}",
            "--question", f"Double-Crux Collision {cid}: {spec['paper_a_ref']} vs {spec['paper_b_ref']} on {spec['metric_name']} (tau={spec['threshold_micros']} micros)",
            "--prediction", f"metric > {spec['threshold_micros']} => retract {spec['greater_retracts']}; else retract opposite",
        ])
        == 0
    )
    ws = WorkspaceContext(ws_root)
    contract_sha = ws.retain_blob(canonical_v2_bytes(spec))
    ws.grant_science_artifact(f"inv-{cid}", f"g-{cid}-contract", contract_sha)

    item_id = f"q-{cid}"
    ws.post_command(
        "/v2/commands",
        f"enq-{item_id}",
        "queue.enqueue",
        {
            "item_id": item_id,
            "investigation_id": f"inv-{cid}",
            "operation": "double_crux_collision_settle",
            "arguments": {
                "collision_id": cid,
                "contract_sha256": ver_info["contract_sha256"],
                "proposer_pubkey": ver_info["proposer_ed25519_pubkey"],
                "cosigner_pubkey": ver_info["cosigner_ed25519_pubkey"],
            },
            "after": [],
        },
    )
    ws.post_command("/v2/commands", f"prep-{item_id}", "queue.prepare", {"item_id": item_id}, [f"queue:{item_id}"])
    ws.post_command("/v2/commands", f"cons-{item_id}", "queue.consume", {"item_id": item_id}, [f"queue:{item_id}"])

    obs = execution_observation or execute_collision_in_modal_sandbox(
        cosigned_bundle, use_gpu=use_gpu, volumes=volumes
    )
    obs_micros = int(obs["result"]["observed_metric_micros"])
    retracted_h, surviving_h = compute_falsification(
        spec["threshold_micros"], spec["greater_retracts"], obs_micros
    )
    retracted_paper = spec["paper_a_ref"] if retracted_h == "H_A" else spec["paper_b_ref"]
    surviving_paper = spec["paper_b_ref"] if retracted_h == "H_A" else spec["paper_a_ref"]

    settlement_record = {
        "schema": "sagrada.collision.settlement/v1",
        "collision_id": cid,
        "paper_a_ref": spec["paper_a_ref"],
        "paper_b_ref": spec["paper_b_ref"],
        "hypothesis_a": spec["hypothesis_a"],
        "hypothesis_b": spec["hypothesis_b"],
        "contract_sha256": ver_info["contract_sha256"],
        "proposer_ed25519_pubkey": ver_info["proposer_ed25519_pubkey"],
        "proposer_ed25519_sig": cosigned_bundle["proposer_ed25519_sig"],
        "cosigner_ed25519_pubkey": ver_info["cosigner_ed25519_pubkey"],
        "cosigner_ed25519_sig": cosigned_bundle["cosigner_ed25519_sig"],
        "rekor_precommitment_entry_uuid": (ver_info["rekor_verification"] or {}).get("entry_uuid"),
        "rekor_precommitment_log_index": (ver_info["rekor_verification"] or {}).get("virtual_log_index"),
        "sandbox_id": obs["sandbox_id"],
        "network_blocked": True,
        "estimated_cost_nano_usd": int(obs["estimated_cost_nano_usd"]),
        "estimated_cost_usd": round(int(obs["estimated_cost_nano_usd"]) / 1e9, 4),
        "metric_name": spec["metric_name"],
        "threshold_micros": int(spec["threshold_micros"]),
        "observed_metric_micros": obs_micros,
        "greater_retracts": spec["greater_retracts"],
        "retracted_hypothesis": retracted_h,
        "retracted_paper_ref": retracted_paper,
        "surviving_hypothesis": surviving_h,
        "surviving_paper_ref": surviving_paper,
        "retracted_instruments": [f"claim:{cid}:{retracted_h}"],
        "detail": obs["result"].get("detail", {}),
    }
    rep_sha = ws.retain_blob(json.dumps(settlement_record, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    ws.grant_science_artifact(f"inv-{cid}", f"g-{cid}-settlement", rep_sha)
    ws.post_command(
        "/v2/commands",
        f"ret-{item_id}",
        "queue.return",
        {
            "item_id": item_id,
            "status": "returned",
            "result": {
                "settlement_sha256": rep_sha,
                "observed_metric_micros": obs_micros,
                "retracted_hypothesis": retracted_h,
                "surviving_hypothesis": surviving_h,
            },
        },
        [f"queue:{item_id}"],
    )
    _ = ws.client().info()
    exp_res = export_capsule(
        db_path=ws.db_path,
        output_dir=out_cap,
        episode_id=cid,
        signing_key_path=ws_root / "operator_key",
        metrics={
            "collision_id": cid,
            "observed_metric_micros": obs_micros,
            "threshold_micros": int(spec["threshold_micros"]),
            "retracted_hypothesis": retracted_h,
            "surviving_hypothesis": surviving_h,
        },
        mind_beliefs=[
            {
                "key": f"claim:{cid}:{surviving_h}",
                "value": surviving_paper,
                "status": "active",
            },
            {
                "key": f"claim:{cid}:{retracted_h}",
                "value": retracted_paper,
                "status": "retracted",
            },
        ],
        stamp_tsa=stamp_tsa,
        stamp_rekor=stamp_rekor_head,
        rekor_key_dir=ws_root / "rekor_keys",
    )
    onesesh(["stop", "--root", str(ws_root)])
    shutil.rmtree(ws_root, ignore_errors=True)
    return {
        "ok": True,
        "capsule_dir": str(out_cap),
        "manifest_sha256": exp_res["manifest_sha256"],
        "settlement": settlement_record,
    }
