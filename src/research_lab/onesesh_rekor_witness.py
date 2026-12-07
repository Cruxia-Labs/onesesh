"""Sigstore `Rekor` Anti-P-Hacking Transparency Witness (`onesesh_rekor_witness.py`).

Implements:
  1. Privacy-preserving pre-commitment anchoring (`stamp_rekor_precommitment`):
     - Canonicalizes a pre-registration commitment binding `(study_id, attempt_index,
       prediction_sha256, dataset_sha256, author_ed25519_pubkey, author_ed25519_sig)`.
     - Submits ONLY `SHA-256(canonical_commitment)` via `hashedrekord` (`v0.0.1`) to
       Linux Foundation's public Sigstore `Rekor` Merkle log (`https://rekor.sigstore.dev`),
       leaking zero plaintext or PII before publication.
  2. 100% Offline Socket-Blocked Verification (`verify_rekor_witness_offline` — Gate C6):
     - Verifies `SHA-256(canonical_v2_bytes(commitment)) == hashedrekord.spec.data.hash.value`.
     - Verifies the capsule author's Ed25519 binding signature over the commitment payload.
     - Verifies Rekor's `SignedEntryTimestamp` (`SET`) ECDSA-P256 signature against the
       pinned Sigstore Rekor production root public key (`logID = c0d23d6a...`).
     - Walks the RFC-6962 domain-separated Merkle inclusion proof (`0x00` leaf, `0x01`
       interior nodes) from the entry body to `inclusionProof.rootHash`.
     - Verifies Rekor's `Signed Tree Head` (`checkpoint`) ECDSA-P256 signature over
       `<origin>\\n<treeSize>\\n<base64(rootHash)>\\n`.
  3. Public Attempt-Index Audit (`audit_rekor_attempts_online`):
     - Queries `/api/v1/index/retrieve` by the researcher's Rekor signing public key to
       enumerate every attempt ever logged globally under that key, making hidden
       file-drawer / cherry-picked runs mathematically detectable.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Optional
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .onesesh_crux_capsule import canonical_v2_bytes, sha256_hex

REKOR_DEFAULT_URL = "https://rekor.sigstore.dev"

# Pinned production Sigstore Rekor root public key (`rekor.sigstore.dev`)
# SPKI SHA-256 (`logID`): c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d
REKOR_PROD_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr\n"
    "kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==\n"
    "-----END PUBLIC KEY-----\n"
)
REKOR_PROD_LOG_ID = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"
REKOR_PRECOMMITMENT_SCHEMA = "sagrada.crux.rekor-precommitment/v1"
REKOR_WITNESS_SCHEMA = "sagrada.crux.rekor-witness/v1"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class RekorVerificationError(ValueError):
    """Raised when an offline or online Sigstore Rekor witness check fails."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    return base64.urlsafe_b64decode(s + pad)


def load_or_create_rekor_p256_keypair(key_dir: Path) -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    """Load or generate a persistent ECDSA-P256 keypair used to index all Rekor
    submissions by this operator (`rekor_p256_key.pem` mode 0600 + `.pub.pem`)."""
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "rekor_p256_key.pem"
    pub_path = key_dir / "rekor_p256_key.pub.pem"
    if priv_path.is_file():
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise RekorVerificationError("rekor_p256_key.pem is not an ECDSA private key")
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        pem_priv = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        priv_path.write_bytes(pem_priv)
        priv_path.chmod(0o600)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path.write_bytes(pub_pem)
    return priv, pub_pem


def build_signed_precommitment(
    *,
    study_id: str,
    attempt_index: int,
    prediction_sha256: str,
    dataset_sha256: str,
    ed25519_priv_raw_or_b64: bytes | str,
) -> dict[str, Any]:
    """Construct an Ed25519-signed canonical precommitment envelope."""
    if not study_id or not isinstance(study_id, str):
        raise ValueError("study_id must be a non-empty string")
    if not isinstance(attempt_index, int) or attempt_index < 1:
        raise ValueError("attempt_index must be a positive integer >= 1")
    if not _HEX64_RE.match(prediction_sha256) or not _HEX64_RE.match(dataset_sha256):
        raise ValueError("prediction_sha256 and dataset_sha256 must be 64-char lowercase hex SHA-256 digests")

    if isinstance(ed25519_priv_raw_or_b64, str):
        raw_seed = _b64url_decode(ed25519_priv_raw_or_b64.strip())
    else:
        raw_seed = ed25519_priv_raw_or_b64
    if len(raw_seed) == 64:
        raw_seed = raw_seed[:32]
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_seed)
    ed_pub_b64 = _b64url_encode(
        ed_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )

    core = {
        "attempt_index": attempt_index,
        "author_ed25519_pubkey": ed_pub_b64,
        "dataset_sha256": dataset_sha256,
        "prediction_sha256": prediction_sha256,
        "schema": REKOR_PRECOMMITMENT_SCHEMA,
        "study_id": study_id,
    }
    sig = ed_priv.sign(canonical_v2_bytes(core))
    return {
        **core,
        "author_ed25519_sig": _b64url_encode(sig),
    }


def verify_precommitment_signature(commitment: dict[str, Any], expected_ed25519_pubkey: Optional[str] = None) -> str:
    """Verify the capsule author's Ed25519 signature inside `commitment` and return its canonical SHA-256."""
    if not isinstance(commitment, dict) or commitment.get("schema") != REKOR_PRECOMMITMENT_SCHEMA:
        raise RekorVerificationError("invalid precommitment schema")
    pub_b64 = str(commitment.get("author_ed25519_pubkey") or "")
    sig_b64 = str(commitment.get("author_ed25519_sig") or "")
    if expected_ed25519_pubkey and pub_b64 != expected_ed25519_pubkey:
        raise RekorVerificationError(
            f"precommitment Ed25519 signer '{pub_b64}' does not match capsule signer '{expected_ed25519_pubkey}'"
        )
    attempt_idx = commitment.get("attempt_index")
    if not isinstance(attempt_idx, int) or isinstance(attempt_idx, bool) or attempt_idx < 1:
        raise RekorVerificationError("precommitment attempt_index must be int >= 1")
    for field in ("prediction_sha256", "dataset_sha256"):
        if not _HEX64_RE.match(str(commitment.get(field) or "")):
            raise RekorVerificationError(f"precommitment {field} is not a valid 64-hex SHA-256")
    core = {
        "attempt_index": attempt_idx,
        "author_ed25519_pubkey": pub_b64,
        "dataset_sha256": commitment["dataset_sha256"],
        "prediction_sha256": commitment["prediction_sha256"],
        "schema": REKOR_PRECOMMITMENT_SCHEMA,
        "study_id": str(commitment.get("study_id") or ""),
    }
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(_b64url_decode(pub_b64))
        pub.verify(_b64url_decode(sig_b64), canonical_v2_bytes(core))
    except Exception as exc:
        raise RekorVerificationError(f"precommitment Ed25519 signature invalid: {exc}") from exc
    return sha256_hex(canonical_v2_bytes(commitment))


def verify_rfc6962_merkle_inclusion(
    *,
    leaf_bytes: bytes,
    leaf_index: int,
    tree_size: int,
    audit_path_hex: list[str],
    expected_root_hex: str,
) -> bool:
    """Pure RFC-6962 domain-separated (`0x00` leaf, `0x01` interior) Merkle inclusion check."""
    if not isinstance(leaf_index, int) or not isinstance(tree_size, int):
        return False
    if leaf_index < 0 or tree_size <= 0 or leaf_index >= tree_size:
        return False
    if not _HEX64_RE.match(expected_root_hex.lower()):
        return False

    running = hashlib.sha256(b"\x00" + leaf_bytes).digest()
    fn = leaf_index
    sn = tree_size - 1
    for p_hex in audit_path_hex:
        if not isinstance(p_hex, str) or not _HEX64_RE.match(p_hex.lower()):
            return False
        sibling = bytes.fromhex(p_hex)
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            running = hashlib.sha256(b"\x01" + sibling + running).digest()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            running = hashlib.sha256(b"\x01" + running + sibling).digest()
        fn >>= 1
        sn >>= 1
    return sn == 0 and running.hex() == expected_root_hex.lower()


def verify_rekor_entry_offline(
    entry: dict[str, Any],
    *,
    expected_data_sha256: Optional[str] = None,
    rekor_public_key_pem: str = REKOR_PROD_PUBLIC_KEY_PEM,
) -> dict[str, Any]:
    """Verify a Rekor log entry bundle 100% offline (zero network sockets).

    Checks:
      1. Pinned Rekor SPKI SHA-256 == `entry["logID"]`.
      2. `SignedEntryTimestamp` (SET) ECDSA-P256 signature over canonical `{body, integratedTime, logID, logIndex}`.
      3. RFC-6962 Merkle audit path from `0x00 || raw_body` to `inclusionProof.rootHash`.
      4. `Signed Tree Head` (`checkpoint`) ECDSA-P256 signature, key hint, `treeSize`, and `rootHash`.
      5. If `expected_data_sha256` is supplied, matches `hashedrekord.spec.data.hash.value`.
    """
    if not isinstance(entry, dict):
        raise RekorVerificationError("Rekor entry must be a JSON object")

    pub_key = serialization.load_pem_public_key(rekor_public_key_pem.encode("utf-8"))
    if not isinstance(pub_key, ec.EllipticCurvePublicKey):
        raise RekorVerificationError("Rekor root key must be an ECDSA public key")
    spki_der = pub_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pinned_log_id = hashlib.sha256(spki_der).hexdigest()

    log_id = str(entry.get("logID") or "").lower()
    if log_id != pinned_log_id:
        raise RekorVerificationError(
            f"Rekor logID mismatch: entry has '{log_id}', pinned root is '{pinned_log_id}'"
        )

    body_b64 = entry.get("body")
    integrated_time = entry.get("integratedTime")
    virtual_log_index = entry.get("logIndex")
    if (
        not isinstance(body_b64, str)
        or not isinstance(integrated_time, int)
        or not isinstance(virtual_log_index, int)
    ):
        raise RekorVerificationError("Rekor entry missing body, integratedTime, or logIndex")

    ver = entry.get("verification")
    if not isinstance(ver, dict):
        raise RekorVerificationError("Rekor entry missing verification block")

    # 1. Verify SignedEntryTimestamp (SET)
    set_b64 = ver.get("signedEntryTimestamp")
    if not isinstance(set_b64, str) or not set_b64:
        raise RekorVerificationError("Rekor entry missing signedEntryTimestamp")
    set_canonical = json.dumps(
        {
            "body": body_b64,
            "integratedTime": integrated_time,
            "logID": log_id,
            "logIndex": virtual_log_index,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        pub_key.verify(base64.b64decode(set_b64), set_canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError) as exc:
        raise RekorVerificationError(f"Rekor SignedEntryTimestamp ECDSA verification failed: {exc}") from exc

    # 2. Verify RFC-6962 Merkle Inclusion Proof
    inc = ver.get("inclusionProof")
    if not isinstance(inc, dict):
        raise RekorVerificationError("Rekor entry missing inclusionProof")
    shard_index = inc.get("logIndex")
    tree_size = inc.get("treeSize")
    root_hash = str(inc.get("rootHash") or "").lower()
    hashes_list = inc.get("hashes")
    if (
        not isinstance(shard_index, int)
        or not isinstance(tree_size, int)
        or not isinstance(hashes_list, list)
    ):
        raise RekorVerificationError("Rekor inclusionProof malformed")

    raw_body = base64.b64decode(body_b64)
    if not verify_rfc6962_merkle_inclusion(
        leaf_bytes=raw_body,
        leaf_index=shard_index,
        tree_size=tree_size,
        audit_path_hex=hashes_list,
        expected_root_hex=root_hash,
    ):
        raise RekorVerificationError("Rekor RFC-6962 Merkle inclusion proof failed to match rootHash")

    # 3. Verify Signed Tree Head (Checkpoint) ECDSA-P256 signature + rootHash & treeSize binding
    checkpoint = inc.get("checkpoint")
    if not isinstance(checkpoint, str) or "\n\n" not in checkpoint:
        raise RekorVerificationError("Rekor checkpoint missing or malformed")
    note_body, sig_section = checkpoint.split("\n\n", 1)
    note_lines = note_body.splitlines()
    if len(note_lines) < 3:
        raise RekorVerificationError("Rekor checkpoint note has fewer than 3 lines")
    try:
        ckpt_tree_size = int(note_lines[1].strip())
        ckpt_root_hex = base64.b64decode(note_lines[2].strip()).hex().lower()
    except Exception as exc:
        raise RekorVerificationError(f"Rekor checkpoint treeSize/rootHash parse error: {exc}") from exc
    if ckpt_tree_size != tree_size or ckpt_root_hex != root_hash:
        raise RekorVerificationError("Rekor checkpoint treeSize/rootHash disagrees with inclusionProof")

    expected_hint = bytes.fromhex(pinned_log_id[:8])
    verified_ckpt = False
    for sig_line in sig_section.strip().splitlines():
        tokens = sig_line.strip().split()
        if not tokens:
            continue
        try:
            raw_sig = base64.b64decode(tokens[-1])
        except Exception:
            continue
        if len(raw_sig) > 8 and raw_sig[:4] == expected_hint:
            try:
                pub_key.verify(raw_sig[4:], (note_body + "\n").encode("utf-8"), ec.ECDSA(hashes.SHA256()))
                verified_ckpt = True
                break
            except InvalidSignature:
                raise RekorVerificationError("Rekor checkpoint signature invalid for matching key hint")
    if not verified_ckpt:
        raise RekorVerificationError("No valid Rekor checkpoint signature found for pinned log key hint")

    # 4. Inspect decoded Rekor body & enforce data hash binding if requested
    body_obj = json.loads(raw_body.decode("utf-8"))
    kind = str(body_obj.get("kind") or "")
    extracted_sha256: Optional[str] = None
    if kind == "hashedrekord":
        h_obj = body_obj.get("spec", {}).get("data", {}).get("hash", {})
        if h_obj.get("algorithm") == "sha256":
            extracted_sha256 = str(h_obj.get("value") or "").lower()
    elif kind == "dsse":
        p_obj = body_obj.get("spec", {}).get("payloadHash", {})
        if p_obj.get("algorithm") == "sha256":
            extracted_sha256 = str(p_obj.get("value") or "").lower()

    if expected_data_sha256 is not None:
        if extracted_sha256 != expected_data_sha256.lower():
            raise RekorVerificationError(
                f"Rekor body data hash '{extracted_sha256}' != expected '{expected_data_sha256.lower()}'"
            )

    integrated_utc = datetime.fromtimestamp(integrated_time, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "ok": True,
        "status": "VERIFIED_REKOR",
        "log_id": log_id,
        "virtual_log_index": virtual_log_index,
        "shard_log_index": shard_index,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "integrated_time": integrated_time,
        "integrated_time_utc": integrated_utc,
        "entry_kind": kind,
        "data_sha256": extracted_sha256,
    }


def verify_rekor_witness_offline(
    witness_doc: dict[str, Any],
    *,
    expected_prediction_sha256: Optional[str] = None,
    expected_ed25519_pubkey: Optional[str] = None,
    rekor_public_key_pem: str = REKOR_PROD_PUBLIC_KEY_PEM,
) -> dict[str, Any]:
    """Verify a complete `witnesses/rekor.inclusion.json` document 100% offline."""
    if not isinstance(witness_doc, dict) or witness_doc.get("schema") != REKOR_WITNESS_SCHEMA:
        raise RekorVerificationError("invalid Rekor witness schema")
    commitment = witness_doc.get("commitment")
    if not isinstance(commitment, dict):
        raise RekorVerificationError("Rekor witness missing commitment object")
    commitment_sha = verify_precommitment_signature(
        commitment, expected_ed25519_pubkey=expected_ed25519_pubkey
    )
    if witness_doc.get("commitment_sha256") != commitment_sha:
        raise RekorVerificationError("Rekor witness commitment_sha256 mismatch")
    if (
        expected_prediction_sha256 is not None
        and commitment.get("prediction_sha256") != expected_prediction_sha256
    ):
        raise RekorVerificationError(
            "Rekor witness prediction_sha256 does not match expected prediction hash"
        )
    entry = witness_doc.get("rekor_entry")
    if not isinstance(entry, dict):
        raise RekorVerificationError("Rekor witness missing rekor_entry")
    res = verify_rekor_entry_offline(
        entry,
        expected_data_sha256=commitment_sha,
        rekor_public_key_pem=rekor_public_key_pem,
    )
    return {
        **res,
        "study_id": commitment["study_id"],
        "attempt_index": commitment["attempt_index"],
        "prediction_sha256": commitment["prediction_sha256"],
        "dataset_sha256": commitment["dataset_sha256"],
        "commitment_sha256": commitment_sha,
        "author_ed25519_pubkey": commitment["author_ed25519_pubkey"],
        "entry_uuid": str(witness_doc.get("entry_uuid") or ""),
    }


def stamp_rekor_precommitment(
    *,
    study_id: str,
    attempt_index: int,
    prediction_sha256: str,
    dataset_sha256: str,
    ed25519_priv_raw_or_b64: bytes | str,
    key_dir: Path,
    rekor_url: str = REKOR_DEFAULT_URL,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Submit a privacy-preserving `hashedrekord` pre-commitment to Sigstore `Rekor`
    and immediately verify its SET, RFC-6962 Merkle path, and Signed Tree Head offline."""
    commitment = build_signed_precommitment(
        study_id=study_id,
        attempt_index=attempt_index,
        prediction_sha256=prediction_sha256,
        dataset_sha256=dataset_sha256,
        ed25519_priv_raw_or_b64=ed25519_priv_raw_or_b64,
    )
    commitment_bytes = canonical_v2_bytes(commitment)
    commitment_sha = sha256_hex(commitment_bytes)

    p256_priv, p256_pub_pem = load_or_create_rekor_p256_keypair(key_dir)
    ecdsa_sig = p256_priv.sign(commitment_bytes, ec.ECDSA(hashes.SHA256()))

    payload = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": commitment_sha,
                }
            },
            "signature": {
                "content": base64.b64encode(ecdsa_sig).decode("ascii"),
                "publicKey": {
                    "content": base64.b64encode(p256_pub_pem).decode("ascii"),
                },
            },
        },
    }

    req = urllib.request.Request(
        f"{rekor_url.rstrip('/')}/api/v1/log/entries",
        data=json.dumps(payload, sort_keys=True).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        resp_map = json.loads(resp.read().decode("utf-8"))

    entry_uuid, rekor_entry = next(iter(resp_map.items()))
    # If the initial POST response omits inclusionProof (rare shard race), fetch by UUID once
    if not rekor_entry.get("verification", {}).get("inclusionProof"):
        get_req = urllib.request.Request(
            f"{rekor_url.rstrip('/')}/api/v1/log/entries/{entry_uuid}",
            headers={"Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(get_req, timeout=timeout_s) as g_resp:
            g_map = json.loads(g_resp.read().decode("utf-8"))
            entry_uuid, rekor_entry = next(iter(g_map.items()))

    witness_doc = {
        "schema": REKOR_WITNESS_SCHEMA,
        "rekor_origin": rekor_url.rstrip("/"),
        "entry_uuid": entry_uuid,
        "commitment_sha256": commitment_sha,
        "commitment": commitment,
        "rekor_p256_public_key_pem": p256_pub_pem.decode("utf-8"),
        "rekor_entry": rekor_entry,
    }
    # Verify offline immediately before returning!
    verify_rekor_witness_offline(
        witness_doc,
        expected_prediction_sha256=prediction_sha256,
        expected_ed25519_pubkey=commitment["author_ed25519_pubkey"],
    )
    return witness_doc


def audit_rekor_attempts_online(
    rekor_p256_public_key_pem: str,
    *,
    rekor_url: str = REKOR_DEFAULT_URL,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Query Sigstore Rekor's public index for EVERY log entry ever submitted under
    `rekor_p256_public_key_pem`, returning the complete global attempt count & UUID list."""
    query = {
        "publicKey": {
            "format": "x509",
            "content": base64.b64encode(rekor_p256_public_key_pem.encode("utf-8")).decode("ascii"),
        }
    }
    req = urllib.request.Request(
        f"{rekor_url.rstrip('/')}/api/v1/index/retrieve",
        data=json.dumps(query).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        uuids = json.loads(resp.read().decode("utf-8"))
    if not isinstance(uuids, list):
        uuids = []
    return {
        "ok": True,
        "rekor_origin": rekor_url.rstrip("/"),
        "total_global_entries": len(uuids),
        "entry_uuids": sorted(str(u) for u in uuids),
    }
