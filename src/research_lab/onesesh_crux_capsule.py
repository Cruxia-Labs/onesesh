"""Portable `.crux` episode capsule exporter and zero-install offline verifier.

Implements `sagrada.crux.episode-capsule/v1` over `crux/v0` bundle layout so
that exported `<episode>.crux/` directories verify completely offline via
`1sesh verify` (and `scripts/onesesh_verify.py`) while remaining 100%
compatible with:
  - `er1-spec` (`er1_verify.py`) Ed25519 receipt verification,
  - `sagrada_preflight.time_witness` (`cruxia:witness/v0` RFC-3161 + OTS),
  - `sagrada_revise.crux_family` (`CRUX_VERSION = "2"`, `CANON_VERSION = 2`),
  - `buto.research_native_roots` (`inspect_crux_bundle` over `crux/v0`).

Byte-stability boundary:
  - `manifest.json["files"]` covers immutable evidence (`events/`, `packs/`,
    `mouths/`, `timelines.json`, `catches.json`, `receipts/`, `witnesses/`).
  - `mind/` (`sagrada.crux.belief-state/v2`) and `report/` are externalized
    outside `manifest.json["files"]`; injecting any `mind/` or `report/` path
    into `files` is rejected fail-closed by `verify_capsule`.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import hashlib
import json
import os
import re
import socket
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

_REAL_SOCKET_CLS = socket.socket
_THREAD_NET_GUARD = threading.local()
_SOCKET_INSTALL_LOCK = threading.Lock()


class _ThreadGuardedSocket(_REAL_SOCKET_CLS):
    _is_collexiv_guarded = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        err = getattr(_THREAD_NET_GUARD, "error_msg", None)
        if err:
            raise RuntimeError(err)
        super().__init__(*args, **kwargs)


@contextmanager
def forbid_network_in_current_thread(
    error_msg: str = "Collexiv verification forbids network access!",
) -> Iterator[None]:
    """Block all `socket.socket` creation strictly on the calling thread without
    corrupting `socket.socket` across concurrent worker threads or asyncio loops."""
    with _SOCKET_INSTALL_LOCK:
        if not getattr(socket.socket, "_is_collexiv_guarded", False):
            socket.socket = _ThreadGuardedSocket  # type: ignore[misc]
    prev = getattr(_THREAD_NET_GUARD, "error_msg", None)
    _THREAD_NET_GUARD.error_msg = error_msg
    try:
        yield
    finally:
        _THREAD_NET_GUARD.error_msg = prev

BUNDLE_SCHEMA = "crux/v0"
CAPSULE_SCHEMA = "sagrada.crux.episode-capsule/v1"
CRUX_VERSION = "2"
CANON_VERSION = 2
RECEIPT_REL = "receipts/capsule.er1.json"
HEAD_TSA_WITNESS_REL = "witnesses/head.rfc3161.witness.json"
HEAD_OTS_WITNESS_REL = "witnesses/head.ots.witness.json"
PRED_TSA_WITNESS_REL = "witnesses/prediction.rfc3161.witness.json"
HEAD_REKOR_WITNESS_REL = "witnesses/rekor.inclusion.json"
PRED_REKOR_WITNESS_REL = "witnesses/prediction.rekor.inclusion.json"
PINS_REL = "witnesses/PINS.json"
WITNESS_CONTEXT = "cruxia:witness/v0"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_REL_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
MAX_SAFE_INT = 2**53 - 1
ID_CHARS = frozenset(chr(c) for c in range(0x20, 0x7F))
_B64URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_SMALL_ORDER = {
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
}


class CapsuleVerificationError(ValueError):
    """Fail-closed verification failure on an `.crux` episode capsule."""


# ── Canonical serializers (`CANON_VERSION = 2` UTF-8 & `er1-spec` ASCII-\uXXXX) ──

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def er1_sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_v2_bytes(value: Any) -> bytes:
    """`CANON_VERSION = 2` (`lab-core` / `crux_family.py` v2): compact UTF-8 JSON,
    recursively sorted keys, signed 64-bit integers only, no floats, no NFC."""
    def _check(v: Any, depth: int = 0) -> None:
        if depth > 132:
            raise CapsuleVerificationError("JSON nesting exceeds codec limit")
        if v is None or isinstance(v, bool) or isinstance(v, str):
            return
        if isinstance(v, int):
            if v < -(2**63) or v > 2**63 - 1:
                raise CapsuleVerificationError("integer exceeds signed 64-bit range")
            return
        if isinstance(v, float):
            raise CapsuleVerificationError("floating point JSON is not supported in canon v2")
        if isinstance(v, list):
            for item in v:
                _check(item, depth + 1)
            return
        if isinstance(v, dict):
            for k, val in v.items():
                if not isinstance(k, str):
                    raise CapsuleVerificationError("JSON object keys must be strings")
                _check(val, depth + 1)
            return
        raise CapsuleVerificationError(f"unsupported JSON value type: {type(v).__name__}")

    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_strict_json(raw: bytes) -> Any:
    """Parse UTF-8 JSON rejecting duplicate keys and unpaired surrogates."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CapsuleVerificationError(f"invalid UTF-8 JSON: {exc}") from exc

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise CapsuleVerificationError(f"duplicate JSON object key: {k!r}")
            out[k] = v
        return out

    try:
        return json.loads(text, object_pairs_hook=_pairs)
    except ValueError as exc:
        raise CapsuleVerificationError(f"malformed JSON: {exc}") from exc


def _utf16_key(s: str) -> tuple[int, ...]:
    out: list[int] = []
    for ch in s:
        cp = ord(ch)
        if cp <= 0xFFFF:
            out.append(cp)
        else:
            cp -= 0x10000
            out.append(0xD800 + (cp >> 10))
            out.append(0xDC00 + (cp & 0x3FF))
    return tuple(out)


def _er1_escape(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif cp < 0x7F:
            out.append(ch)
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            v = cp - 0x10000
            out.append(f"\\u{0xD800 + (v >> 10):04x}\\u{0xDC00 + (v & 0x3FF):04x}")
    out.append('"')
    return "".join(out)


def er1_canonical_json(value: Any, depth: int = 0) -> bytes:
    """Exact `er1-spec` canonical JSON serializer (UTF-16 key order, `\\uXXXX` non-ASCII,
    `|n| <= 2**53 - 1` integers only, no floats, no NFC)."""
    if depth > 100:
        raise CapsuleVerificationError("ER1 canonical JSON max depth exceeded")
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CapsuleVerificationError("ER1 integer exceeds IEEE-754 exact safe range")
        return str(value).encode("ascii")
    if isinstance(value, str):
        return _er1_escape(value).encode("ascii")
    if isinstance(value, list):
        return b"[" + b",".join(er1_canonical_json(v, depth + 1) for v in value) + b"]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_key(kv[0]))
        parts = [
            _er1_escape(k).encode("ascii") + b":" + er1_canonical_json(v, depth + 1)
            for k, v in items
        ]
        return b"{" + b",".join(parts) + b"}"
    raise CapsuleVerificationError(f"unsupported ER1 JSON value: {type(value).__name__}")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode_strict(s: Any, expect_len: int) -> bytes:
    if not isinstance(s, str) or any(ch not in _B64URL_CHARS for ch in s):
        raise CapsuleVerificationError("invalid base64url field")
    expect_chars = (expect_len * 8 + 5) // 6
    if len(s) != expect_chars:
        raise CapsuleVerificationError("unexpected base64url length")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if len(raw) != expect_len or _b64url_encode(raw) != s:
        raise CapsuleVerificationError("non-canonical base64url encoding")
    return raw


def _is_small_order(raw: bytes) -> bool:
    return raw[:31] + bytes([raw[31] & 0x7F]) in _SMALL_ORDER


# ── `lab-store` cryptographic ledger math (`onesesh.rust.event.v1\0`) ──

def rust_genesis_head(generation: str) -> str:
    return sha256_hex(
        canonical_v2_bytes({"generation": generation, "schema": "onesesh.rust.genesis.v1"})
    )


def rust_event_head(event_bytes: bytes) -> str:
    return hashlib.sha256(b"onesesh.rust.event.v1\0" + event_bytes).hexdigest()


def rust_request_hash(command: dict[str, Any]) -> str:
    return sha256_hex(canonical_v2_bytes(command))


# ── Ed25519 ER1 Receipt Minting & Standalone Verification ──

def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_raw, pub_raw


def load_or_create_signing_key(key_path: Optional[Path] = None) -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
        load_pem_private_key,
    )

    if key_path is not None and key_path.is_file():
        raw = key_path.read_bytes().strip()
        if raw.startswith(b"-----BEGIN"):
            priv = load_pem_private_key(raw, password=None)
        elif len(raw) == 64 and all(c in b"0123456789abcdefABCDEF" for c in raw):
            priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
        else:
            priv = Ed25519PrivateKey.from_private_bytes(_b64url_decode_strict(raw.decode("ascii"), 32))
        priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return priv_raw, pub_raw
    return generate_ed25519_keypair()


def mint_capsule_er1_receipt(
    *,
    episode_id: str,
    generation: str,
    sequence: int,
    head: str,
    content_root: str,
    causal_digest: str,
    redacted_digest: str,
    private_key_raw: bytes,
    created_at_utc: Optional[str] = None,
) -> dict[str, Any]:
    """Mint a spec-conformant `er1` receipt (`er1_verify.py` VERIFIED) binding the
    capsule content root, ledger head, causal pre-registration digest, and redacted
    possession-gated commitment root."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = Ed25519PrivateKey.from_private_bytes(private_key_raw)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if _is_small_order(pub_raw):
        raise CapsuleVerificationError("refusing degenerate Ed25519 signing key")

    asserts = {
        "capsule_content_root": content_root,
        "capsule_schema": CAPSULE_SCHEMA,
        "causal_chain_sha256": causal_digest,
        "crux_version": CRUX_VERSION,
        "generation": generation,
        "ledger_head": head,
        "ledger_sequence": str(sequence),
        "redacted_commitments_sha256": redacted_digest,
    }
    beliefs = [
        {
            "belief_id": "pin-capsule-schema",
            "entity": "capsule_schema",
            "rule": "equals",
            "value": CAPSULE_SCHEMA,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-crux-version",
            "entity": "crux_version",
            "rule": "equals",
            "value": CRUX_VERSION,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-ledger-head",
            "entity": "ledger_head",
            "rule": "equals",
            "value": head,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-content-root",
            "entity": "capsule_content_root",
            "rule": "equals",
            "value": content_root,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
    ]
    tool = "onesesh.capsule.export"
    resource = f"crux://{generation}/{episode_id}"
    args_hash = er1_sha256(
        er1_canonical_json({"tool": tool, "asserts": asserts, "resource": resource})
    )
    pre_state_root = er1_sha256(er1_canonical_json(beliefs))
    ts = created_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "er1_version": "1.0",
        "receipt_id": f"er1-crux-{episode_id}-{head[:16]}",
        "created_at": ts,
        "action": {
            "tool": tool,
            "resource": resource,
            "asserts": asserts,
        },
        "action_binding": {
            "tool": tool,
            "resource": resource,
            "args_hash": args_hash,
        },
        "beliefs": beliefs,
        "pre_state_root": pre_state_root,
        "post_state_root": pre_state_root,
        "decision": {
            "verdict": "ALLOW",
        },
        "signature": None,
    }
    body_digest = hashlib.sha256(er1_canonical_json(body)).digest()
    sig_raw = priv.sign(body_digest)
    receipt = dict(body)
    receipt["signature"] = {
        "algorithm": "ed25519",
        "public_key": _b64url_encode(pub_raw),
        "signature": _b64url_encode(sig_raw),
    }
    return receipt


def er1_receipt_hash(receipt: dict[str, Any]) -> str:
    body = dict(receipt)
    body["signature"] = None
    return er1_sha256(er1_canonical_json(body))


def verify_er1_receipt_standalone(
    receipt: Any,
    *,
    trusted_pubkeys: Optional[Iterable[str]] = None,
) -> dict[str, Any]:
    """Self-contained `er1-spec` verifier matching `er1_verify.py` fail-closed rules."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(receipt, dict) or "receipts" in receipt:
        raise CapsuleVerificationError("receipt must be a single ER1 JSON object")
    sb = receipt.get("signature")
    if not isinstance(sb, dict) or sb.get("algorithm") != "ed25519":
        raise CapsuleVerificationError("missing or unsupported ER1 Ed25519 signature block")
    pub_raw = _b64url_decode_strict(sb.get("public_key"), 32)
    sig_raw = _b64url_decode_strict(sb.get("signature"), 64)
    if _is_small_order(pub_raw) or _is_small_order(sig_raw[:32]):
        raise CapsuleVerificationError("degenerate small-order Ed25519 key or R point")

    body = dict(receipt)
    body["signature"] = None
    body_digest = hashlib.sha256(er1_canonical_json(body)).digest()
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, body_digest)
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise CapsuleVerificationError("ER1 Ed25519 signature verification failed") from exc

    if trusted_pubkeys is not None:
        pinned = {_b64url_decode_strict(k, 32) for k in trusted_pubkeys}
        if pub_raw not in pinned:
            raise CapsuleVerificationError("ER1 signer public_key not in pinned trusted keys")

    action = receipt.get("action")
    binding = receipt.get("action_binding")
    beliefs = receipt.get("beliefs")
    decision = receipt.get("decision")
    if (
        not isinstance(action, dict)
        or not isinstance(binding, dict)
        or not isinstance(beliefs, list)
        or not isinstance(decision, dict)
    ):
        raise CapsuleVerificationError("ER1 receipt missing required structural sections")
    asserts = action.get("asserts")
    if not isinstance(asserts, dict) or not all(
        isinstance(k, str) and all(ch in ID_CHARS for ch in k) and isinstance(v, str)
        for k, v in asserts.items()
    ):
        raise CapsuleVerificationError("ER1 action.asserts must map printable ASCII keys to strings")
    expect_args = er1_sha256(
        er1_canonical_json(
            {"tool": action.get("tool"), "asserts": asserts, "resource": action.get("resource")}
        )
    )
    if (
        binding.get("args_hash") != expect_args
        or binding.get("tool") != action.get("tool")
        or binding.get("resource") != action.get("resource")
    ):
        raise CapsuleVerificationError("ER1 action_binding mismatch")

    expect_state = er1_sha256(er1_canonical_json(beliefs))
    if receipt.get("pre_state_root") != expect_state:
        raise CapsuleVerificationError("ER1 pre_state_root mismatch")

    for b in beliefs:
        if not isinstance(b, dict):
            raise CapsuleVerificationError("ER1 belief entry is not an object")
        if b.get("status") == "active" and b.get("source_kind") == "deterministic":
            if b.get("belief_class") != "CERTIFIED":
                raise CapsuleVerificationError("ER1 deterministic belief must be CERTIFIED")
            ent = b.get("entity")
            rule = b.get("rule")
            if rule == "excludes" and ent in asserts:
                raise CapsuleVerificationError(f"ER1 constraint conflict on {ent}")
            if rule == "equals" and ent in asserts and asserts[ent] != b.get("value"):
                raise CapsuleVerificationError(f"ER1 constraint mismatch on {ent}")

    if decision.get("verdict") != "ALLOW" or receipt.get("post_state_root") != expect_state:
        raise CapsuleVerificationError("ER1 capsule receipt verdict is not ALLOW")

    return {"signer": sb["public_key"], "receipt_hash": er1_sha256(er1_canonical_json(body))}


# ── Offline RFC-3161 TSA Witness Verification (Zero Network) ──

    # 7. Offline RFC-3161 TSA Witness Acquisition & Verification

DEFAULT_TSA_URLS = (
    "http://timestamp.digicert.com",
    "http://timestamp.apple.com/ts01",
    "https://freetsa.org/tsr",
)


def stamp_rfc3161_standalone(
    subject_kind: str,
    subject_value: str,
    capsule_dir: Path,
    tsa_urls: tuple[str, ...] = DEFAULT_TSA_URLS,
) -> dict[str, Any]:
    """Acquire an RFC-3161 timestamp token over a SHA-256 digest and cache+pin
    its signer certificate DER in `witnesses/tsa_roots/` + `witnesses/PINS.json`."""
    import urllib.request
    from asn1crypto import cms, tsp

    digest_hex = subject_value.split(":", 1)[-1]
    if not HEX64_RE.match(digest_hex):
        raise ValueError("RFC-3161 subject_value must be a 64-hex SHA-256 digest")
    req = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": "sha256"},
                "hashed_message": bytes.fromhex(digest_hex),
            },
            "cert_req": True,
        }
    )
    req_bytes = req.dump()
    last_err: Optional[Exception] = None
    for url in tsa_urls:
        try:
            http_req = urllib.request.Request(
                url,
                data=req_bytes,
                headers={"Content-Type": "application/timestamp-query"},
            )
            with urllib.request.urlopen(http_req, timeout=20) as resp:
                body = resp.read()
            tsr = tsp.TimeStampResp.load(body)
            token = tsr["time_stamp_token"]
            token_der = token.dump()
            ci = cms.ContentInfo.load(token_der)
            sd = ci["content"]
            tst = tsp.TSTInfo.load(bytes(sd["encap_content_info"]["content"]))
            si = sd["signer_infos"][0]
            sid = si["sid"]
            signer_cert = None
            for c in sd["certificates"]:
                cert = c.chosen
                try:
                    if (
                        sid.name == "issuer_and_serial_number"
                        and cert["tbs_certificate"]["serial_number"].native
                        == sid.chosen["serial_number"].native
                    ):
                        signer_cert = cert
                        break
                except Exception:
                    continue
            if signer_cert is None:
                signer_cert = sd["certificates"][0].chosen
            cert_der = signer_cert.dump()
            cert_sha = sha256_hex(cert_der)

            roots_dir = capsule_dir / "witnesses" / "tsa_roots"
            roots_dir.mkdir(parents=True, exist_ok=True)
            (roots_dir / f"{cert_sha}.der").write_bytes(cert_der)
            pins_path = capsule_dir / PINS_REL
            pins = (
                parse_strict_json(pins_path.read_bytes())
                if pins_path.is_file()
                else {"schema": "cruxia:witness-pins/v0", "tsa_cert_sha256": []}
            )
            if cert_sha not in pins["tsa_cert_sha256"]:
                pins["tsa_cert_sha256"].append(cert_sha)
                pins_path.write_bytes(canonical_v2_bytes(pins))

            gt = tst["gen_time"].native
            gen_utc = (
                gt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if hasattr(gt, "strftime")
                else str(gt)
            )
            return {
                "context": WITNESS_CONTEXT,
                "witness_kind": "rfc3161",
                "role": "upper_bound",
                "subject": {"kind": subject_kind, "value": subject_value},
                "token_b64": base64.b64encode(token_der).decode("ascii"),
                "asserted_time_utc": gen_utc,
                "anchor": {
                    "rfc3161": {
                        "tsa_cert_sha256": cert_sha,
                        "hash_alg": "sha256",
                        "tsa_url": url,
                    }
                },
            }
        except Exception as exc:
            last_err = exc
            continue
    raise RuntimeError(f"all RFC-3161 TSAs failed ({last_err})")


def verify_rfc3161_witness_offline(witness_obj: dict[str, Any], capsule_dir: Path) -> dict[str, Any]:
    """Offline RFC-3161 verification matching `sagrada_preflight.time_witness.verify_rfc3161`."""
    from asn1crypto import cms, tsp
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509 import load_der_x509_certificate

    if witness_obj.get("context") != WITNESS_CONTEXT or witness_obj.get("witness_kind") != "rfc3161":
        raise CapsuleVerificationError("invalid RFC-3161 witness object header")
    subject = witness_obj.get("subject") or {}
    subj_val = str(subject.get("value", "")).split(":", 1)[-1]
    if not HEX64_RE.match(subj_val):
        raise CapsuleVerificationError("RFC-3161 witness subject value is not a SHA-256 hex digest")
    token_der = base64.b64decode(witness_obj["token_b64"])
    ci = cms.ContentInfo.load(token_der)
    if ci["content_type"].native != "signed_data":
        raise CapsuleVerificationError("RFC-3161 token is not CMS SignedData")
    sd = ci["content"]
    eci = sd["encap_content_info"]
    if eci["content_type"].native != "tst_info":
        raise CapsuleVerificationError("RFC-3161 encapsulated content is not TSTInfo")
    tst_bytes = bytes(eci["content"])
    tst = tsp.TSTInfo.load(tst_bytes)
    imprint = tst["message_imprint"]
    if imprint["hash_algorithm"]["algorithm"].native != "sha256":
        raise CapsuleVerificationError("RFC-3161 imprint algorithm must be sha256")
    if imprint["hashed_message"].native != bytes.fromhex(subj_val):
        raise CapsuleVerificationError("RFC-3161 message imprint mismatch")

    signer_infos = sd["signer_infos"]
    if len(signer_infos) != 1:
        raise CapsuleVerificationError("RFC-3161 expected exactly one SignerInfo")
    si = signer_infos[0]
    certs = sd["certificates"]
    if not certs or len(certs) < 1:
        raise CapsuleVerificationError("RFC-3161 token carries no certificate")
    sid = si["sid"]
    signer_cert = None
    for c in certs:
        cert = c.chosen
        try:
            if (
                sid.name == "issuer_and_serial_number"
                and cert["tbs_certificate"]["serial_number"].native
                == sid.chosen["serial_number"].native
            ):
                signer_cert = cert
                break
        except Exception:
            continue
    if signer_cert is None:
        signer_cert = certs[0].chosen
    cert_der = signer_cert.dump()
    signer_sha = sha256_hex(cert_der)

    pins_file = capsule_dir / PINS_REL
    if not pins_file.is_file():
        raise CapsuleVerificationError("missing witnesses/PINS.json for RFC-3161 verification")
    pins = parse_strict_json(pins_file.read_bytes())
    if signer_sha not in (pins.get("tsa_cert_sha256") or []):
        raise CapsuleVerificationError("RFC-3161 signer certificate is not pinned in witnesses/PINS.json")
    cached_der = capsule_dir / "witnesses" / "tsa_roots" / f"{signer_sha}.der"
    if not cached_der.is_file() or sha256_hex(cached_der.read_bytes()) != signer_sha:
        raise CapsuleVerificationError("pinned TSA certificate DER missing or altered")

    attrs = si["signed_attrs"]
    if attrs is None:
        raise CapsuleVerificationError("RFC-3161 SignerInfo missing signed_attrs")
    digest_alg = si["digest_algorithm"]["algorithm"].native
    if digest_alg not in ("sha256", "sha384", "sha512"):
        raise CapsuleVerificationError(f"unsupported RFC-3161 SignerInfo digest {digest_alg}")
    md_attr = None
    for a in attrs:
        if a["type"].native == "message_digest":
            md_attr = a["values"][0].native
    if md_attr != hashlib.new(digest_alg, tst_bytes).digest():
        raise CapsuleVerificationError("RFC-3161 message_digest attribute mismatch")

    signed_bytes = attrs.untag().dump()
    hash_cls = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[digest_alg]
    pub = load_der_x509_certificate(cert_der).public_key()
    sig = si["signature"].native
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, signed_bytes, padding.PKCS1v15(), hash_cls())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, signed_bytes, ec.ECDSA(hash_cls()))
        else:
            raise CapsuleVerificationError("unsupported TSA public key algorithm")
    except Exception as exc:
        raise CapsuleVerificationError("RFC-3161 CMS cryptographic signature invalid") from exc

    gen_time = tst["gen_time"].native
    gen_utc = (
        gen_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if hasattr(gen_time, "strftime")
        else str(gen_time)
    )
    return {"status": "VERIFIED_TSA", "tsa_cert_sha256": signer_sha, "gen_time_utc": gen_utc}


# ── Causal Timeline Extraction from Ledger Events ──

_PREDICTION_KINDS = {
    "investigation_prediction",
    "round_prediction",
    "study_forecast_commitment",
}
_PREDICTION_COMMANDS = {
    "plan.accept",
    "investigator.record_prediction",
    "study.commit_forecast",
}
_START_COMMANDS = {
    "attempt.consume_start",
    "qwen_mounted_cpu.consume",
    "remote_sandbox.bootstrap_consume",
    "queue.consume",
}
_RESULT_COMMANDS = {
    "attempt.collect_local",
    "provider.collect",
    "catechism_calibration.collect",
    "qwen_mounted_cpu.observe",
    "catechism.observe_calibration_worker",
    "olmo_gpu.readback",
    "queue.return",
}


def _extract_causal_turns(
    events: list[dict[str, Any]],
    explicit_turns: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    if explicit_turns is not None:
        return explicit_turns

    pred_seqs: list[tuple[int, str]] = []
    starts_by_exec: dict[str, tuple[int, str]] = {}
    results_by_exec: dict[str, tuple[int, str]] = []
    results_list: list[tuple[int, str, Optional[str]]] = []

    for ev in events:
        seq = int(ev["sequence"])
        cmd = ev["command"]
        ctype = cmd["type"]
        cid = cmd["command_id"]
        writes = ev.get("writes") or []

        if ctype in _PREDICTION_COMMANDS or any(w.get("kind") in _PREDICTION_KINDS for w in writes):
            pred_seqs.append((seq, cid))

        if ctype in _START_COMMANDS:
            exec_id = None
            for w in writes:
                if w.get("kind") in ("attempt", "execution"):
                    exec_id = w.get("data", {}).get("execution_id") or exec_id
            payload_obj = cmd.get("payload") or {}
            key = exec_id or payload_obj.get("attempt_id") or payload_obj.get("item_id") or cid
            starts_by_exec.setdefault(key, (seq, cid))

        if ctype in _RESULT_COMMANDS:
            exec_id = None
            for w in writes:
                if w.get("kind") in ("attempt", "execution", "local_collection", "provider_collection"):
                    d = w.get("data") or {}
                    exec_id = d.get("execution_id") or (d.get("binding") or {}).get("execution_id") or exec_id
            payload_obj = cmd.get("payload") or {}
            key = exec_id or payload_obj.get("attempt_id") or payload_obj.get("item_id")
            results_list.append((seq, cid, key))

    turns: list[dict[str, Any]] = []
    for r_seq, r_cid, r_key in results_list:
        start_match = None
        if r_key and r_key in starts_by_exec and starts_by_exec[r_key][0] < r_seq:
            start_match = starts_by_exec[r_key]
        else:
            earlier_starts = [v for v in starts_by_exec.values() if v[0] < r_seq]
            if earlier_starts:
                start_match = earlier_starts[-1]
        if start_match is None:
            continue
        s_seq, s_cid = start_match
        earlier_preds = [p for p in pred_seqs if p[0] < s_seq]
        if not earlier_preds:
            continue
        p_seq, p_cid = earlier_preds[-1]
        turns.append(
            {
                "turn_id": f"turn-{len(turns) + 1:03d}-{r_seq}",
                "prediction_sequence": p_seq,
                "prediction_command_id": p_cid,
                "consume_start_sequence": s_seq,
                "consume_start_command_id": s_cid,
                "result_sequence": r_seq,
                "result_command_id": r_cid,
            }
        )
    return turns


# ── Capsule Export (`1sesh export`) ──

def export_capsule(
    *,
    db_path: Path,
    output_dir: Path,
    episode_id: Optional[str] = None,
    signing_key_path: Optional[Path] = None,
    metrics: Optional[dict[str, Any]] = None,
    causal_turns: Optional[list[dict[str, Any]]] = None,
    mind_beliefs: Optional[list[dict[str, Any]]] = None,
    stamp_tsa: bool = False,
    stamp_opentimestamps: bool = False,
    tsa_url: str = "http://timestamp.digicert.com",
    pre_rekor_witness_path: Optional[Path] = None,
    stamp_rekor: bool = False,
    rekor_attempt_index: int = 1,
    rekor_key_dir: Optional[Path] = None,
    max_inline_public_blob_bytes: int = 2 * 1024 * 1024,
) -> dict[str, Any]:
    """Export a read-only SQLite `lab.sqlite3` state directory into a portable,
    self-verifying `<episode>.crux/` directory."""
    db_path = Path(db_path).resolve()
    output_dir = Path(output_dir).resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError(f"refusing to overwrite non-empty capsule directory: {output_dir}")

    # Open read-only so live or sealed databases are never mutated
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        meta = con.execute(
            "SELECT schema_version, generation, sequence, head FROM store_meta WHERE singleton=1"
        ).fetchone()
        if meta is None:
            raise ValueError("store_meta missing singleton row")
        schema_version, generation, sequence, head = (
            int(meta[0]),
            str(meta[1]),
            int(meta[2]),
            str(meta[3]),
        )
        rows = con.execute(
            "SELECT sequence, command_id, request_hash, previous_head, event_json, head "
            "FROM events ORDER BY sequence ASC"
        ).fetchall()
        entities = con.execute(
            "SELECT key, kind, version, data_json, updated_sequence FROM entities ORDER BY key ASC"
        ).fetchall()
    finally:
        con.close()

    if len(rows) != sequence:
        raise ValueError(f"event count {len(rows)} != store_meta.sequence {sequence}")

    ep_id = episode_id or output_dir.name.removesuffix(".crux")
    for sub in ("events", "packs/blobs", "mouths", "mind", "receipts", "witnesses/tsa_roots"):
        (output_dir / sub).mkdir(parents=True, exist_ok=True)

    # 1. Verify and stream exact canonical event lines into `events/events.jsonl`
    expected_prev = rust_genesis_head(generation)
    parsed_events: list[dict[str, Any]] = []
    event_lines: list[bytes] = []
    for idx, (r_seq, r_cid, r_req_hash, r_prev, r_json, r_head) in enumerate(rows, start=1):
        ev_bytes = r_json.encode("utf-8")
        if (
            int(r_seq) != idx
            or r_prev != expected_prev
            or rust_event_head(ev_bytes) != r_head
        ):
            raise ValueError(f"source database failed hash-chain check at event {idx}")
        ev_obj = parse_strict_json(ev_bytes)
        if rust_request_hash(ev_obj["command"]) != r_req_hash:
            raise ValueError(f"source database failed request_hash check at event {idx}")
        parsed_events.append(ev_obj)
        event_lines.append(ev_bytes)
        expected_prev = r_head
    if expected_prev != head:
        raise ValueError("source database final event head != store_meta.head")

    events_raw = b"\n".join(event_lines) + (b"\n" if event_lines else b"")
    (output_dir / "events" / "events.jsonl").write_bytes(events_raw)

    corpus_manifest = {
        "schema": "onesesh.events.corpus-manifest/v1",
        "store_schema_version": schema_version,
        "generation": generation,
        "genesis_head": rust_genesis_head(generation),
        "event_count": sequence,
        "final_head": head,
        "events_jsonl_sha256": sha256_hex(events_raw),
    }
    (output_dir / "events" / "CORPUS_MANIFEST.json").write_bytes(
        canonical_v2_bytes(corpus_manifest)
    )

    # 2. Extract mouths (enrolled instrument profiles & accepted/referenced models)
    instrument_profiles: list[dict[str, Any]] = []
    model_manifests: list[dict[str, Any]] = []
    private_commitments: list[dict[str, Any]] = []
    referenced_public_digests: set[str] = set()

    for e_key, e_kind, e_ver, e_data_json, e_upd_seq in entities:
        e_data = parse_strict_json(e_data_json.encode("utf-8"))
        if e_kind == "instrument_profile":
            instrument_profiles.append(
                {"key": e_key, "version": int(e_ver), "updated_sequence": int(e_upd_seq), "data": e_data}
            )
        elif e_kind in ("accepted_model", "qwen_asset_volume"):
            model_manifests.append(
                {"key": e_key, "kind": e_kind, "version": int(e_ver), "data": e_data}
            )
        elif e_kind in ("private_artifact", "private_archive", "provider_restricted_artifact"):
            digest_val = e_key.split(":", 1)[1] if ":" in e_key else e_data.get("sha256", "")
            if HEX64_RE.match(str(digest_val)):
                private_commitments.append(
                    {
                        "commitment_kind": e_kind,
                        "sha256": str(digest_val),
                        "bytes": int(e_data.get("bytes") or e_data.get("size_bytes") or 0),
                        "redaction_policy": "possession_gated_sha256_only",
                    }
                )
        elif e_kind in ("scientific_grant", "local_collection", "accepted_evaluation"):
            _collect_hex64_digests(e_data, referenced_public_digests)

    private_sha_set = {c["sha256"] for c in private_commitments}
    # Copy bounded public artifacts into `packs/blobs/<sha256>` (never private/provider roots!)
    art_root = Path(f"{db_path}.artifacts")
    bundled_blobs: list[dict[str, Any]] = []
    if art_root.is_dir():
        for sha in sorted(referenced_public_digests - private_sha_set):
            candidate = art_root / sha[:2] / sha
            if not candidate.is_file():
                candidate = art_root / sha
            if candidate.is_file():
                sz = candidate.stat().st_size
                if sz <= max_inline_public_blob_bytes:
                    raw = candidate.read_bytes()
                    if sha256_hex(raw) == sha:
                        (output_dir / "packs" / "blobs" / sha).write_bytes(raw)
                        bundled_blobs.append({"sha256": sha, "size_bytes": sz})
                else:
                    private_commitments.append(
                        {
                            "commitment_kind": "oversized_public_artifact_commitment",
                            "sha256": sha,
                            "bytes": sz,
                            "redaction_policy": "external_cas_sha256_commitment",
                        }
                    )

    (output_dir / "mouths" / "instrument_profiles.json").write_bytes(
        canonical_v2_bytes({"schema": "onesesh.mouths.profiles/v1", "profiles": instrument_profiles})
    )
    (output_dir / "mouths" / "model_manifests.json").write_bytes(
        canonical_v2_bytes({"schema": "onesesh.mouths.models/v1", "models": model_manifests})
    )

    metrics_doc = {
        "schema": "onesesh.packs.metrics/v1",
        "episode_id": ep_id,
        "generation": generation,
        "head": head,
        "sequence": sequence,
        "metrics": metrics or {},
        "bundled_public_blobs": bundled_blobs,
    }
    (output_dir / "packs" / "metrics_manifest.json").write_bytes(canonical_v2_bytes(metrics_doc))

    # 3. Timelines (`timelines.json`) & Catches (`catches.json`)
    turns = _extract_causal_turns(parsed_events, causal_turns)
    timelines_doc = {
        "schema": "onesesh.timelines/v1",
        "episode_id": ep_id,
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "causal_turns": turns,
    }
    timelines_bytes = canonical_v2_bytes(timelines_doc)
    (output_dir / "timelines.json").write_bytes(timelines_bytes)

    catches_doc = {
        "schema": "onesesh.catches/v1",
        "episode_id": ep_id,
        "redacted_private_commitments": sorted(
            private_commitments, key=lambda c: (c["sha256"], c["commitment_kind"])
        ),
    }
    catches_bytes = canonical_v2_bytes(catches_doc)
    (output_dir / "catches.json").write_bytes(catches_bytes)

    # 4. Externalized `mind/manifest.json` (`sagrada.crux.belief-state/v2`, NOT in `manifest["files"]`!)
    beliefs_list = mind_beliefs or []
    mind_body = {
        "crux": CRUX_VERSION,
        "kind": "belief-state",
        "schema": "sagrada.crux.belief-state/v2",
        "canon_version": CANON_VERSION,
        "episode_id": ep_id,
        "ledger_head": head,
        "beliefs": beliefs_list,
    }
    mind_hash = sha256_hex(canonical_v2_bytes(mind_body))
    mind_manifest = dict(mind_body, state_hash=f"sha256:{mind_hash}")
    (output_dir / "mind" / "manifest.json").write_bytes(canonical_v2_bytes(mind_manifest))

    # Load or create Ed25519 capsule signing key early so pre-committed Rekor witnesses verify signer match
    priv_raw, pub_raw = load_or_create_signing_key(signing_key_path)
    pub_b64 = _b64url_encode(pub_raw)

    # 5. Optional pre-registration RFC-3161 TSA & Sigstore Rekor witnesses (`t_pred`)
    tsa_candidates = (tsa_url,) + tuple(u for u in DEFAULT_TSA_URLS if u != tsa_url)
    if stamp_tsa and turns:
        pred_subject = sha256_hex(
            canonical_v2_bytes(
                {
                    "generation": generation,
                    "turns": [
                        {
                            "turn_id": t["turn_id"],
                            "prediction_sequence": t["prediction_sequence"],
                            "prediction_command_id": t["prediction_command_id"],
                        }
                        for t in turns
                    ],
                }
            )
        )
        w_pred = stamp_rfc3161_standalone(
            "commitment_hash", f"sha256:{pred_subject}", output_dir, tsa_urls=tsa_candidates
        )
        (output_dir / PRED_TSA_WITNESS_REL).write_bytes(canonical_v2_bytes(w_pred))

    if pre_rekor_witness_path is not None:
        from .onesesh_rekor_witness import verify_rekor_witness_offline

        w_pre_rekor = parse_strict_json(Path(pre_rekor_witness_path).read_bytes())
        verify_rekor_witness_offline(w_pre_rekor, expected_ed25519_pubkey=pub_b64)
        (output_dir / PRED_REKOR_WITNESS_REL).write_bytes(canonical_v2_bytes(w_pre_rekor))

    # 6. Compute pre-receipt content_root over all immutable content files
    content_files = _scan_content_files(output_dir)
    content_root = sha256_hex(canonical_v2_bytes(content_files))
    causal_digest = sha256_hex(timelines_bytes)
    redacted_digest = sha256_hex(catches_bytes)

    # 7. Sign ER1 receipt (`receipts/capsule.er1.json`)
    receipt = mint_capsule_er1_receipt(
        episode_id=ep_id,
        generation=generation,
        sequence=sequence,
        head=head,
        content_root=content_root,
        causal_digest=causal_digest,
        redacted_digest=redacted_digest,
        private_key_raw=priv_raw,
    )
    (output_dir / RECEIPT_REL).write_bytes(canonical_v2_bytes(receipt))
    r_hash = er1_receipt_hash(receipt)

    # 8. Optional head RFC-3161 TSA, OpenTimestamps, & Sigstore Rekor witnesses over `receipt_hash` (`t_head`)
    if stamp_tsa:
        w_head = stamp_rfc3161_standalone(
            "receipt_hash", r_hash, output_dir, tsa_urls=tsa_candidates
        )
        (output_dir / HEAD_TSA_WITNESS_REL).write_bytes(canonical_v2_bytes(w_head))
    if stamp_opentimestamps:
        from sagrada_preflight.time_witness import stamp_ots

        w_ots = stamp_ots("receipt_hash", r_hash, output_dir)
        (output_dir / HEAD_OTS_WITNESS_REL).write_bytes(canonical_v2_bytes(w_ots.to_json()))
    if stamp_rekor:
        from .onesesh_rekor_witness import stamp_rekor_precommitment

        rk_dir = (
            Path(rekor_key_dir)
            if rekor_key_dir is not None
            else (
                Path(signing_key_path).resolve().parent / "rekor_keys"
                if signing_key_path is not None
                else output_dir.parent / ".rekor_keys"
            )
        )
        w_head_rekor = stamp_rekor_precommitment(
            study_id=ep_id,
            attempt_index=int(rekor_attempt_index),
            prediction_sha256=r_hash.split(":", 1)[-1],
            dataset_sha256=content_root,
            ed25519_priv_raw_or_b64=priv_raw,
            key_dir=rk_dir,
        )
        (output_dir / HEAD_REKOR_WITNESS_REL).write_bytes(canonical_v2_bytes(w_head_rekor))

    # Remove empty `witnesses/tsa_roots` if unused so no stray empty dirs clutter
    # 9. Build final `manifest.json` (`schema: "crux/v0"` + `capsule_schema: "sagrada.crux.episode-capsule/v1"`)
    all_declared_files = _scan_declared_bundle_files(output_dir)
    manifest = {
        "schema": BUNDLE_SCHEMA,
        "capsule_schema": CAPSULE_SCHEMA,
        "crux": CRUX_VERSION,
        "canon_version": CANON_VERSION,
        "episode_id": ep_id,
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "receipt": RECEIPT_REL,
        "capsule_content_root": content_root,
        "receipt_hash": r_hash,
        "signer_public_key": _b64url_encode(pub_raw),
        "externalized_mind": {
            "path": "mind/manifest.json",
            "byte_stability_excluded": True,
            "state_hash": f"sha256:{mind_hash}",
        },
        "files": all_declared_files,
    }
    manifest_bytes = canonical_v2_bytes(manifest)
    (output_dir / "manifest.json").write_bytes(manifest_bytes)
    return {
        "capsule_dir": str(output_dir),
        "manifest_sha256": sha256_hex(manifest_bytes),
        "receipt_hash": r_hash,
        "signer_public_key": _b64url_encode(pub_raw),
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "declared_files": len(all_declared_files),
        "causal_turns": len(turns),
    }


def _collect_hex64_digests(obj: Any, out: set[str]) -> None:
    if isinstance(obj, str):
        if HEX64_RE.match(obj):
            out.add(obj)
    elif isinstance(obj, list):
        for item in obj:
            _collect_hex64_digests(item, out)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_hex64_digests(v, out)


def _validate_bundle_relpath(rel: str) -> None:
    if (
        not isinstance(rel, str)
        or not SAFE_REL_RE.match(rel)
        or rel == "manifest.json"
        or rel.startswith(("mind/", "report/", "/"))
        or ".." in rel.split("/")
    ):
        raise CapsuleVerificationError(
            f"illegal or externalized member path in manifest.files: {rel!r}"
        )


def _iter_capsule_files(capsule_dir: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for root, dirs, files in os.walk(capsule_dir, followlinks=False):
        dirs.sort()
        files.sort()
        root_p = Path(root)
        for d in dirs:
            if (root_p / d).is_symlink():
                raise CapsuleVerificationError(f"symlink directory forbidden in capsule: {d}")
        for f in files:
            p = root_p / f
            if p.is_symlink() or not p.is_file():
                raise CapsuleVerificationError(f"non-regular file forbidden in capsule: {f}")
            rel = p.relative_to(capsule_dir).as_posix()
            out.append((rel, p))
    out.sort(key=lambda item: item[0])
    return out


def _scan_content_files(capsule_dir: Path) -> dict[str, str]:
    """Files covered by `capsule_content_root` inside the signed ER1 receipt
    (excludes `manifest.json`, `mind/*`, `report/*`, `receipts/capsule.er1.json`,
    and post-receipt `witnesses/head.*` / `witnesses/PINS.json` / `witnesses/tsa_roots/*`)."""
    post_receipt_prefixes = ("mind/", "report/", "witnesses/tsa_roots/")
    post_receipt_exact = {
        "manifest.json",
        RECEIPT_REL,
        HEAD_TSA_WITNESS_REL,
        HEAD_OTS_WITNESS_REL,
        HEAD_REKOR_WITNESS_REL,
        PINS_REL,
    }
    files: dict[str, str] = {}
    for rel, path in _iter_capsule_files(capsule_dir):
        if rel in post_receipt_exact or rel.startswith(post_receipt_prefixes):
            continue
        _validate_bundle_relpath(rel)
        files[rel] = sha256_hex(path.read_bytes())
    return files


def _scan_declared_bundle_files(capsule_dir: Path) -> dict[str, str]:
    """All immutable bundle files declared in `manifest.json["files"]`
    (excludes `manifest.json`, `mind/*`, and `report/*`)."""
    files: dict[str, str] = {}
    for rel, path in _iter_capsule_files(capsule_dir):
        if rel == "manifest.json" or rel.startswith(("mind/", "report/")):
            continue
        _validate_bundle_relpath(rel)
        files[rel] = sha256_hex(path.read_bytes())
    return files


# ── Offline Capsule Verification (`1sesh verify`) ──

def verify_capsule(
    capsule_dir: Path | str,
    *,
    trusted_pubkeys: Optional[Iterable[str]] = None,
    require_tsa: bool = False,
    require_rekor: bool = False,
) -> dict[str, Any]:
    """Verify an `<episode>.crux/` directory completely offline (zero network I/O).

    Raises `CapsuleVerificationError` on any structural, hash-chain, causal-order,
    artifact-digest, `mind/` boundary, Ed25519 signature, or RFC-3161 TSA defect.
    """
    cdir = Path(capsule_dir).resolve()
    if not cdir.is_dir() or cdir.is_symlink():
        raise CapsuleVerificationError(f"capsule directory not found or is symlink: {cdir}")

    manifest_path = cdir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise CapsuleVerificationError("missing manifest.json")
    manifest_bytes = manifest_path.read_bytes()
    manifest = parse_strict_json(manifest_bytes)
    if not isinstance(manifest, dict):
        raise CapsuleVerificationError("manifest.json must be a JSON object")
    if canonical_v2_bytes(manifest) != manifest_bytes:
        raise CapsuleVerificationError("manifest.json is not in CANON_VERSION=2 canonical byte form")
    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("capsule_schema") != CAPSULE_SCHEMA:
        raise CapsuleVerificationError("unsupported manifest schema or capsule_schema")
    if manifest.get("crux") != CRUX_VERSION or manifest.get("canon_version") != CANON_VERSION:
        raise CapsuleVerificationError("unsupported crux or canon_version")

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        raise CapsuleVerificationError("manifest.files must be a non-empty object")

    receipt_rel = manifest.get("receipt")
    if receipt_rel != RECEIPT_REL:
        raise CapsuleVerificationError(f"manifest.receipt must be {RECEIPT_REL!r}")

    mandatory = {
        "timelines.json",
        "catches.json",
        "events/CORPUS_MANIFEST.json",
        "events/events.jsonl",
        "packs/metrics_manifest.json",
        "mouths/instrument_profiles.json",
        "mouths/model_manifests.json",
        RECEIPT_REL,
    }
    missing = sorted(mandatory - set(files_map.keys()))
    if missing:
        raise CapsuleVerificationError(f"manifest.files missing mandatory members: {missing}")

    # 1. Enforce `mind/` & `report/` exclusion boundary and verify every file digest
    for rel, expected_sha in sorted(files_map.items()):
        _validate_bundle_relpath(rel)
        if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha):
            raise CapsuleVerificationError(f"invalid SHA-256 digest for member {rel!r}")
        member_path = cdir / rel
        if not member_path.is_file() or member_path.is_symlink():
            raise CapsuleVerificationError(f"declared member missing on disk: {rel!r}")
        actual_sha = sha256_hex(member_path.read_bytes())
        if actual_sha != expected_sha:
            raise CapsuleVerificationError(
                f"SHA-256 mismatch on {rel!r}: expected {expected_sha}, got {actual_sha}"
            )

    # Reject undeclared unexternalized files dropped into the capsule directory
    actual_on_disk = _scan_declared_bundle_files(cdir)
    if set(actual_on_disk.keys()) != set(files_map.keys()):
        undeclared = sorted(set(actual_on_disk.keys()) - set(files_map.keys()))
        raise CapsuleVerificationError(f"undeclared files present inside capsule: {undeclared}")

    # 2. Recompute pre-receipt `capsule_content_root` and verify signed ER1 receipt
    recomputed_content_files = _scan_content_files(cdir)
    recomputed_content_root = sha256_hex(canonical_v2_bytes(recomputed_content_files))
    if manifest.get("capsule_content_root") != recomputed_content_root:
        raise CapsuleVerificationError("manifest.capsule_content_root does not match content files")

    receipt_obj = parse_strict_json((cdir / RECEIPT_REL).read_bytes())
    er1_res = verify_er1_receipt_standalone(receipt_obj, trusted_pubkeys=trusted_pubkeys)
    asserts = receipt_obj["action"]["asserts"]
    generation = str(manifest.get("generation", ""))
    sequence = int(manifest.get("sequence", -1))
    head = str(manifest.get("head", ""))
    timelines_raw = (cdir / "timelines.json").read_bytes()
    catches_raw = (cdir / "catches.json").read_bytes()

    if (
        asserts.get("capsule_content_root") != recomputed_content_root
        or asserts.get("capsule_schema") != CAPSULE_SCHEMA
        or asserts.get("crux_version") != CRUX_VERSION
        or asserts.get("generation") != generation
        or asserts.get("ledger_head") != head
        or asserts.get("ledger_sequence") != str(sequence)
        or asserts.get("causal_chain_sha256") != sha256_hex(timelines_raw)
        or asserts.get("redacted_commitments_sha256") != sha256_hex(catches_raw)
        or receipt_obj["action"].get("resource") != f"crux://{generation}/{manifest.get('episode_id', '')}"
    ):
        raise CapsuleVerificationError("signed ER1 receipt assertions do not match capsule contents")
    if manifest.get("receipt_hash") != er1_res["receipt_hash"]:
        raise CapsuleVerificationError("manifest.receipt_hash mismatch")
    if manifest.get("signer_public_key") != receipt_obj["signature"]["public_key"]:
        raise CapsuleVerificationError("manifest.signer_public_key mismatch")

    # 3. Replay `onesesh.rust.event.v1\0` hash chain from genesis to `head`
    corpus = parse_strict_json((cdir / "events" / "CORPUS_MANIFEST.json").read_bytes())
    events_raw = (cdir / "events" / "events.jsonl").read_bytes()
    if (
        corpus.get("generation") != generation
        or corpus.get("event_count") != sequence
        or corpus.get("final_head") != head
        or corpus.get("genesis_head") != rust_genesis_head(generation)
        or corpus.get("events_jsonl_sha256") != sha256_hex(events_raw)
    ):
        raise CapsuleVerificationError("events/CORPUS_MANIFEST.json mismatch")

    raw_lines = [ln for ln in events_raw.split(b"\n") if ln]
    if len(raw_lines) != sequence:
        raise CapsuleVerificationError(
            f"events.jsonl line count {len(raw_lines)} != expected sequence {sequence}"
        )

    expected_prev = rust_genesis_head(generation)
    events_by_seq: dict[int, dict[str, Any]] = {}
    for idx, ln in enumerate(raw_lines, start=1):
        ev = parse_strict_json(ln)
        if not isinstance(ev, dict):
            raise CapsuleVerificationError(f"event {idx} is not a JSON object")
        if (
            ev.get("generation") != generation
            or ev.get("sequence") != idx
            or ev.get("previous_head") != expected_prev
        ):
            raise CapsuleVerificationError(f"event {idx} chain linkage mismatch")
        cmd = ev.get("command")
        if not isinstance(cmd, dict) or rust_request_hash(cmd) != ev.get("request_hash"):
            raise CapsuleVerificationError(f"event {idx} request_hash mismatch")
        if canonical_v2_bytes(ev) != ln:
            raise CapsuleVerificationError(f"event {idx} is not in canonical_v2 byte form")
        expected_prev = rust_event_head(ln)
        events_by_seq[idx] = ev

    if expected_prev != head:
        raise CapsuleVerificationError("replayed ledger chain head does not match manifest.head")

    # 4. Verify causal ordering (`seq(prediction) < seq(attempt.consume_start) < seq(result)`)
    timelines = parse_strict_json(timelines_raw)
    turns = timelines.get("causal_turns")
    if not isinstance(turns, list):
        raise CapsuleVerificationError("timelines.causal_turns must be a list")
    for turn in turns:
        if not isinstance(turn, dict):
            raise CapsuleVerificationError("causal turn entry must be an object")
        p_seq = turn.get("prediction_sequence")
        s_seq = turn.get("consume_start_sequence")
        r_seq = turn.get("result_sequence")
        if not (
            isinstance(p_seq, int)
            and isinstance(s_seq, int)
            and isinstance(r_seq, int)
            and 1 <= p_seq < s_seq < r_seq <= sequence
        ):
            raise CapsuleVerificationError(
                f"causal non-retroactivity violated in turn {turn.get('turn_id')!r}: "
                f"require 1 <= prediction({p_seq}) < consume_start({s_seq}) < result({r_seq}) <= {sequence}"
            )
        if (
            events_by_seq[p_seq]["command"]["command_id"] != turn.get("prediction_command_id")
            or events_by_seq[s_seq]["command"]["command_id"] != turn.get("consume_start_command_id")
            or events_by_seq[r_seq]["command"]["command_id"] != turn.get("result_command_id")
        ):
            raise CapsuleVerificationError(
                f"causal turn {turn.get('turn_id')!r} command_id does not match committed event"
            )

    # 5. Verify `packs/` bundled public blobs and metrics bindings
    metrics_manifest = parse_strict_json((cdir / "packs" / "metrics_manifest.json").read_bytes())
    if (
        metrics_manifest.get("generation") != generation
        or metrics_manifest.get("head") != head
        or metrics_manifest.get("sequence") != sequence
    ):
        raise CapsuleVerificationError("packs/metrics_manifest.json head/sequence mismatch")
    for blob in metrics_manifest.get("bundled_public_blobs") or []:
        b_sha = blob.get("sha256", "")
        b_rel = f"packs/blobs/{b_sha}"
        if b_rel not in files_map:
            raise CapsuleVerificationError(f"bundled blob {b_rel} missing from manifest.files")
        b_bytes = (cdir / b_rel).read_bytes()
        if len(b_bytes) != blob.get("size_bytes") or sha256_hex(b_bytes) != b_sha:
            raise CapsuleVerificationError(f"bundled blob {b_rel} size or SHA-256 mismatch")

    # 6. Verify externalized `mind/manifest.json` shape (if present; modifying `mind/`
    #    is explicitly allowed across revisions without breaking byte-stable `files`,
    #    unless corrupt JSON!)
    mind_file = cdir / "mind" / "manifest.json"
    mind_status = "absent"
    if mind_file.is_file():
        mind_doc = parse_strict_json(mind_file.read_bytes())
        if mind_doc.get("crux") != CRUX_VERSION or mind_doc.get("kind") != "belief-state":
            raise CapsuleVerificationError("externalized mind/manifest.json has invalid crux header")
        mind_status = "externalized_v2_valid"

    # 7. Offline RFC-3161 TSA Witness verification (if present or required)
    tsa_results: dict[str, Any] = {}
    pred_tsa_path = cdir / PRED_TSA_WITNESS_REL
    head_tsa_path = cdir / HEAD_TSA_WITNESS_REL
    if require_tsa and not head_tsa_path.is_file():
        raise CapsuleVerificationError("RFC-3161 TSA witness required but witnesses/head.rfc3161.witness.json is absent")

    if pred_tsa_path.is_file():
        w_pred_obj = parse_strict_json(pred_tsa_path.read_bytes())
        tsa_results["prediction"] = verify_rfc3161_witness_offline(w_pred_obj, cdir)
    if head_tsa_path.is_file():
        w_head_obj = parse_strict_json(head_tsa_path.read_bytes())
        subj = str((w_head_obj.get("subject") or {}).get("value", "")).split(":", 1)[-1]
        expect_subj = er1_res["receipt_hash"].split(":", 1)[-1]
        if subj != expect_subj:
            raise CapsuleVerificationError("head RFC-3161 witness subject does not match ER1 receipt_hash")
        tsa_results["head"] = verify_rfc3161_witness_offline(w_head_obj, cdir)

    if "prediction" in tsa_results and "head" in tsa_results:
        if tsa_results["prediction"]["gen_time_utc"] > tsa_results["head"]["gen_time_utc"]:
            raise CapsuleVerificationError(
                "TSA non-retroactivity violated: prediction TSA timestamp is later than head TSA timestamp"
            )

    # 8. Offline Sigstore Rekor Witness verification (Gate C6 — zero network sockets)
    rekor_results: dict[str, Any] = {}
    pred_rekor_path = cdir / PRED_REKOR_WITNESS_REL
    head_rekor_path = cdir / HEAD_REKOR_WITNESS_REL
    if require_rekor and not (pred_rekor_path.is_file() or head_rekor_path.is_file()):
        raise CapsuleVerificationError(
            "Sigstore Rekor witness required but neither prediction.rekor.inclusion.json nor rekor.inclusion.json is present"
        )
    if pred_rekor_path.is_file() or head_rekor_path.is_file():
        from .onesesh_rekor_witness import RekorVerificationError, verify_rekor_witness_offline

        try:
            if pred_rekor_path.is_file():
                raw_pr = pred_rekor_path.read_bytes()
                w_pr_obj = parse_strict_json(raw_pr)
                if canonical_v2_bytes(w_pr_obj) != raw_pr:
                    raise CapsuleVerificationError(
                        f"{PRED_REKOR_WITNESS_REL} is not in CANON_VERSION=2 canonical byte form"
                    )
                rekor_results["prediction"] = verify_rekor_witness_offline(
                    w_pr_obj,
                    expected_ed25519_pubkey=er1_res["signer"],
                )
            if head_rekor_path.is_file():
                raw_hr = head_rekor_path.read_bytes()
                w_hr_obj = parse_strict_json(raw_hr)
                if canonical_v2_bytes(w_hr_obj) != raw_hr:
                    raise CapsuleVerificationError(
                        f"{HEAD_REKOR_WITNESS_REL} is not in CANON_VERSION=2 canonical byte form"
                    )
                expect_rcpt_sha = er1_res["receipt_hash"].split(":", 1)[-1]
                hr_ver = verify_rekor_witness_offline(
                    w_hr_obj,
                    expected_prediction_sha256=expect_rcpt_sha,
                    expected_ed25519_pubkey=er1_res["signer"],
                )
                if hr_ver["dataset_sha256"] != recomputed_content_root:
                    raise CapsuleVerificationError(
                        "head Sigstore Rekor witness dataset_sha256 does not match capsule_content_root"
                    )
                rekor_results["head"] = hr_ver
        except RekorVerificationError as exc:
            raise CapsuleVerificationError(f"Sigstore Rekor offline verification failed: {exc}") from exc

    if "prediction" in rekor_results and "head" in rekor_results:
        pr_ver = rekor_results["prediction"]
        hr_ver = rekor_results["head"]
        if (
            pr_ver["integrated_time"] > hr_ver["integrated_time"]
            or pr_ver["virtual_log_index"] >= hr_ver["virtual_log_index"]
        ):
            raise CapsuleVerificationError(
                "Rekor non-retroactivity violated: prediction Rekor entry is not strictly earlier than head Rekor entry"
            )

    return {
        "ok": True,
        "capsule_schema": CAPSULE_SCHEMA,
        "bundle_schema": BUNDLE_SCHEMA,
        "episode_id": manifest.get("episode_id"),
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "declared_files": len(files_map),
        "causal_turns_verified": len(turns),
        "signer_public_key": er1_res["signer"],
        "receipt_hash": er1_res["receipt_hash"],
        "mind_status": mind_status,
        "tsa_witnesses": tsa_results,
        "rekor_witnesses": rekor_results,
    }
