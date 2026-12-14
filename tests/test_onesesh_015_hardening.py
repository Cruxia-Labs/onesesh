"""Comprehensive `onesesh 0.1.5` hardening tests covering:
  1. `1sesh verify` direct support for `.crux/`, `.crux.tar.gz`, `.bundle.json`, and signed `cruxia` CLI `.crux.json` receipts.
  2. Duplicate tar archive member rejection.
  3. `1sesh ask` positional query AND `--query` across `.crux/`, `.crux.tar.gz`, and `.bundle.json`.
  4. Hardened RFC-3161 TSA trust store (rejecting self-signed back-dated 2020-01-01 TSA stuffed into `witnesses/PINS.json`!).
  5. Embedded 69-key / 326-capsule Cruxia signer registry (rejecting stranger-signed forgeries in `collexiv audit`, `--require-cruxia-pin`, and re-signed known `episode_id` / `content_root` capsules).
  6. Pure-Python embedded SQLite workspace fallback when `labd` binary is absent.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

from asn1crypto import cms, core as asn1_core, tsp, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest

from research_lab.collexiv_node import VERDICT_REJECTED, audit_capsule_for_collexiv
from research_lab.onesesh_cli import main as onesesh
from research_lab.onesesh_crux_capsule import (
    CapsuleVerificationError,
    HEAD_TSA_WITNESS_REL,
    PINNED_CRUXIA_CAPSULE_BY_EPISODE_ID,
    PINNED_CRUXIA_SIGNER_PUBKEYS,
    PINS_REL,
    RECEIPT_REL,
    SIGNER_TRUST_PINNED_CRUXIA,
    SIGNER_TRUST_UNPINNED,
    WITNESS_CONTEXT,
    _b64url_encode,
    _scan_content_files,
    _scan_declared_bundle_files,
    canonical_cruxia_receipt_v2_bytes,
    canonical_v2_bytes,
    er1_receipt_hash,
    generate_ed25519_keypair,
    mint_capsule_er1_receipt,
    sha256_hex,
    verify_capsule,
)
from research_lab.onesesh_pull_and_mcp import pack_crux_tarball_deterministic


def _build_synthetic_self_signed_rfc3161_witness(
    subject_kind: str,
    subject_value: str,
    capsule_dir: Path,
    *,
    gen_dt: datetime = datetime(2020, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
) -> tuple[dict, Path]:
    """Forge a valid CMS/ASN.1 RFC-3161 TimeStampToken signed by an attacker-controlled
    self-signed RSA-2048 certificate back-dated to 2020-01-01 and stuffed into
    `witnesses/PINS.json` + `witnesses/tsa_roots/<sha>.der` (exact Claude C2 T8 attack)."""
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "C2 AUDIT TEST - NOT A REAL TSA"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(subject_name)
        .public_key(rsa_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2019, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
        .not_valid_after(datetime(2035, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        .sign(rsa_priv, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_sha = sha256_hex(cert_der)
    pem_path = capsule_dir.parent / f"forged_tsa_{cert_sha[:12]}.pem"
    pem_path.write_bytes(cert_pem)

    digest_hex = subject_value.split(":", 1)[-1]
    tst_info = tsp.TSTInfo({
        "version": "v1",
        "policy": "1.2.3.4.1",
        "message_imprint": {
            "hash_algorithm": {"algorithm": "sha256"},
            "hashed_message": bytes.fromhex(digest_hex),
        },
        "serial_number": 123456,
        "gen_time": gen_dt,
    })
    tst_bytes = tst_info.dump()
    tst_sha = hashlib.sha256(tst_bytes).digest()

    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({
            "type": "content_type",
            "values": ["tst_info"],
        }),
        cms.CMSAttribute({
            "type": "message_digest",
            "values": [asn1_core.OctetString(tst_sha)],
        }),
    ])
    sig_bytes = rsa_priv.sign(signed_attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
    asn1_cert = asn1_x509.Certificate.load(cert_der)
    signer_info = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({
            "issuer_and_serial_number": cms.IssuerAndSerialNumber({
                "issuer": asn1_cert.issuer,
                "serial_number": asn1_cert.serial_number,
            })
        }),
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": signed_attrs,
        "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
        "signature": sig_bytes,
    })
    content_info = cms.ContentInfo({
        "content_type": "signed_data",
        "content": cms.SignedData({
            "version": "v3",
            "digest_algorithms": [{"algorithm": "sha256"}],
            "encap_content_info": {
                "content_type": "tst_info",
                "content": asn1_core.ParsableOctetString(tst_bytes),
            },
            "certificates": [asn1_cert],
            "signer_infos": [signer_info],
        }),
    })
    token_der = content_info.dump()

    roots_dir = capsule_dir / "witnesses" / "tsa_roots"
    roots_dir.mkdir(parents=True, exist_ok=True)
    (roots_dir / f"{cert_sha}.der").write_bytes(cert_der)
    pins_doc = {"schema": "cruxia:witness-pins/v0", "tsa_cert_sha256": [cert_sha]}
    (capsule_dir / PINS_REL).write_bytes(canonical_v2_bytes(pins_doc))

    witness_doc = {
        "anchor": {
            "rfc3161": {
                "hash_alg": "sha256",
                "tsa_cert_sha256": cert_sha,
                "tsa_url": "http://forged-self-signed.invalid",
            }
        },
        "asserted_time_utc": gen_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "context": WITNESS_CONTEXT,
        "role": "upper_bound",
        "subject": {"kind": subject_kind, "value": subject_value},
        "token_b64": base64.b64encode(token_der).decode("ascii"),
        "witness_kind": "rfc3161",
    }
    return witness_doc, pem_path


def _export_fresh_local_capsule(tmp_path: Path, name: str, *, episode_id: str | None = None) -> Path:
    ws = tmp_path / f"ws_{name}"
    cap = tmp_path / f"{name}.crux"
    assert onesesh(["init", "--local", "--root", str(ws), "--no-daemon"]) == 0
    assert (
        onesesh([
            "export",
            "--root",
            str(ws),
            "--out",
            str(cap),
            "--episode-id",
            episode_id or f"local-{name}",
        ])
        == 0
    )
    onesesh(["stop", "--root", str(ws)])
    return cap


def _dir_to_browser_bundle(cap_dir: Path) -> dict:
    files = {}
    for p in sorted(cap_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(cap_dir).as_posix()
        raw = p.read_bytes()
        try:
            files[rel] = raw.decode("utf-8")
        except UnicodeDecodeError:
            files[rel] = {"b64": base64.b64encode(raw).decode("ascii")}
    return {"capsule_id": cap_dir.name, "files": files}


def test_pinned_registry_counts() -> None:
    assert len(PINNED_CRUXIA_SIGNER_PUBKEYS) == 69
    assert len(PINNED_CRUXIA_CAPSULE_BY_EPISODE_ID) == 326


def test_verify_and_ask_across_dir_targz_and_bundle_plus_duplicate_tar_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cap_dir = _export_fresh_local_capsule(tmp_path, "multiformat")
    tar_path = tmp_path / "multiformat.crux.tar.gz"
    pack_crux_tarball_deterministic(cap_dir, tar_path)

    bundle_path = tmp_path / "multiformat.bundle.json"
    bundle_path.write_text(json.dumps(_dir_to_browser_bundle(cap_dir)), encoding="utf-8")

    # 1. `1sesh verify` succeeds directly on dir, .crux.tar.gz, and .bundle.json (marking SELF_SIGNED_UNPINNED)
    for target, expected_fmt in (
        (cap_dir, "crux_dir"),
        (tar_path, "crux_tar_gz"),
        (bundle_path, "crux_bundle_json"),
    ):
        capsys.readouterr()
        assert onesesh(["verify", str(target)]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["container_format"] == expected_fmt
        assert out["signer_trust"] == SIGNER_TRUST_UNPINNED

        # `--require-cruxia-pin` MUST reject an unpinned stranger key fail-closed!
        assert onesesh(["verify", str(target), "--require-cruxia-pin"]) == 1

    # 2. `1sesh ask` supports BOTH positional query AND `--query` across dir, .crux.tar.gz, and .bundle.json!
    for target in (cap_dir, tar_path, bundle_path):
        capsys.readouterr()
        assert onesesh(["ask", str(target), "summary"]) == 0
        ans_pos = json.loads(capsys.readouterr().out)
        assert ans_pos["ok"] is True
        assert ans_pos["route_rule"] == "R_capsule_summary"

        capsys.readouterr()
        assert onesesh(["ask", str(target), "--query", "summary"]) == 0
        ans_flag = json.loads(capsys.readouterr().out)
        assert ans_flag["answer"] == ans_pos["answer"]

        capsys.readouterr()
        assert onesesh(["ask", str(target), "verify"]) == 0
        ans_ver = json.loads(capsys.readouterr().out)
        assert ans_ver["answer"] == "VERIFIED"

    # 3. Duplicate tar archive member MUST fail closed
    dup_tar = tmp_path / "dup.crux.tar.gz"
    buf = io.BytesIO()
    man_bytes = (cap_dir / "manifest.json").read_bytes()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz) as tf:
            for name in ("dup.crux/manifest.json", "./dup.crux/manifest.json"):
                ti = tarfile.TarInfo(name=name)
                ti.size = len(man_bytes)
                tf.addfile(ti, io.BytesIO(man_bytes))
    dup_tar.write_bytes(buf.getvalue())
    with pytest.raises(CapsuleVerificationError, match="Duplicate tar archive member"):
        verify_capsule(dup_tar)


def test_signed_cruxia_cli_receipt_verification_and_tamper_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    priv_raw, pub_raw = generate_ed25519_keypair()
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(priv_raw)
    pub_b64 = _b64url_encode(pub_raw)

    receipt_body = {
        "schema": "cruxia.fragment-coverage-receipt/v2",
        "canon_version": 2,
        "created_utc": "2026-12-13T00:00:00Z",
        "module_name": "model.py:build_workload",
        "mode": "qualify",
        "silicon_id": "nvidia_sm90_hopper",
        "telemetry_enabled": False,
        "module_badge": "WHOLE_MODULE_VERIFIED_12_OF_12",
        "whole_module_verified": True,
        "pct_module_runtime_verified": 100.0,
        "verified_runtime_ms": 1.23456,
        "fragments": [
            {
                "fragment_id": "frag_00",
                "gates_passed": 12,
                "gates_total": 12,
                "fwd_max_err_vs_fp64": 0.00001234,
                "verification_status": "VERIFIED_12_OF_12",
            }
        ],
    }
    canon_sha = sha256_hex(canonical_cruxia_receipt_v2_bytes(receipt_body))

    # 1. Unsigned receipt MUST fail closed!
    unsigned_path = tmp_path / "unsigned.crux.json"
    unsigned_doc = {**receipt_body, "receipt_canon_v2_sha256": canon_sha}
    unsigned_path.write_text(json.dumps(unsigned_doc, indent=2), encoding="utf-8")
    assert onesesh(["verify", str(unsigned_path)]) == 1

    # 2. Signed receipt verifies 100% offline via `1sesh verify`!
    sig_raw = ed_priv.sign(b"cruxia.receipt.v2\x00" + bytes.fromhex(canon_sha))
    signed_doc = {
        **receipt_body,
        "receipt_canon_v2_sha256": canon_sha,
        "signature": {
            "algorithm": "ed25519",
            "domain": "cruxia.receipt.v2",
            "public_key": pub_b64,
            "value": _b64url_encode(sig_raw),
        },
    }
    signed_path = tmp_path / "signed_qualify.crux.json"
    signed_path.write_text(json.dumps(signed_doc, indent=2, sort_keys=True), encoding="utf-8")

    capsys.readouterr()
    assert onesesh(["verify", str(signed_path)]) == 0
    ver = json.loads(capsys.readouterr().out)
    assert ver["ok"] is True
    assert ver["container_format"] == "cruxia_receipt_json"
    assert ver["receipt_canon_v2_sha256"] == canon_sha
    assert ver["signer_public_key"] == pub_b64
    assert ver["signer_trust"] == SIGNER_TRUST_UNPINNED

    # Pinning with `--pubkey` upgrades signer_trust to PINNED_EXTERNAL
    capsys.readouterr()
    assert onesesh(["verify", str(signed_path), "--pubkey", pub_b64]) == 0
    ver_pin = json.loads(capsys.readouterr().out)
    assert ver_pin["signer_trust"] == "PINNED_EXTERNAL"

    # Tampering a float or string and recomputing hash without re-signing fails closed!
    tampered_doc = dict(signed_doc, silicon_id="nvidia_sm100_blackwell")
    tampered_body = {k: v for k, v in tampered_doc.items() if k not in ("receipt_canon_v2_sha256", "signature")}
    tampered_doc["receipt_canon_v2_sha256"] = sha256_hex(canonical_cruxia_receipt_v2_bytes(tampered_body))
    tampered_path = tmp_path / "tampered_qualify.crux.json"
    tampered_path.write_text(json.dumps(tampered_doc, indent=2), encoding="utf-8")
    assert onesesh(["verify", str(tampered_path)]) == 1


def test_claude_c2_t8_t9b_self_signed_backdated_tsa_and_stranger_forgery_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exact reproduction of Claude C2's T8 & T9b forgery:
    altered content + fresh stranger Ed25519 key + self-signed back-dated 2020-01-01
    RFC-3161 TSA certificate stuffed into `witnesses/PINS.json`."""
    forged_cap = _export_fresh_local_capsule(tmp_path, "c2_t8_forged", episode_id="forged-c2-study-999")
    manifest = json.loads((forged_cap / "manifest.json").read_text(encoding="utf-8"))
    rcpt = json.loads((forged_cap / RECEIPT_REL).read_bytes())
    r_hash = er1_receipt_hash(rcpt)

    # Inject self-signed 2020-01-01 RFC-3161 TSA witness into the capsule and reseal manifest.files
    w_head, custom_pem = _build_synthetic_self_signed_rfc3161_witness("receipt_hash", r_hash, forged_cap)
    (forged_cap / HEAD_TSA_WITNESS_REL).write_bytes(canonical_v2_bytes(w_head))
    manifest["files"] = _scan_declared_bundle_files(forged_cap)
    (forged_cap / "manifest.json").write_bytes(canonical_v2_bytes(manifest))

    # 1. `1sesh verify <forged> --require-tsa` MUST FAIL CLOSED (exit code 1)!
    capsys.readouterr()
    assert onesesh(["verify", str(forged_cap), "--require-tsa"]) == 1
    err_json = json.loads(capsys.readouterr().err)
    assert err_json["ok"] is False
    assert "DigiCert" in err_json["error"] or "self-signed" in err_json["error"]

    # 2. `1sesh collexiv audit <forged>` MUST FAIL CLOSED (exit code 1, verdict REJECTED)!
    capsys.readouterr()
    assert onesesh(["collexiv", "audit", str(forged_cap)]) == 1
    aud_json = json.loads(capsys.readouterr().out)
    assert aud_json["ok"] is False
    assert aud_json["verdict"] == VERDICT_REJECTED

    # 3. Even with `--no-require-tsa`, `1sesh collexiv audit <forged>` STILL FAILS CLOSED because signer is unpinned!
    capsys.readouterr()
    assert onesesh(["collexiv", "audit", str(forged_cap), "--no-require-tsa"]) == 1
    aud_notsa = json.loads(capsys.readouterr().out)
    assert aud_notsa["ok"] is False
    assert aud_notsa["verdict"] == VERDICT_REJECTED

    # 4. Explicit `--trusted-tsa-cert <pem>` override works ONLY when caller intentionally supplies it
    capsys.readouterr()
    assert onesesh(["verify", str(forged_cap), "--require-tsa", "--trusted-tsa-cert", str(custom_pem)]) == 0
    ver_override = json.loads(capsys.readouterr().out)
    assert ver_override["ok"] is True
    assert ver_override["tsa_witnesses"]["head"]["tsa_trust"] == "PINNED_CALLER_CERT"


def test_resigned_known_cruxia_episode_id_rejected_even_without_flags(tmp_path: Path) -> None:
    """Re-signing or spoofing a known Cruxia `episode_id` (e.g. `paper-a-corpus-audit`) with a
    stranger Ed25519 key MUST fail closed even on bare `1sesh verify` without `--require-cruxia-pin`."""
    hijacked_cap = _export_fresh_local_capsule(tmp_path, "hijack_paper_a", episode_id="paper-a-corpus-audit")
    assert onesesh(["verify", str(hijacked_cap)]) == 1
    with pytest.raises(CapsuleVerificationError, match="pinned in Cruxia registry"):
        verify_capsule(hijacked_cap)

    # Explicit `--pubkey` override permits intentional local testing
    own_pub = json.loads((hijacked_cap / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]
    res = verify_capsule(hijacked_cap, trusted_pubkeys=[own_pub])
    assert res["ok"] is True
    assert res["signer_trust"] == "PINNED_EXTERNAL"


def test_embedded_sqlite_fallback_when_labd_binary_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify `1sesh init --local`, `investigate`, `status`, and `export` succeed cleanly
    via pure-Python embedded SQLite ledger even when `labd` binary is not installed."""
    def _no_labd(_explicit=None):
        raise FileNotFoundError("simulated missing labd binary")

    monkeypatch.setattr("research_lab.onesesh_cli._find_labd_binary", _no_labd)
    ws = tmp_path / "ws_embedded"
    cap = tmp_path / "embedded.crux"
    assert onesesh(["init", "--local", "--root", str(ws)]) == 0
    assert onesesh(["status", "--root", str(ws)]) == 0
    assert (
        onesesh([
            "investigate",
            "--root",
            str(ws),
            "--investigation",
            "inv-emb-1",
            "--question",
            "Does pure-Python embedded SQLite ledger export a spec-valid .crux v2 capsule?",
            "--prediction",
            "Yes, verify_capsule passes 100% offline.",
        ])
        == 0
    )
    assert onesesh(["export", "--root", str(ws), "--out", str(cap), "--episode-id", "local-emb-test"]) == 0
    ver = verify_capsule(cap)
    assert ver["ok"] is True
    assert ver["sequence"] == 8
