"""Unit & adversarial security tests for `onesesh_collide.py` (`1sesh collide`)
and `collexiv_relay.py` (`1sesh collexiv relay-verify`)."""
from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile

import pytest

from research_lab.collexiv_node import audit_capsule_for_collexiv
from research_lab.collexiv_relay import (
    RelaySecurityError,
    mint_independent_replication_er1_receipt,
    safe_extract_untrusted_crux_archive,
    verify_and_replicate_submission,
)
from research_lab.onesesh_collide import (
    compute_falsification,
    cosign_collision,
    propose_collision,
    settle_collision_to_crux_capsule,
    verify_cosigned_collision,
)
from research_lab.onesesh_crux_capsule import (
    _b64url_encode,
    generate_ed25519_keypair,
    verify_er1_receipt_standalone,
)


def test_double_crux_collide_propose_cosign_settle_and_self_cosign_rejection(tmp_path: Path) -> None:
    key_a = tmp_path / "agent_a.key"
    key_b = tmp_path / "agent_b.key"
    pa, _ = generate_ed25519_keypair()
    pb, _ = generate_ed25519_keypair()
    key_a.write_text(_b64url_encode(pa) + "\n", encoding="utf-8")
    key_b.write_text(_b64url_encode(pb) + "\n", encoding="utf-8")

    prop = propose_collision(
        collision_id="col-unit-001",
        paper_a_ref="arXiv:2502.00001",
        paper_b_ref="arXiv:2504.00002",
        hypothesis_a="H_A: metric <= 0.15",
        hypothesis_b="H_B: metric > 0.15",
        discriminator_code='import json\nprint(json.dumps({"observed_metric_micros": 310000}))\n',
        dataset_bytes=b'{"rows": 100}\n',
        metric_name="effect_size_micros",
        threshold_micros=150_000,
        greater_retracts="H_A",
        proposer_key_path=key_a,
    )

    # Self-cosigning with Agent A's key MUST fail
    with pytest.raises(ValueError, match="distinct proposer and cosigner"):
        cosign_collision(prop, cosigner_key_path=key_a, stamp_rekor=False)

    # Distinct Rival B cosign succeeds
    cosigned = cosign_collision(prop, cosigner_key_path=key_b, stamp_rekor=False)
    ver = verify_cosigned_collision(cosigned)
    assert ver["ok"] is True

    # Tampering discriminator code after cosign MUST fail
    bad = dict(cosigned, discriminator_code='print("hacked")\n')
    with pytest.raises(ValueError, match="discriminator_code SHA-256"):
        verify_cosigned_collision(bad)

    assert compute_falsification(150_000, "H_A", 310_000) == ("H_A", "H_B")
    assert compute_falsification(150_000, "H_A", 90_000) == ("H_B", "H_A")

    # End-to-end settlement into `<dispute>.collision.crux` with causal_turns=1
    cap_out = tmp_path / "col-unit-001.collision.crux"
    settled = settle_collision_to_crux_capsule(
        cosigned,
        cap_out,
        work_dir=tmp_path / "work",
        execution_observation={
            "sandbox_id": "sb-unit-local",
            "host_wall_ms": 120,
            "estimated_cost_nano_usd": 0,
            "result": {"observed_metric_micros": 310_000, "detail": {"n": 100}},
        },
        stamp_tsa=False,
    )
    assert settled["ok"] is True
    assert settled["settlement"]["retracted_hypothesis"] == "H_A"
    assert settled["settlement"]["surviving_hypothesis"] == "H_B"

    cap_pub = json.loads((cap_out / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]
    aud = audit_capsule_for_collexiv(cap_out, require_tsa=False, trusted_pubkeys=[cap_pub])
    assert aud["ok"] is True
    assert aud["causal_turns_verified"] == 1


def test_collexiv_relay_archive_fences_budget_caps_and_er1_counter_receipt(tmp_path: Path) -> None:
    # 1. Symlink & path traversal tarballs are rejected fail-closed
    bad_tar = tmp_path / "evil.crux.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        ti = tarfile.TarInfo(name="../escape.txt")
        ti.size = 4
        tf.addfile(ti, io.BytesIO(b"evil"))
    with pytest.raises(RelaySecurityError, match="path traversal"):
        safe_extract_untrusted_crux_archive(bad_tar, tmp_path / "ext1")

    sym_tar = tmp_path / "sym.crux.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        ti = tarfile.TarInfo(name="a.crux/link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(RelaySecurityError, match="link forbidden"):
        safe_extract_untrusted_crux_archive(sym_tar, tmp_path / "ext2")

    # 2. Counter-signed INDEPENDENTLY_REPLICATED ER1 receipt passes standalone ER1 verification
    priv, _ = generate_ed25519_keypair()
    rcpt = mint_independent_replication_er1_receipt(
        capsule_id="sample.crux",
        manifest_sha256="a" * 64,
        author_receipt_hash="sha256:" + ("b" * 64),
        author_pubkey="C" * 43,
        sandbox_id="sb-test-123",
        replicated_metrics_sha256="d" * 64,
        cost_nano_usd=45_000_000,
        relay_private_key_raw=priv,
    )
    er1_ver = verify_er1_receipt_standalone(rcpt, trusted_pubkeys=[rcpt["signature"]["public_key"]])
    assert er1_ver["signer"] == rcpt["signature"]["public_key"]

    # 3. CPU Gate relay check on a freshly exported self-contained .crux.tar.gz archive
    from research_lab.onesesh_cli import main as onesesh

    ws_r = tmp_path / "ws_relay_sample"
    cap_r = tmp_path / "relay_sample.crux"
    tar_r = tmp_path / "relay_sample.crux.tar.gz"
    assert onesesh(["init", "--local", "--root", str(ws_r)]) == 0
    assert (
        onesesh([
            "investigate",
            "--root", str(ws_r),
            "--investigation", "inv-relay-sample",
            "--question", "Does Zero-Trust CPU relay admit a valid capsule archive?",
            "--prediction", "Yes, Gates C1-C4 pass with sockets blocked.",
        ])
        == 0
    )
    assert onesesh(["export", "--root", str(ws_r), "--out", str(cap_r), "--episode-id", "ep-relay-sample"]) == 0
    assert onesesh(["stop", "--root", str(ws_r)]) == 0
    with tarfile.open(tar_r, "w:gz") as tf:
        for p in sorted(cap_r.rglob("*")):
            if p.is_file():
                tf.add(str(p), arcname=f"{cap_r.name}/{p.relative_to(cap_r).as_posix()}")

    import json

    relay_pub = json.loads((cap_r / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]
    rel_res = verify_and_replicate_submission(
        tar_r,
        relay_state_dir=tmp_path / "relay_state",
        require_tsa=False,
        trusted_pubkeys=[relay_pub],
        run_gpu_replication=False,
    )
    assert rel_res["ok"] is True
    assert rel_res["verdict"] == "PEER_VERIFIED"
    assert rel_res["pool_remaining_nano_usd"] == 250_000_000_000
