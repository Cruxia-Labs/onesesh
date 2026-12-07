"""Offline conformance & adversarial tamper tests for Sigstore `Rekor` Gate C6 (`onesesh_rekor_witness.py`)."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import socket

import pytest

from research_lab.onesesh_crux_capsule import generate_ed25519_keypair
from research_lab.onesesh_rekor_witness import (
    RekorVerificationError,
    build_signed_precommitment,
    verify_precommitment_signature,
    verify_rekor_witness_offline,
)

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "rekor_prediction_witness.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_build_and_verify_ed25519_precommitment() -> None:
    priv, _ = generate_ed25519_keypair()
    doc = build_signed_precommitment(
        study_id="unit-study-001",
        attempt_index=1,
        prediction_sha256="a" * 64,
        dataset_sha256="b" * 64,
        ed25519_priv_raw_or_b64=priv,
    )
    sha = verify_precommitment_signature(doc, expected_ed25519_pubkey=doc["author_ed25519_pubkey"])
    assert len(sha) == 64

    tampered = copy.deepcopy(doc)
    tampered["attempt_index"] = 2
    with pytest.raises(RekorVerificationError, match="Ed25519 signature invalid"):
        verify_precommitment_signature(tampered)


def test_real_rekor_witness_verifies_100_percent_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_network(*args, **kwargs):
        raise RuntimeError("Network socket forbidden during Gate C6 offline Rekor verification!")

    monkeypatch.setattr(socket, "socket", _forbid_network)
    doc = _load_fixture()
    res = verify_rekor_witness_offline(
        doc,
        expected_prediction_sha256=doc["commitment"]["prediction_sha256"],
        expected_ed25519_pubkey=doc["commitment"]["author_ed25519_pubkey"],
    )
    assert res["ok"] is True
    assert res["status"] == "VERIFIED_REKOR"
    assert res["attempt_index"] == 1
    assert res["tree_size"] > 4_000_000_000


def test_rekor_tamper_signed_entry_timestamp_rejected() -> None:
    doc = _load_fixture()
    orig = doc["rekor_entry"]["verification"]["signedEntryTimestamp"]
    doc["rekor_entry"]["verification"]["signedEntryTimestamp"] = (
        orig[:-4] + ("B" if orig[-4] == "A" else "A") + orig[-3:]
    )
    with pytest.raises(RekorVerificationError, match="SignedEntryTimestamp"):
        verify_rekor_witness_offline(doc)


def test_rekor_tamper_merkle_inclusion_node_rejected() -> None:
    doc = _load_fixture()
    h0 = doc["rekor_entry"]["verification"]["inclusionProof"]["hashes"][0]
    doc["rekor_entry"]["verification"]["inclusionProof"]["hashes"][0] = (
        ("1" if h0[0] == "0" else "0") + h0[1:]
    )
    with pytest.raises(RekorVerificationError, match="Merkle inclusion proof failed"):
        verify_rekor_witness_offline(doc)


def test_rekor_tamper_checkpoint_signature_rejected() -> None:
    doc = _load_fixture()
    ckpt = doc["rekor_entry"]["verification"]["inclusionProof"]["checkpoint"]
    doc["rekor_entry"]["verification"]["inclusionProof"]["checkpoint"] = (
        ckpt[:-5] + ("B" if ckpt[-5] == "A" else "A") + ckpt[-4:]
    )
    with pytest.raises(RekorVerificationError, match="checkpoint"):
        verify_rekor_witness_offline(doc)


def test_rekor_hijacked_ed25519_signer_rejected() -> None:
    doc = _load_fixture()
    with pytest.raises(RekorVerificationError, match="does not match capsule signer"):
        verify_rekor_witness_offline(
            doc,
            expected_ed25519_pubkey="A" * 43,
        )
