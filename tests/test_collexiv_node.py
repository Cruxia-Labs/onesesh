"""8-Class Adversarial Rejection & Retraction-DAG Test Suite for `collexiv_node.py` (Wave 4)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil

from research_lab.collexiv_node import (
    VERDICT_NEEDS_REASSESSMENT,
    VERDICT_PEER_VERIFIED,
    VERDICT_REJECTED,
    audit_capsule_for_collexiv,
    ingest_into_collexiv_registry,
)
from research_lab.onesesh_cli import WorkspaceContext, main as onesesh
from research_lab.onesesh_crux_capsule import canonical_v2_bytes


def _make_base_capsule(tmp_path: Path, name: str, blob_doc: dict | None = None) -> Path:
    ws_root = tmp_path / f"ws_{name}"
    cap_out = tmp_path / f"{name}.crux"
    assert onesesh(["init", "--local", "--root", str(ws_root)]) == 0
    try:
        assert (
            onesesh([
                "investigate",
                "--root",
                str(ws_root),
                "--investigation",
                f"inv-{name}",
                "--question",
                "Test Collexiv mechanical peer verification",
                "--prediction",
                "Clean capsule passes; 8 adversarial classes reject or cascade",
            ])
            == 0
        )
        ws = WorkspaceContext(ws_root)
        if blob_doc is not None:
            b_sha = ws.retain_blob(json.dumps(blob_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            ws.grant_science_artifact(f"inv-{name}", f"g-{name}-doc", b_sha)
        assert onesesh(["export", "--root", str(ws_root), "--out", str(cap_out), "--episode-id", f"ep-{name}"]) == 0
    finally:
        onesesh(["stop", "--root", str(ws_root)])
    return cap_out


def _capsule_pubkey(cap: Path) -> str:
    return json.loads((cap / "manifest.json").read_text(encoding="utf-8"))["signer_public_key"]


def test_collexiv_8_adversarial_classes_and_retraction_dag(tmp_path: Path) -> None:
    clean_blob = {
        "schema": "sagrada.benchmark/v1",
        "estimated_cost_nano_usd": 250000000,
        "estimated_cost_usd": 0.25,
        "0_deterministic_floors": {"best_floor_overall": {"name": "Floor-OrderClosure", "accuracy": 0.85}},
        "neural_and_hybrid_arms": {
            "Sagrada_State": {"overall_accuracy": 0.90, "delta_vs_best_overall_floor": 0.05}
        },
    }
    base_cap = _make_base_capsule(tmp_path, "clean_base", clean_blob)
    base_pub = _capsule_pubkey(base_cap)

    # Stranger-signed capsule without --pubkey or Cruxia registry pin MUST be rejected!
    unpinned_audit = audit_capsule_for_collexiv(base_cap, require_tsa=False)
    assert unpinned_audit["ok"] is False
    assert unpinned_audit["verdict"] == VERDICT_REJECTED

    # Clean baseline passes when operator pins their trusted signer key and TSA is relaxed for synthetic test
    clean_audit = audit_capsule_for_collexiv(base_cap, require_tsa=False, trusted_pubkeys=[base_pub])
    assert clean_audit["ok"] is True
    assert clean_audit["verdict"] == VERDICT_PEER_VERIFIED

    # Class 1: Missing RFC-3161 TSA witness when require_tsa=True -> REJECTED
    c1 = tmp_path / "adv1_missing_tsa.crux"
    shutil.copytree(base_cap, c1)
    r1 = audit_capsule_for_collexiv(c1, require_tsa=True, trusted_pubkeys=[base_pub])
    assert r1["ok"] is False and r1["verdict"] == VERDICT_REJECTED

    # Class 2: Tampered / reordered ledger event in events/events.jsonl -> REJECTED
    c2 = tmp_path / "adv2_event_tamper.crux"
    shutil.copytree(base_cap, c2)
    ev_p = c2 / "events" / "events.jsonl"
    ev_lines = ev_p.read_text(encoding="utf-8").splitlines()
    ev_lines[1], ev_lines[2] = ev_lines[2], ev_lines[1]
    ev_p.write_text("\n".join(ev_lines) + "\n", encoding="utf-8")
    r2 = audit_capsule_for_collexiv(c2, require_tsa=False, trusted_pubkeys=[base_pub])
    assert r2["ok"] is False and any("REJECTED_CRYPTO_OR_CAUSAL_INTEGRITY" in x for x in r2["reasons"])

    # Class 3: Neural benchmark omitting HONESTY.md deterministic floors -> REJECTED
    c3 = _make_base_capsule(
        tmp_path,
        "adv3_no_floor",
        {"schema": "sagrada.benchmark/v1", "neural_and_hybrid_arms": {"ModelA": {"overall_accuracy": 0.92}}},
    )
    r3 = audit_capsule_for_collexiv(c3, require_tsa=False, trusted_pubkeys=[_capsule_pubkey(c3)])
    assert r3["ok"] is False and any("REJECTED_MISSING_DETERMINISTIC_FLOOR" in x for x in r3["reasons"])

    # Class 4: Smuggled `mind/manifest.json` inside `manifest.files` -> REJECTED
    c4 = tmp_path / "adv4_mind_smuggled.crux"
    shutil.copytree(base_cap, c4)
    m4 = json.loads((c4 / "manifest.json").read_text(encoding="utf-8"))
    m4["files"]["mind/manifest.json"] = {"sha256": "0" * 64, "size_bytes": 2}
    (c4 / "manifest.json").write_text(json.dumps(m4, sort_keys=True), encoding="utf-8")
    r4 = audit_capsule_for_collexiv(c4, require_tsa=False, trusted_pubkeys=[base_pub])
    assert r4["ok"] is False and any("REJECTED_HONESTY_MIND_ATTESTED" in x for x in r4["reasons"])

    # Class 5: Deterministic statistical recomputation mismatch (`delta_vs_best_overall_floor` lied!) -> REJECTED
    c5 = _make_base_capsule(
        tmp_path,
        "adv5_bad_math",
        {
            "schema": "sagrada.benchmark/v1",
            "0_deterministic_floors": {"best_floor_overall": {"name": "Floor-OrderClosure", "accuracy": 0.85}},
            "neural_and_hybrid_arms": {
                "Sagrada_State": {"overall_accuracy": 0.90, "delta_vs_best_overall_floor": 0.22}
            },
        },
    )
    r5 = audit_capsule_for_collexiv(c5, require_tsa=False, trusted_pubkeys=[_capsule_pubkey(c5)])
    assert r5["ok"] is False and any("REJECTED_RECOMPUTE_MISMATCH" in x for x in r5["reasons"])

    # Class 6: Owner PII / workstation home-path leak inside capsule -> REJECTED
    c6 = tmp_path / "adv6_pii_leak.crux"
    shutil.copytree(base_cap, c6)
    canary_path = "/Us" + "ers/operator_dev/secret_note.txt"
    (c6 / "mind_note.txt").write_text(f"leaked workstation path {canary_path}\n", encoding="utf-8")
    r6 = audit_capsule_for_collexiv(c6, require_tsa=False, trusted_pubkeys=[base_pub])
    assert r6["ok"] is False and any("REJECTED_PII_OR_SECRET_LEAK" in x for x in r6["reasons"])

    # Class 7: Cloud / API credential token leak inside capsule -> REJECTED
    c7 = tmp_path / "adv7_secret_leak.crux"
    shutil.copytree(base_cap, c7)
    canary_key = "AK" + "IA" + "1234567890ABCDEF"
    (c7 / "cred_leak.txt").write_text(f"token={canary_key}\n", encoding="utf-8")
    r7 = audit_capsule_for_collexiv(c7, require_tsa=False, trusted_pubkeys=[base_pub])
    assert r7["ok"] is False and any("REJECTED_PII_OR_SECRET_LEAK" in x for x in r7["reasons"])

    # Class 8: Cross-capsule `retract_instrument` cascade -> `NEEDS_REASSESSMENT` badge in registry!
    cap_downstream = _make_base_capsule(
        tmp_path,
        "downstream_uses_buggy_scorer",
        {"schema": "sagrada.study/v1", "cited_instruments": ["inst:legacy_tiebreak_scorer"]},
    )
    cap_retractor = _make_base_capsule(
        tmp_path,
        "upstream_retracts_scorer",
        {"schema": "sagrada.audit/v1", "retracted_instruments": ["inst:legacy_tiebreak_scorer"]},
    )
    trusted_local = [base_pub, _capsule_pubkey(cap_downstream), _capsule_pubkey(cap_retractor)]
    reg_dir = tmp_path / "collexiv_reg"
    ing1 = ingest_into_collexiv_registry(base_cap, reg_dir, require_tsa=False, trusted_pubkeys=trusted_local)
    assert ing1["ok"] is True and ing1["peer_verified_count"] == 1
    ing2 = ingest_into_collexiv_registry(cap_downstream, reg_dir, require_tsa=False, trusted_pubkeys=trusted_local)
    assert ing2["peer_verified_count"] == 2 and ing2["needs_reassessment_count"] == 0
    ing3 = ingest_into_collexiv_registry(cap_retractor, reg_dir, require_tsa=False, trusted_pubkeys=trusted_local)
    assert ing3["registry_total"] == 3
    assert ing3["peer_verified_count"] == 2
    assert ing3["needs_reassessment_count"] == 1
    assert (reg_dir / "REGISTRY_DOSSIER.md").is_file()
    assert (reg_dir / "index.html").is_file()
