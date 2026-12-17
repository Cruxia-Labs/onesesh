"""Tests for `1sesh cloak-gate` (0.1.6) alongside backward-compatible `1sesh cloak`."""
from __future__ import annotations

import json
from pathlib import Path

from research_lab.onesesh_cli import main as onesesh_main


def test_onesesh_cloak_bundle_backward_compatible(tmp_path: Path, capsys) -> None:
    rc = onesesh_main(["cloak", "--out", str(tmp_path)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert (tmp_path / ".mcp.json").is_file()


def test_onesesh_cloak_gate_cli_end_to_end(tmp_path: Path, capsys) -> None:
    tomb_path = tmp_path / "tombstones.json"
    tomb_path.write_text(
        json.dumps([
            {
                "id": "TOMB-ONESESH-01",
                "retracted_code": "def bad_div(xs):\n    s = sum(xs)\n    return [v / s for v in xs]\n",
            }
        ]),
        encoding="utf-8",
    )

    for i in range(20):
        cand = tmp_path / f"zombie_{i}.py"
        cand.write_text(
            f"def renamed_{i}(arr_{i}):\n    \"\"\"doc {i}\"\"\"\n    tot_{i} = sum(arr_{i})\n    return [el / tot_{i} for el in arr_{i}]\n",
            encoding="utf-8",
        )
        rc = onesesh_main(["cloak-gate", "check", str(cand), "--tombstones", str(tomb_path)])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["allow"] is False
        assert payload["blocked_by_tombstone_id"] == "TOMB-ONESESH-01"

    for i in range(20):
        good = tmp_path / f"good_{i}.py"
        good.write_text(
            f"def fixed_{i}(arr, eps=1e-8):\n    tot = max(abs(sum(arr)), eps)\n    return [el / tot for el in arr]\n",
            encoding="utf-8",
        )
        rc = onesesh_main(["cloak-gate", "check", str(good), "--tombstones", str(tomb_path)])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["allow"] is True

    fp_rc = onesesh_main(["cloak-gate", "fingerprint", str(tmp_path / "good_0.py"), "--kind", "python"])
    assert fp_rc == 0
    fp_out = json.loads(capsys.readouterr().out)
    assert len(fp_out["fingerprint"]) == 64

    nodes_p = tmp_path / "nodes.json"
    turns_p = tmp_path / "turns.json"
    nodes_p.write_text(
        json.dumps([
            {"id": "N-ACT", "status": "ACTIVE", "claim": "Pin DigiCert G4 TSA root offline."},
            {"id": "N-RET", "status": "RETRACTED", "claim": "Allow unpinned_self_signed_clock.", "forbidden_phrase": "unpinned_self_signed_clock"},
        ]),
        encoding="utf-8",
    )
    turns_p.write_text(
        json.dumps([
            {"crux_ids": ["N-RET"], "summary": "Retried unpinned_self_signed_clock " + ("z" * 240)}
            for _ in range(35)
        ] + [{"crux_ids": ["N-ACT"], "summary": "Verified offline TSA chain."}]),
        encoding="utf-8",
    )
    ho_rc = onesesh_main(["cloak-gate", "handoff", "--turns", str(turns_p), "--nodes", str(nodes_p), "--max-chars", "600"])
    assert ho_rc == 0
    ho_out = json.loads(capsys.readouterr().out)
    assert ho_out["compression_pct"] > 85.0
    assert "unpinned_self_signed_clock" not in ho_out["compiled_prompt"]

    old_l = tmp_path / "Old.lean"
    new_l = tmp_path / "New.lean"
    rev_p = tmp_path / "reviews.json"
    old_l.write_text(
        "def k (n : Nat) : Nat := n + 1\ntheorem t_ok (n : Nat) : n = n := by rfl\ntheorem t_drift (n : Nat) : k n > 0 := by omega\n",
        encoding="utf-8",
    )
    new_l.write_text(
        "def k (n : Nat) : Nat := n + 2\ntheorem t_ok (n : Nat) : n = n := by\n  -- comment\n  rfl\ntheorem t_drift (n : Nat) : k n > 0 := by omega\n",
        encoding="utf-8",
    )
    rev_p.write_text(json.dumps({"t_ok": "VERIFIED", "t_drift": "VERIFIED"}), encoding="utf-8")
    ln_rc = onesesh_main(["cloak-gate", "lean-audit", "--old-lean", str(old_l), "--new-lean", str(new_l), "--prior-reviews", str(rev_p)])
    assert ln_rc == 0
    ln_out = json.loads(capsys.readouterr().out)
    assert ln_out["verdicts"] == {"t_ok": "VERIFIED", "t_drift": "NEEDS_REASSESSMENT"}
