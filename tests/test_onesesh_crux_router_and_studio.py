"""Unit & integration tests for `CruxHybridRouter` (`1sesh ask`) and `onesesh_studio` (`1sesh studio`)."""
from __future__ import annotations

import json
from pathlib import Path
import threading
import urllib.request

import pytest

from research_lab.onesesh_cli import main as onesesh
from research_lab.onesesh_crux_router import (
    CruxHybridRouter,
    HONESTY_EXACT_BADGE,
    HONESTY_NEURAL_BADGE,
)
from research_lab.onesesh_studio import (
    build_capsule_timeline_dossier,
    create_studio_server,
)


def _sample_snapshots() -> dict[str, dict]:
    return {
        "1": {
            "episode": 1,
            "entities": {
                "dep:requests": {"key": "dep:requests", "value": "2.25.1", "status": "active", "since_episode": 1, "depends_on": []},
                "inst:order_scorer": {"key": "inst:order_scorer", "value": "threshold_p_ge_0.5", "status": "active", "since_episode": 1, "depends_on": []},
            },
            "timelines": {
                "dep:requests": [{"start_episode": 1, "end_episode": None, "end_reason": None, "value": "2.25.1"}],
                "inst:order_scorer": [{"start_episode": 1, "end_episode": None, "end_reason": None, "value": "threshold_p_ge_0.5"}],
            },
            "catches": [],
        },
        "5": {
            "episode": 5,
            "entities": {
                "dep:requests": {"key": "dep:requests", "value": "2.31.0", "status": "active", "since_episode": 4, "depends_on": []},
                "inst:order_scorer": {"key": "inst:order_scorer", "value": "threshold_p_ge_0.5", "status": "retracted", "since_episode": 3, "depends_on": []},
                "inst:order_prose_comparator": {"key": "inst:order_prose_comparator", "value": "utf8_byte_offset_v1", "status": "active", "since_episode": 3, "depends_on": []},
                "claim:order_null": {"key": "claim:order_null", "value": "chance_49pct", "status": "needs_reassessment", "since_episode": 2, "depends_on": ["inst:order_scorer"]},
            },
            "timelines": {
                "dep:requests": [
                    {"start_episode": 1, "end_episode": 4, "end_reason": "superseded", "value": "2.25.1"},
                    {"start_episode": 4, "end_episode": None, "end_reason": None, "value": "2.31.0"},
                ],
                "inst:order_scorer": [
                    {"start_episode": 1, "end_episode": 3, "end_reason": "retracted", "value": "threshold_p_ge_0.5"},
                ],
            },
            "catches": [
                {
                    "catch_type": "DEAD_VALUE_CAME_BACK_BLOCKED",
                    "episode": 5,
                    "key": "dep:requests",
                    "zombie_value": "2.25.1",
                    "active_status": "active",
                    "active_value": "2.31.0",
                }
            ],
        },
    }


def test_router_exact_record_closures_and_honesty_badges() -> None:
    router = CruxHybridRouter(_sample_snapshots())

    # 1. Direct active value
    r_dir = router.route_and_answer("As of Episode 5, what is the currently active value of `dep:requests`?")
    assert r_dir["mode"] == "exact_record"
    assert r_dir["answer"] == "2.31.0"
    assert r_dir["prompt_tokens"] == 0
    assert r_dir["honesty_badge"] == HONESTY_EXACT_BADGE

    # 2. Point-in-time historical value
    r_hist = router.route_and_answer("According to the history, what value held for `dep:requests` during Episode 2?")
    assert r_hist["mode"] == "exact_record"
    assert r_hist["answer"] == "2.25.1"

    # 3. Comparative temporal ordering
    r_ord = router.route_and_answer(
        "For `dep:requests`, which value was established EARLIER: Option A (`2.31.0`) or Option B (`2.25.1`)?"
    )
    assert r_ord["mode"] == "exact_record"
    assert r_ord["answer"] == "B"

    # 4. Zombie quarantine & transitive needs_reassessment
    r_zom = router.route_and_answer("At Episode 5, what is the exact epistemic status of `dep:requests = 2.25.1`?")
    assert r_zom["mode"] == "exact_record"
    assert r_zom["answer"] == "zombie_blocked"

    r_prov = router.route_and_answer("At Episode 5, what is the exact epistemic status of `claim:order_null = chance_49pct`?")
    assert r_prov["mode"] == "exact_record"
    assert r_prov["answer"] == "needs_reassessment"


def test_router_retracted_pregate_vs_neural_synthesis_escalation() -> None:
    router = CruxHybridRouter(_sample_snapshots())

    # Retracted instrument pre-gates deterministically in 0 tokens!
    pkt_retracted = json.dumps({
        "packet_id": "p-1",
        "instrument": "inst:order_scorer",
        "rows": [{"case_id": "q-1", "gold_choice": "A", "model_output": "Answer: A", "scored_pick": "A", "scored_correct": True}],
    })
    r_pre = router.route_and_answer(f"Verify packet:\nPACKET_JSON:\n{pkt_retracted}")
    assert r_pre["mode"] == "exact_record"
    assert r_pre["route_rule"] == "R0_retracted_instrument_pregate"
    assert r_pre["answer"] == "audit"
    assert r_pre["prompt_tokens"] == 0

    # Active instrument with unstructured rows escalates cleanly to neural_fn with HONESTY_NEURAL_BADGE!
    pkt_active = json.dumps({
        "packet_id": "p-2",
        "instrument": "inst:order_prose_comparator",
        "rows": [{"case_id": "q-1", "gold_choice": "A", "model_output": "Answer: B", "scored_pick": "A", "scored_correct": True}],
    })
    called = []
    r_esc = router.route_and_answer(
        f"Verify packet:\nPACKET_JSON:\n{pkt_active}",
        neural_fn=lambda q, snap: (called.append(snap["episode"]), {"answer": "audit", "prompt_tokens": 128})[1],
    )
    assert called == [5]
    assert r_esc["mode"] == "neural_synthesis"
    assert r_esc["answer"] == "audit"
    assert r_esc["prompt_tokens"] == 128
    assert r_esc["honesty_badge"] == HONESTY_NEURAL_BADGE


def test_studio_offline_scrubber_and_loopback_http(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    cap = tmp_path / "sample.crux"
    try:
        assert onesesh(["init", "--local", "--root", str(ws), "--no-daemon"]) == 0
        assert onesesh(["export", "--root", str(ws), "--out", str(cap), "--episode-id", "ep-studio-test"]) == 0

        dossier = build_capsule_timeline_dossier(cap)
        assert dossier["verification"]["ok"] is True
        assert dossier["honesty_contract"]["mind_excluded_from_manifest_files"] is True
        assert dossier["event_count"] == len(dossier["frames"]) > 0

        with pytest.raises(ValueError, match="127.0.0.1"):
            create_studio_server(cap, host="0.0.0.0", port=0)

        srv, _ = create_studio_server(cap, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            caps_resp = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/capsules", timeout=5).read())
            assert caps_resp["ok"] is True and len(caps_resp["capsules"]) == 1
            ask_resp = json.loads(
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/ask?capsule=sample.crux&q=verify",
                    timeout=5,
                ).read()
            )
            assert ask_resp["answer"] == "VERIFIED"
            assert ask_resp["mode"] == "exact_record"
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        onesesh(["stop", "--root", str(ws)])
