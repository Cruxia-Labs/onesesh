"""Unit tests for `onesesh_grpo.py` (`1sesh teach --grpo` counterfactual generator & schema disjointness)."""
from __future__ import annotations

import json

from research_lab.onesesh_grpo import _BANNED_SCB60_TOKENS, build_grpo_counterfactual_1000


def test_grpo_counterfactual_1000_schema_disjoint_and_balanced() -> None:
    worlds = build_grpo_counterfactual_1000(seed=2026120733)
    assert len(worlds) >= 950
    fams = {w["family"] for w in worlds}
    assert len(fams) == 5

    n_conf = sum(1 for w in worlds if w["expected_disposition"] == "CONFOUNDED")
    n_ret = sum(1 for w in worlds if w["expected_disposition"] == "RETAIN")
    assert abs(n_conf - n_ret) <= 30

    # Zero SCB-60 schema token overlap
    for w in worlds[:100]:
        row = json.loads(w["observations_jsonl"].splitlines()[0])
        assert not (set(row.keys()) & _BANNED_SCB60_TOKENS)
