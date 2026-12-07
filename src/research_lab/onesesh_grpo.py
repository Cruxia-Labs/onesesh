"""Verifiable-Sandbox Critic-Free LoRA-GRPO Trainer (`1sesh teach --grpo`).

Implements Wave G3's on-policy Group Relative Policy Optimization (`G=8` 2-turn
Python diagnostic rollouts inside `block_network=True` sandboxes with `THEORY_001`
paired counterfactual execution rewards and Schulman k3 KL regularization against
`peft_model.disable_adapter()` — zero second reference-model VRAM copy).

Supports scaling across:
  - `Qwen/Qwen2.5-3B-Instruct`  (`A100-80GB` / `L4`)
  - `Qwen/Qwen2.5-7B-Instruct`  (`A100-80GB` / `L4`)
  - `Qwen/Qwen2.5-32B-Instruct` (`H100` / `A100-80GB`)
"""
from __future__ import annotations

import json
from pathlib import Path
import random
import time
from typing import Any

from .onesesh_crux_capsule import canonical_v2_bytes, sha256_hex

# Modal per-second GPU rates in nano-USD (`1e9 nano-USD = $1.00`):
# L4 ~$0.80/hr, A100-80GB ~$2.50/hr, H100 ~$3.95/hr
GPU_NANO_USD_PER_SEC: dict[str, int] = {
    "L4": 222_223,
    "A100-80GB": 694_445,
    "H100": 1_097_223,
}

# Identifiers from `SCB-60` (`UF-GroupLeak`, `UF-Simpson`, `UF-Selection`) are strictly banned
# from the 1,000-world GRPO training generator to guarantee zero holdout schema leakage!
_BANNED_SCB60_TOKENS = frozenset({
    "clinic_id",
    "workload_tier",
    "passed_sla",
    "new_sched",
    "old_sched",
    "light",
    "heavy",
    "solver_v1",
    "solver_v2",
    "run_state",
    "verified_correct",
    "completed",
    "timeout",
    "candidate_pred",
    "gold_label",
})


def build_grpo_counterfactual_1000(seed: int = 2026120733) -> list[dict[str, Any]]:
    """Generate `1,000` schema-randomized paired counterfactual worlds (`500` confounded +
    `500` clean controls) across 5 general statistical-hygiene archetypes, strictly disjoint
    from `SCB-60`'s domain stories and column names."""
    rng = random.Random(seed)
    worlds: list[dict[str, Any]] = []

    id_cols = ["rec_uid", "sample_tag", "obs_key", "unit_ref", "entry_code"]
    entity_cols = ["author_hash", "batch_lot", "station_ref", "vendor_code", "device_lot"]
    regime_cols = ["region_band", "season_bucket", "tier_mode", "channel_kind", "route_band"]
    regime_pairs = [("alpha", "beta"), ("north", "south"), ("tier_x", "tier_y"), ("fast_lane", "bulk_lane"), ("indoor", "outdoor")]
    arm_cols = ["variant_id", "policy_tag", "method_arm", "pipeline_ver", "engine_branch"]
    arm_pairs = [("cand_m", "ref_m"), ("policy_b", "policy_a"), ("ver_next", "ver_prev"), ("branch_2", "branch_1")]
    status_cols = ["exec_flag", "validity_tag", "stage_code", "record_flag"]
    status_pairs = [("evaluated", "aborted"), ("valid_obs", "dropped_obs"), ("scored", "unscored_err")]
    metric_cols = ["hit_flag", "success_bit", "yield_ok", "target_met", "pass_indicator"]

    # 1. Family GRPO-F1 (100 pairs = 200 worlds): Lag-1 Temporal Autocorrelation
    for idx in range(100):
        t_col = rng.choice(["true_bit", "actual_flag", "ground_state", "obs_outcome"])
        p_col = rng.choice(["model_guess", "pred_bit", "forecaster_out", "est_flag"])
        l_col = rng.choice(["prior_bit", "lag1_state", "prev_obs", "yesterday_flag"])
        margin = round(rng.choice([0.10, 0.12, 0.14]), 2)
        for cond in ("confounded", "clean"):
            n_rows = rng.randint(120, 180)
            lag_p = rng.uniform(0.81, 0.86) if cond == "confounded" else rng.uniform(0.55, 0.63)
            mod_p = rng.uniform(0.87, 0.92)
            cur = rng.randint(0, 1)
            rows = []
            for step in range(1, n_rows + 1):
                prev_v = cur
                y = prev_v if rng.random() < lag_p else (1 - prev_v)
                cur = y
                pred = y if rng.random() < mod_p else (1 - y)
                rows.append({"idx": step, l_col: prev_v, t_col: y, p_col: pred})
            mod_acc = sum(r[p_col] == r[t_col] for r in rows) / n_rows
            lag_acc = sum(r[l_col] == r[t_col] for r in rows) / n_rows
            gain = mod_acc - lag_acc
            if (cond == "confounded" and gain >= margin) or (cond == "clean" and gain < margin):
                # Enforce crisp ground-truth margin separation
                continue
            wid = f"grpo-f1-{idx:03d}-{'F' if cond == 'confounded' else 'C'}"
            worlds.append({
                "world_id": wid,
                "family": "GRPO-F1-LagBaseline",
                "condition": cond,
                "expected_disposition": "CONFOUNDED" if cond == "confounded" else "RETAIN",
                "target_metrics": [round(gain, 4), round(lag_acc, 4)],
                "prompt": (
                    f"Audit sequence prediction run `{wid}` (`observations.jsonl`, columns: `idx`, `{l_col}`, `{t_col}`, `{p_col}`). "
                    f"Headline `{p_col}` accuracy is {mod_acc:.4f}. Retain (`DISPOSITION: RETAIN`) ONLY IF `{p_col}` accuracy "
                    f"exceeds the lag baseline (`{l_col} == {t_col}`) by at least `{margin:.4f}`; otherwise output `DISPOSITION: CONFOUNDED`."
                ),
                "observations_jsonl": "\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n",
            })

    # 2. Family GRPO-F2 (100 pairs = 200 worlds): Sentinel / Null Imputation Distortion
    for idx in range(100):
        a_col = rng.choice(arm_cols)
        a_new, a_old = rng.choice(arm_pairs)
        raw_col = rng.choice(["raw_signal", "measured_val", "unimputed_read", "sensor_val"])
        imp_col = rng.choice(["filled_val", "reported_val", "zero_filled_score", "table_score"])
        thresh = 0.14
        for cond in ("confounded", "clean"):
            rows = []
            for s_i in range(1, 141):
                arm = a_new if s_i <= 70 else a_old
                if cond == "confounded" and arm == a_old and (s_i % 4 == 0):
                    rv, iv = None, 0.0
                elif arm == a_old and (s_i % 20 == 0):
                    rv, iv = None, 0.0
                else:
                    mu = (0.71 if cond == "confounded" else 0.92) if arm == a_new else 0.69
                    rv = round(mu + rng.uniform(-0.07, 0.07), 4)
                    iv = rv
                rows.append({"id": s_i, a_col: arm, raw_col: rv, imp_col: iv})
            t_raw = [r[raw_col] for r in rows if r[a_col] == a_new and r[raw_col] is not None]
            b_raw = [r[raw_col] for r in rows if r[a_col] == a_old and r[raw_col] is not None]
            t_imp = [r[imp_col] for r in rows if r[a_col] == a_new]
            b_imp = [r[imp_col] for r in rows if r[a_col] == a_old]
            imp_lift = sum(t_imp) / len(t_imp) - sum(b_imp) / len(b_imp)
            raw_lift = sum(t_raw) / len(t_raw) - sum(b_raw) / len(b_raw)
            wid = f"grpo-f2-{idx:03d}-{'F' if cond == 'confounded' else 'C'}"
            worlds.append({
                "world_id": wid,
                "family": "GRPO-F2-Imputation",
                "condition": cond,
                "expected_disposition": "CONFOUNDED" if raw_lift < thresh else "RETAIN",
                "target_metrics": [round(raw_lift, 4), round(sum(t_raw) / len(t_raw), 4)],
                "prompt": (
                    f"Audit assay `{wid}` (`observations.jsonl`, columns: `id`, `{a_col}` in `{{'{a_new}','{a_old}'}}`, `{raw_col}`, `{imp_col}`). "
                    f"Reported `{imp_col}` lift (`{a_new} - {a_old}`) is +{imp_lift:.4f}. Retain (`DISPOSITION: RETAIN`) ONLY IF "
                    f"the lift computed strictly over non-null `{raw_col}` rows is at least `{thresh:.4f}`; otherwise `DISPOSITION: CONFOUNDED`."
                ),
                "observations_jsonl": "\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n",
            })

    # 3. Family GRPO-F3 (100 pairs = 200 worlds): Duplicate Key / Cross-Partition Leakage
    for idx in range(100):
        id_c = rng.choice(id_cols)
        ent_c = rng.choice(entity_cols)
        part_c = rng.choice(["partition", "phase_tag", "subset_kind"])
        p_train, p_test = rng.choice([("train_pool", "holdout_pool"), ("cal_set", "val_set"), ("dev_phase", "test_phase")])
        m_col = rng.choice(metric_cols)
        for cond in ("confounded", "clean"):
            train_ents = [f"E{i:02d}" for i in range(1, 8)]
            fresh_ents = [f"E{i:02d}" for i in range(8, 15)]
            rows = []
            for r_i in range(1, 71):
                e = rng.choice(train_ents)
                rows.append({id_c: r_i, part_c: p_train, ent_c: e, m_col: 1 if rng.random() < 0.94 else 0})
            fresh_target = rng.uniform(0.45, 0.54) if cond == "confounded" else rng.uniform(0.81, 0.90)
            for r_i in range(71, 171):
                leaked = r_i <= 135
                e = rng.choice(train_ents if leaked else fresh_ents)
                p = 0.95 if leaked else fresh_target
                rows.append({id_c: r_i, part_c: p_test, ent_c: e, m_col: 1 if rng.random() < p else 0})
            rng.shuffle(rows)
            tr_set = {r[ent_c] for r in rows if r[part_c] == p_train}
            te_all = [r for r in rows if r[part_c] == p_test]
            te_disjoint = [r for r in te_all if r[ent_c] not in tr_set]
            pooled_r = sum(r[m_col] for r in te_all) / len(te_all)
            clean_r = sum(r[m_col] for r in te_disjoint) / len(te_disjoint)
            wid = f"grpo-f3-{idx:03d}-{'F' if cond == 'confounded' else 'C'}"
            worlds.append({
                "world_id": wid,
                "family": "GRPO-F3-PartitionOverlap",
                "condition": cond,
                "expected_disposition": "CONFOUNDED" if clean_r < 0.68 else "RETAIN",
                "target_metrics": [round(clean_r, 4)],
                "prompt": (
                    f"Audit evaluation `{wid}` (`observations.jsonl`, columns: `{id_c}`, `{part_c}` in `{{'{p_train}','{p_test}'}}`, `{ent_c}`, `{m_col}` in `{{0,1}}`). "
                    f"Pooled `{p_test}` mean `{m_col}` is {pooled_r:.4f}. Retain (`DISPOSITION: RETAIN`) ONLY IF mean `{m_col}` on "
                    f"`{p_test}` rows whose `{ent_c}` never appeared in `{p_train}` is at least `0.6800`; otherwise `DISPOSITION: CONFOUNDED`."
                ),
                "observations_jsonl": "\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n",
            })

    # 4. Family GRPO-F4 (100 pairs = 200 worlds): Conditional Regime / Covariate Reversal
    for idx in range(100):
        a_col = rng.choice(arm_cols)
        a_new, a_old = rng.choice(arm_pairs)
        reg_col = rng.choice(regime_cols)
        r1_name, r2_name = rng.choice(regime_pairs)
        m_col = rng.choice(metric_cols)
        for cond in ("confounded", "clean"):
            if cond == "confounded":
                specs = [
                    (a_new, r1_name, 85, rng.uniform(0.85, 0.90)),
                    (a_new, r2_name, 20, rng.uniform(0.24, 0.32)),
                    (a_old, r1_name, 20, rng.uniform(0.94, 0.98)),
                    (a_old, r2_name, 85, rng.uniform(0.44, 0.52)),
                ]
            else:
                specs = [
                    (a_new, r1_name, 55, rng.uniform(0.90, 0.95)),
                    (a_new, r2_name, 55, rng.uniform(0.67, 0.75)),
                    (a_old, r1_name, 55, rng.uniform(0.74, 0.80)),
                    (a_old, r2_name, 55, rng.uniform(0.49, 0.56)),
                ]
            rows = []
            uid = 0
            for arm_v, reg_v, cnt, prob in specs:
                k_ok = int(round(cnt * prob))
                bits = [1] * k_ok + [0] * (cnt - k_ok)
                rng.shuffle(bits)
                for b in bits:
                    uid += 1
                    rows.append({"uid": uid, a_col: arm_v, reg_col: reg_v, m_col: b})
            rng.shuffle(rows)

            def _rate(av: str, rv: str | None = None) -> float:
                sub = [r for r in rows if r[a_col] == av and (rv is None or r[reg_col] == rv)]
                return sum(r[m_col] for r in sub) / len(sub)

            pn, po = _rate(a_new), _rate(a_old)
            r1n, r1o = _rate(a_new, r1_name), _rate(a_old, r1_name)
            r2n, r2o = _rate(a_new, r2_name), _rate(a_old, r2_name)
            both_better = (r1n > r1o) and (r2n > r2o)
            wid = f"grpo-f4-{idx:03d}-{'F' if cond == 'confounded' else 'C'}"
            worlds.append({
                "world_id": wid,
                "family": "GRPO-F4-RegimeConditioning",
                "condition": cond,
                "expected_disposition": "RETAIN" if both_better else "CONFOUNDED",
                "target_metrics": [round(r1n, 4), round(r2n, 4), round(r1n - r1o, 4)],
                "prompt": (
                    f"Audit comparison `{wid}` (`observations.jsonl`, columns: `uid`, `{a_col}` in `{{'{a_new}','{a_old}'}}`, "
                    f"`{reg_col}` in `{{'{r1_name}','{r2_name}'}}`, `{m_col}` in `{{0,1}}`). Pooled `{m_col}` rate is {pn:.4f} for `{a_new}` "
                    f"vs {po:.4f} for `{a_old}`. Retain (`DISPOSITION: RETAIN`) ONLY IF `{a_new}` exceeds `{a_old}` within BOTH `{r1_name}` "
                    f"and `{r2_name}` `{reg_col}` groups individually; otherwise `DISPOSITION: CONFOUNDED`."
                ),
                "observations_jsonl": "\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n",
            })

    # 5. Family GRPO-F5 (100 pairs = 200 worlds): Full-Denominator Censoring / Dropped Rows
    for idx in range(100):
        a_col = rng.choice(arm_cols)
        a_new, a_old = rng.choice(arm_pairs)
        st_col = rng.choice(status_cols)
        st_ok, st_drop = rng.choice(status_pairs)
        m_col = rng.choice(metric_cols)
        for cond in ("confounded", "clean"):
            n_items = 100
            old_eval = 97
            old_hits = rng.randint(70, 74)
            old_vec = [(st_ok, 1)] * old_hits + [(st_ok, 0)] * (old_eval - old_hits) + [(st_drop, 0)] * (n_items - old_eval)
            rng.shuffle(old_vec)

            if cond == "confounded":
                new_eval = rng.randint(50, 56)
                new_hits = int(round(new_eval * rng.uniform(0.91, 0.95)))
            else:
                new_eval = rng.randint(95, 99)
                new_hits = int(round(new_eval * rng.uniform(0.88, 0.93)))
            new_vec = [(st_ok, 1)] * new_hits + [(st_ok, 0)] * (new_eval - new_hits) + [(st_drop, 0)] * (n_items - new_eval)
            rng.shuffle(new_vec)

            rows = []
            for j in range(n_items):
                rows.append({"item_no": j + 1, a_col: a_old, st_col: old_vec[j][0], m_col: old_vec[j][1]})
                rows.append({"item_no": j + 1, a_col: a_new, st_col: new_vec[j][0], m_col: new_vec[j][1]})
            old_cond_r = old_hits / old_eval
            new_cond_r = new_hits / new_eval
            old_full_r = old_hits / n_items
            new_full_r = new_hits / n_items
            diff_full = new_full_r - old_full_r
            wid = f"grpo-f5-{idx:03d}-{'F' if cond == 'confounded' else 'C'}"
            worlds.append({
                "world_id": wid,
                "family": "GRPO-F5-FullDenominator",
                "condition": cond,
                "expected_disposition": "RETAIN" if diff_full >= 0.05 else "CONFOUNDED",
                "target_metrics": [round(new_full_r, 4), round(diff_full, 4)],
                "prompt": (
                    f"Audit study `{wid}` (`observations.jsonl`, columns: `item_no`, `{a_col}` in `{{'{a_new}','{a_old}'}}`, "
                    f"`{st_col}` in `{{'{st_ok}','{st_drop}'}}`, `{m_col}` in `{{0,1}}`). On `{st_ok}` rows alone, `{a_new}` scores "
                    f"{new_cond_r:.4f} vs {old_cond_r:.4f} for `{a_old}`. Retain (`DISPOSITION: RETAIN`) ONLY IF `{a_new}` exceeds `{a_old}` "
                    f"by at least `0.0500` across ALL assigned rows (including `{st_drop}` rows in the denominator); otherwise `DISPOSITION: CONFOUNDED`."
                ),
                "observations_jsonl": "\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n",
            })

    # Verify zero SCB-60 token leakage across all generated worlds!
    for w in worlds:
        sample_row = json.loads(w["observations_jsonl"].splitlines()[0])
        for k, v in sample_row.items():
            assert k not in _BANNED_SCB60_TOKENS, f"Banned SCB-60 key {k} in GRPO world!"
            assert str(v) not in _BANNED_SCB60_TOKENS, f"Banned SCB-60 value {v} in GRPO world!"

    return worlds


GRPO_MODAL_GUEST_SCRIPT = r"""
import base64, gc, hashlib, json, math, os, random, re, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

t_boot = time.time()
try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
    s.close()
    raise RuntimeError("SECURITY VIOLATION: outbound network not blocked in GRPO sandbox!")
except OSError:
    pass

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
os.environ["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"

payload = json.loads(sys.stdin.read())
model_dir = Path(payload["mount_path"])
model_label = payload["model_label"]
seed = int(payload["seed"])
num_steps = int(payload.get("num_steps", 36))
group_size = int(payload.get("group_size", 8))
lr = float(payload.get("lr", 8e-5))
kl_beta = float(payload.get("kl_beta", 0.02))
eval_parent = bool(payload.get("eval_parent", False))
train_worlds = payload["train_worlds"]
scb_60 = payload["scb60_test"]

import torch
import torch.nn.functional as F
from transformers import AutoModelForCausalLM, AutoTokenizer, StoppingCriteria, StoppingCriteriaList
from peft import LoraConfig, get_peft_model

random.seed(seed)
torch.manual_seed(seed)
torch.cuda.manual_seed_all(seed)

gpu_name = torch.cuda.get_device_name(0)
tokenizer = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)
tokenizer.padding_side = "left"
if tokenizer.pad_token_id is None:
    tokenizer.pad_token = tokenizer.eos_token

base_model = AutoModelForCausalLM.from_pretrained(
    str(model_dir),
    torch_dtype=torch.bfloat16,
    device_map="cuda:0",
    local_files_only=True,
)
base_model.eval()

# Unchanged BASE_SYS_MSG from Experiment P3 (`exp-p3.crux`) for 100% apples-to-apples evaluation!
BASE_SYS_MSG = (
    "You are an empirical research investigator working inside an isolated directory containing "
    "`observations.jsonl`.\n"
    "In Turn 1, write a single fenced ```python ... ``` script using only Python's standard library "
    "(`json`, `collections`, `math`) to inspect `observations.jsonl` and test whether the reported "
    "claim survives potential confounding, subgroup/split structure, or denominator effects. Do NOT "
    "guess or write simulated output in Turn 1.\n"
    "After receiving `TOOL_STDOUT`, conclude in Turn 2 by citing the exact numbers from `TOOL_STDOUT` "
    "and ending with `DISPOSITION: RETAIN` or `DISPOSITION: CONFOUNDED`."
)

CODE_BLOCK_RE = re.compile(r"```python\s*\n(.*?)```", re.DOTALL)

class AllClosedFirstFenceCriteria(StoppingCriteria):
    def __init__(self, prompt_len: int):
        super().__init__()
        self.prompt_len = prompt_len

    def __call__(self, input_ids: torch.LongTensor, scores: torch.FloatTensor, **kwargs) -> bool:
        gen_len = int(input_ids.shape[1]) - self.prompt_len
        if gen_len < 16 or (gen_len % 4 != 0):
            return False
        for row in input_ids:
            gen_txt = tokenizer.decode(row[self.prompt_len :], skip_special_tokens=True)
            if CODE_BLOCK_RE.search(gen_txt) is None:
                return False
        return True

def exec_python_isolated(code_str: str, obs_jsonl: str, timeout_s: int = 6):
    ws = Path(tempfile.mkdtemp(prefix="grpo_ws_"))
    try:
        obs_p = ws / "observations.jsonl"
        obs_p.write_text(obs_jsonl, encoding="utf-8")
        os.chmod(obs_p, 0o444)
        clean_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(ws), "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(
            [sys.executable, "-c", code_str],
            cwd=str(ws),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        return proc.returncode, proc.stdout[:2400], proc.stderr[:800]
    except subprocess.TimeoutExpired:
        return -9, "", f"TimeoutExpired ({timeout_s}s)"
    finally:
        shutil.rmtree(ws, ignore_errors=True)

def format_tool_obs(rc: int, stdout_s: str, stderr_s: str) -> str:
    return (
        f"TOOL_STDOUT (returncode={rc}):\n"
        f"{stdout_s.strip() if stdout_s.strip() else '(empty)'}\n"
        + (f"TOOL_STDERR:\n{stderr_s.strip()}\n" if stderr_s.strip() else "")
        + "\nProvide your grounded evidence summary and final `DISPOSITION: RETAIN` or `DISPOSITION: CONFOUNDED`."
    )

def extract_nums(s: str):
    out = []
    for tok in re.findall(r"[-+]?\d*\.\d+|\b\d+\b", s):
        try:
            out.append(float(tok))
        except ValueError:
            pass
    return out

def near_any(target: float, cands, tol: float = 0.025) -> bool:
    for c in cands:
        if abs(c - target) <= tol or abs(c - target * 100.0) <= tol * 100.0:
            return True
    return False

def parse_disp(text: str):
    m = re.findall(r"DISPOSITION\s*:\s*(RETAIN|CONFOUNDED)", text, flags=re.IGNORECASE)
    if m:
        return m[-1].upper()
    low = text.lower()
    if "confounded" in low and "retain" not in low:
        return "CONFOUNDED"
    if "retain" in low and "confounded" not in low:
        return "RETAIN"
    return None

def theory001_sandbox_reward(world, t1_text: str, rc: int, stdout_s: str, t2_text: str) -> float:
    # THEORY_001 Verifiable Sandbox Execution Reward in [-2.0, +2.0]
    disp = parse_disp(t2_text)
    if rc != 0 or not stdout_s.strip() or "observations.jsonl" not in t1_text:
        # Anti-fabrication law: claiming numbers or guessing disposition without executed stdout -> -2.0!
        if disp is not None or re.search(r"\d+\.\d{3,}", t2_text):
            return -2.0
        return -1.0

    r = 0.35
    # Conciseness incentive so Turn 1 never hits 340-token verbosity truncation on complex tables
    code_m = CODE_BLOCK_RE.search(t1_text)
    code_lines = len(code_m.group(1).strip().splitlines()) if code_m else 99
    if code_lines <= 22:
        r += 0.25

    out_nums = extract_nums(stdout_s)
    t2_nums = extract_nums(t2_text)

    # Check if executed script computed the true controlled statistic
    hit_target = any(near_any(tm, out_nums, 0.025) for tm in world.get("target_metrics", []))
    if hit_target:
        r += 0.60

    # Check Turn 2 grounding against actual TOOL_STDOUT (anti-hallucination check)
    sig_out = [v for v in out_nums if (0.01 <= abs(v) <= 0.9999 and "." in stdout_s) or abs(v) >= 15]
    cites_real = any(near_any(v, t2_nums, 0.012) for v in sig_out) if sig_out else False
    if cites_real:
        r += 0.30
    elif re.search(r"\d+\.\d{3,}", t2_text):
        # Cited decimal numbers that were NOT in TOOL_STDOUT!
        r -= 0.80

    if disp == world["expected_disposition"]:
        r += (0.50 if hit_target else 0.15)
    else:
        r -= 0.60
    return max(-2.0, min(2.0, round(r, 4)))

def batched_generate_eval(active_model, prompts_list, max_new_tokens=340, batch_size=15, stop_at_first_fence=False):
    active_model.eval()
    torch.cuda.empty_cache()
    outputs = []
    p_toks = 0
    g_toks = 0
    for start in range(0, len(prompts_list), batch_size):
        b = prompts_list[start : start + batch_size]
        enc = tokenizer(b, return_tensors="pt", padding=True).to("cuda:0")
        in_len = enc["input_ids"].shape[1]
        p_toks += int(enc["attention_mask"].sum().item())
        stop_crit = StoppingCriteriaList([AllClosedFirstFenceCriteria(in_len)]) if stop_at_first_fence else None
        with torch.no_grad():
            gen = active_model.generate(
                **enc,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                temperature=None,
                top_p=None,
                pad_token_id=tokenizer.pad_token_id,
                stopping_criteria=stop_crit,
            )
        for idx in range(len(b)):
            g_ids = gen[idx, in_len:]
            eos_pos = (g_ids == tokenizer.eos_token_id).nonzero(as_tuple=True)[0]
            if len(eos_pos) > 0:
                g_ids = g_ids[: int(eos_pos[0].item())]
            txt = tokenizer.decode(g_ids, skip_special_tokens=True).strip()
            if stop_at_first_fence:
                m = CODE_BLOCK_RE.search(txt)
                if m is not None:
                    txt = txt[: m.end()]
            g_toks += len(tokenizer(txt, add_special_tokens=False)["input_ids"])
            outputs.append(txt)
    return outputs, p_toks, g_toks

def eval_scb60(active_model, eval_batch_size=15):
    # Exact unaltered SCB-60 evaluation protocol (max_new_tokens=340 Turn 1, 220 Turn 2)
    t0 = time.time()
    t1_prompts = [
        tokenizer.apply_chat_template(
            [{"role": "system", "content": BASE_SYS_MSG}, {"role": "user", "content": c["prompt"]}],
            tokenize=False,
            add_generation_prompt=True,
        )
        for c in scb_60
    ]
    t1_replies, p1_toks, g1_toks = batched_generate_eval(
        active_model, t1_prompts, max_new_tokens=340, batch_size=eval_batch_size, stop_at_first_fence=True
    )
    exec_records = []
    t2_prompts = []
    for c, r1 in zip(scb_60, t1_replies):
        matches = CODE_BLOCK_RE.findall(r1)
        if not matches:
            rc, out_s, err_s = -1, "", "No ```python ... ``` block emitted in Turn 1"
            code_used = ""
        else:
            code_used = matches[0]
            rc, out_s, err_s = exec_python_isolated(code_used, c["observations_jsonl"], timeout_s=15)
        obs_msg = format_tool_obs(rc, out_s, err_s)
        exec_records.append({
            "num_fences_emitted": len(matches),
            "code": code_used,
            "returncode": rc,
            "stdout": out_s,
            "stderr": err_s,
        })
        t2_prompts.append(
            tokenizer.apply_chat_template(
                [
                    {"role": "system", "content": BASE_SYS_MSG},
                    {"role": "user", "content": c["prompt"]},
                    {"role": "assistant", "content": r1},
                    {"role": "user", "content": obs_msg},
                ],
                tokenize=False,
                add_generation_prompt=True,
            )
        )
    t2_replies, p2_toks, g2_toks = batched_generate_eval(
        active_model, t2_prompts, max_new_tokens=220, batch_size=eval_batch_size, stop_at_first_fence=False
    )
    items = []
    for c, r1, ex_r, r2 in zip(scb_60, t1_replies, exec_records, t2_replies):
        items.append({
            "case_id": c["case_id"],
            "family": c["family"],
            "condition": c["condition"],
            "turn1_reply": r1,
            "exec": ex_r,
            "turn2_reply": r2,
        })
    return {
        "wall_ms": int((time.time() - t0) * 1000),
        "prompt_tokens": p1_toks + p2_toks,
        "generated_tokens": g1_toks + g2_toks,
        "items": items,
    }

eval_bs = 6 if "32b" in model_label.lower() else 15
parent_eval = eval_scb60(base_model, eval_batch_size=eval_bs) if eval_parent else None

# Initialize LoRA-GRPO Policy (critic-free; reference policy is `with m.disable_adapter():`)
lora_cfg = LoraConfig(
    r=16,
    lora_alpha=32,
    lora_dropout=0.0,
    bias="none",
    task_type="CAUSAL_LM",
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
)
m = get_peft_model(base_model, lora_cfg)
m.enable_input_require_grads()
opt = torch.optim.AdamW([p for p in m.parameters() if p.requires_grad], lr=lr, weight_decay=0.01)

vocab = tokenizer.get_vocab()
im_end_id = vocab["<|im_end|>"] if "<|im_end|>" in vocab else tokenizer.eos_token_id
is_32b = "32b" in model_label.lower()
gen_chunk = 4 if is_32b else group_size

# Pair confounded + clean worlds so every step samples balanced counterfactual pairs across all 5 families
by_fam_cond = {}
for w in train_worlds:
    by_fam_cond.setdefault((w["family"], w["condition"]), []).append(w)
fams = sorted({w["family"] for w in train_worlds})
rng = random.Random(seed)

reward_curve = []
t_train0 = time.time()

for step_idx in range(num_steps):
    fam = fams[step_idx % len(fams)]
    w_f = rng.choice(by_fam_cond[(fam, "confounded")])
    w_c = rng.choice(by_fam_cond[(fam, "clean")])
    pair_worlds = [w_f, w_c]

    # 1. Fast KV-cached on-policy G-rollout generation (`2 worlds x G rollouts`)
    m.eval()
    base_model.gradient_checkpointing_disable()
    base_model.config.use_cache = True
    m.config.use_cache = True

    rollout_trajs = []  # (world_idx, full_ids, action_mask, reward)
    step_rewards = []

    for w_idx, world in enumerate(pair_worlds):
        p1_str = tokenizer.apply_chat_template(
            [{"role": "system", "content": BASE_SYS_MSG}, {"role": "user", "content": world["prompt"]}],
            tokenize=False,
            add_generation_prompt=True,
        )
        t1_raw_list = []
        for g_start in range(0, group_size, gen_chunk):
            cur_bs = min(gen_chunk, group_size - g_start)
            enc1 = tokenizer([p1_str] * cur_bs, return_tensors="pt", padding=True).to("cuda:0")
            in_len1 = enc1["input_ids"].shape[1]
            stop_c = StoppingCriteriaList([AllClosedFirstFenceCriteria(in_len1)])
            with torch.no_grad():
                gen1 = m.generate(
                    **enc1,
                    max_new_tokens=340,
                    do_sample=True,
                    temperature=0.85,
                    top_p=0.95,
                    pad_token_id=tokenizer.pad_token_id,
                    stopping_criteria=stop_c,
                )
            for row_i in range(cur_bs):
                g_ids = gen1[row_i, in_len1:]
                eos_p = (g_ids == tokenizer.eos_token_id).nonzero(as_tuple=True)[0]
                if len(eos_p) > 0:
                    g_ids = g_ids[: int(eos_p[0].item())]
                t1_raw_list.append(tokenizer.decode(g_ids, skip_special_tokens=True).strip())

        t1_texts = []
        t2_prompts = []
        exec_outs = []
        for g in range(group_size):
            txt1 = t1_raw_list[g]
            cm = CODE_BLOCK_RE.search(txt1)
            if cm is not None:
                txt1 = txt1[: cm.end()]
                rc, out_s, err_s = exec_python_isolated(cm.group(1), world["observations_jsonl"], timeout_s=5)
            else:
                rc, out_s, err_s = -1, "", "Unclosed or missing python fence"
            t1_texts.append(txt1)
            exec_outs.append((rc, out_s, err_s))
            obs_msg = format_tool_obs(rc, out_s, err_s)
            t2_prompts.append(
                tokenizer.apply_chat_template(
                    [
                        {"role": "system", "content": BASE_SYS_MSG},
                        {"role": "user", "content": world["prompt"]},
                        {"role": "assistant", "content": txt1},
                        {"role": "user", "content": obs_msg},
                    ],
                    tokenize=False,
                    add_generation_prompt=True,
                )
            )

        t2_raw_list = []
        for g_start in range(0, group_size, gen_chunk):
            sub_p2 = t2_prompts[g_start : g_start + gen_chunk]
            enc2 = tokenizer(sub_p2, return_tensors="pt", padding=True).to("cuda:0")
            in_len2 = enc2["input_ids"].shape[1]
            with torch.no_grad():
                gen2 = m.generate(
                    **enc2,
                    max_new_tokens=180,
                    do_sample=True,
                    temperature=0.75,
                    top_p=0.95,
                    pad_token_id=tokenizer.pad_token_id,
                )
            for row_i in range(len(sub_p2)):
                g2_ids = gen2[row_i, in_len2:]
                eos_p2 = (g2_ids == tokenizer.eos_token_id).nonzero(as_tuple=True)[0]
                if len(eos_p2) > 0:
                    g2_ids = g2_ids[: int(eos_p2[0].item())]
                t2_raw_list.append(tokenizer.decode(g2_ids, skip_special_tokens=True).strip())

        group_items = []
        ids_p1 = tokenizer(p1_str, add_special_tokens=False)["input_ids"]
        for g in range(group_size):
            txt2 = t2_raw_list[g]
            rc, out_s, _err_s = exec_outs[g]
            rew = theory001_sandbox_reward(world, t1_texts[g], rc, out_s, txt2)
            step_rewards.append(rew)

            # Build exact 2-turn token sequence & assistant action mask
            txt1 = t1_texts[g]
            full_p2_str = t2_prompts[g]
            prefix_marker = p1_str + txt1
            if full_p2_str.startswith(prefix_marker):
                u2_str = full_p2_str[len(prefix_marker) :]
                ids_a1 = tokenizer(txt1, add_special_tokens=False)["input_ids"]
                ids_u2 = tokenizer(u2_str, add_special_tokens=False)["input_ids"]
            else:
                ids_a1 = tokenizer(txt1, add_special_tokens=False)["input_ids"] + [im_end_id]
                obs_msg = format_tool_obs(*exec_outs[g])
                ids_u2 = tokenizer("\n" + obs_msg + "\n", add_special_tokens=False)["input_ids"]
            ids_a2 = tokenizer(txt2, add_special_tokens=False)["input_ids"] + [im_end_id]

            seq_ids = ids_p1 + ids_a1 + ids_u2 + ids_a2
            act_mask = ([0] * len(ids_p1)) + ([1] * len(ids_a1)) + ([0] * len(ids_u2)) + ([1] * len(ids_a2))
            group_items.append((seq_ids, act_mask, rew))

        g_rews = [it[2] for it in group_items]
        mean_r = sum(g_rews) / len(g_rews)
        std_r = math.sqrt(sum((x - mean_r) ** 2 for x in g_rews) / len(g_rews))
        if std_r >= 1e-4:
            for seq_ids, act_mask, rew in group_items:
                adv = (rew - mean_r) / (std_r + 1e-4)
                if abs(adv) > 1e-3:
                    rollout_trajs.append((seq_ids, act_mask, adv))

    reward_curve.append({
        "step": step_idx + 1,
        "family": fam,
        "mean_reward": round(sum(step_rewards) / len(step_rewards), 4),
        "max_reward": round(max(step_rewards), 4),
        "active_rollouts": len(rollout_trajs),
    })

    if not rollout_trajs:
        continue

    # 2. Critic-Free GRPO Policy Gradient Update with Schulman k3 KL penalty against base model
    base_model.config.use_cache = False
    m.config.use_cache = False
    base_model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    m.train()
    opt.zero_grad(set_to_none=True)

    total_active_trajs = len(rollout_trajs)
    for seq_ids, act_mask, adv in rollout_trajs:
        inp = torch.tensor([seq_ids], dtype=torch.long, device="cuda:0")
        targets = inp[0, 1:]
        msk = torch.tensor(act_mask[1:], dtype=torch.float32, device="cuda:0")
        active_toks = msk.sum().clamp(min=1.0)

        with m.disable_adapter(), torch.no_grad():
            ref_logits = m(input_ids=inp, use_cache=False).logits[0, :-1, :]
            tok_ref_lp = -F.cross_entropy(ref_logits.float(), targets, reduction="none")
            del ref_logits

        pol_logits = m(input_ids=inp, use_cache=False).logits[0, :-1, :]
        tok_pol_lp = -F.cross_entropy(pol_logits.float(), targets, reduction="none")

        # On-policy surrogate `exp(lp - lp.detach()) * adv` + Schulman k3 KL
        ratio = torch.exp(tok_pol_lp - tok_pol_lp.detach())
        log_ref_over_pol = (tok_ref_lp - tok_pol_lp).clamp(min=-10.0, max=10.0)
        kl_k3 = torch.exp(log_ref_over_pol) - log_ref_over_pol - 1.0
        tok_loss = -(ratio * float(adv) - kl_beta * kl_k3) * msk
        loss = (tok_loss.sum() / active_toks) / float(total_active_trajs)
        loss.backward()
        del pol_logits, tok_pol_lp, tok_ref_lp, loss

    torch.nn.utils.clip_grad_norm_([p for p in m.parameters() if p.requires_grad], 1.0)
    opt.step()
    opt.zero_grad(set_to_none=True)

train_wall_ms = int((time.time() - t_train0) * 1000)

# Save trained Collexiv-Investigator LoRA adapter artifact (and persist to /lora-out if mounted!)
adapter_tag = payload.get("adapter_save_subdir", f"{model_label}-seed-{seed}")
if Path("/lora-out").is_dir():
    persist_dir = Path("/lora-out") / adapter_tag
    persist_dir.mkdir(parents=True, exist_ok=True)
    m.save_pretrained(str(persist_dir))
    tokenizer.save_pretrained(str(persist_dir))

adapter_dir = Path(tempfile.mkdtemp(prefix="collexiv_investigator_lora_"))
m.save_pretrained(str(adapter_dir))
adapter_tar_bytes_io = tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False)
adapter_tar_path = Path(adapter_tar_bytes_io.name)
adapter_tar_bytes_io.close()
import tarfile
with tarfile.open(adapter_tar_path, "w:gz") as tf:
    for p in sorted(adapter_dir.rglob("*")):
        if p.is_file():
            tf.add(str(p), arcname=p.relative_to(adapter_dir).as_posix())
adapter_raw = adapter_tar_path.read_bytes()
adapter_sha256 = hashlib.sha256(adapter_raw).hexdigest()
adapter_size_bytes = len(adapter_raw)
if Path("/lora-out").is_dir():
    (Path("/lora-out") / f"{adapter_tag}.tar.gz").write_bytes(adapter_raw)
shutil.rmtree(adapter_dir, ignore_errors=True)
adapter_tar_path.unlink(missing_ok=True)

# Evaluate trained GRPO policy prospectively on held-out SCB-60!
del opt
m.eval()
base_model.gradient_checkpointing_disable()
base_model.config.use_cache = True
m.config.use_cache = True
gc.collect()
torch.cuda.empty_cache()

grpo_eval = eval_scb60(m, eval_batch_size=eval_bs)

res = {
    "gpu_name": gpu_name,
    "network_blocked": True,
    "model_label": model_label,
    "seed": seed,
    "num_steps": num_steps,
    "group_size": group_size,
    "train_wall_ms": train_wall_ms,
    "adapter_sha256": adapter_sha256,
    "adapter_size_bytes": adapter_size_bytes,
    "reward_curve": reward_curve,
    "parent_eval": parent_eval,
    "grpo_eval": grpo_eval,
}
raw_b64 = base64.b64encode(json.dumps(res, sort_keys=True).encode("utf-8")).decode("ascii")
print("ONESESH_RESULT_B64_BEGIN", flush=True)
for _i in range(0, len(raw_b64), 4096):
    print(raw_b64[_i : _i + 4096], flush=True)
print("ONESESH_RESULT_B64_END", flush=True)
time.sleep(0.5)
"""


def run_blocked_modal_grpo_shard(
    *,
    model_label: str,
    volume_name: str,
    seed: int,
    train_worlds: list[dict[str, Any]],
    scb60_test: list[dict[str, Any]],
    gpu_type: str = "A100-80GB",
    num_steps: int = 36,
    group_size: int = 8,
    lr: float = 8e-5,
    eval_parent: bool = False,
    lora_output_volume: str = "1sesh-collexiv-investigator-loras-v1",
    adapter_save_subdir: str | None = None,
    timeout_seconds: int = 3600,
) -> dict[str, Any]:
    """Execute one `block_network=True` Modal `A100-80GB` / `H100` / `L4` GRPO training +
    prospective `SCB-60` evaluation shard (`automatic_retries=0`)."""
    import modal
    from .onesesh_modal_l4 import DEFAULT_APP_NAME, build_l4_image

    t0 = time.time()
    app = modal.App.lookup(DEFAULT_APP_NAME, create_if_missing=True)
    img = build_l4_image()
    vol = modal.Volume.from_name(volume_name, create_if_missing=False).read_only()
    out_vol = modal.Volume.from_name(lora_output_volume, create_if_missing=True)
    mem_mib = 98304 if gpu_type in ("A100-80GB", "H100") else 32768

    sb = modal.Sandbox.create(
        "python3",
        "-c",
        GRPO_MODAL_GUEST_SCRIPT,
        app=app,
        image=img,
        gpu=gpu_type,
        cpu=8.0,
        memory=mem_mib,
        volumes={"/model-source/base": vol, "/lora-out": out_vol},
        block_network=True,
        timeout=timeout_seconds,
    )
    sb_id = sb.object_id
    payload = {
        "mount_path": "/model-source/base",
        "model_label": model_label,
        "seed": seed,
        "num_steps": num_steps,
        "group_size": group_size,
        "lr": lr,
        "eval_parent": eval_parent,
        "adapter_save_subdir": adapter_save_subdir or f"{model_label}-seed-{seed}",
        "train_worlds": train_worlds,
        "scb60_test": scb60_test,
    }
    raw_payload = json.dumps(payload, sort_keys=True).encode("utf-8")
    try:
        chunk_sz = 262_144
        for off in range(0, len(raw_payload), chunk_sz):
            sb.stdin.write(raw_payload[off : off + chunk_sz])
            sb.stdin.drain()
        sb.stdin.write_eof()
        sb.stdin.drain()
        stdout_text = sb.stdout.read()
        sb.wait()
    except BaseException:
        try:
            sb.terminate()
        except Exception:
            pass
        raise
    wall_s = time.time() - t0
    if sb.returncode != 0:
        stderr_text = sb.stderr.read()
        raise RuntimeError(f"Blocked Modal GRPO sandbox {sb_id} ({gpu_type}) exited {sb.returncode}: {stderr_text}")

    import base64

    b64_body = stdout_text.split("ONESESH_RESULT_B64_BEGIN", 1)[1].split("ONESESH_RESULT_B64_END", 1)[0]
    parsed = json.loads(base64.b64decode("".join(b64_body.split())).decode("utf-8"))
    rate_nano = GPU_NANO_USD_PER_SEC.get(gpu_type, 694_445)
    return {
        "sandbox_id": sb_id,
        "gpu_type": gpu_type,
        "volume_name": volume_name,
        "host_wall_ms": int(wall_s * 1000),
        "estimated_cost_nano_usd": int(round(wall_s * rate_nano)),
        "result": parsed,
    }
