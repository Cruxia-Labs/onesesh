"""Replay the July E3 ORDER decision and its correction on the saved seed-99 draw.

run_replay(engine_root, stage="decision") stops at the July 8 evidence boundary.
The default "comparison" additionally runs the July 9 diagnostic on the same rows.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

METRICS_COMMIT = "4ba8e39fd984a201d9d1403b94b053f2fd693a13"
DECISION_COMMIT = "7473f7b6203cb672d3a8548cccded45aa330eb84"
CORRECTION_COMMIT = "f16010709642c04748d4d618811cf432ae6d3d27"
PILOT = "results/e3_pilot"
RUN = f"{PILOT}/repo"
QUERIES = f"{RUN}/queries_dev_s99.jsonl"
STRATA = "results/e2_repo_corpus/MONO_STRATA.json"
DECISION = f"{PILOT}/E3_REPO_DEV.md"
CORRECTION = f"{PILOT}/E3_ORDER_SCORING_BUG.md"
RECOVERED = f"{RUN}/E3_ORDER_RECOVERED_dev_s99.json"
ARMS = ("structure", "flat", "shuffled")
LIMIT = 2500
MODEL = "allenai/OLMo-2-0425-1B"
REVISION = "a1847dff35000b4271fa70afc5db10fd29fedbdf"
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# All scorer imports come from the original repository tree, including the
# curriculum renderer, which subsequently changed. Never import the checkout.
SOURCES = {
    "scripts/__init__.py": EMPTY,
    "scripts/ert/__init__.py": EMPTY,
    "scripts/ert/e3_curricula.py": "ac7f199852ad9cecde88386650d657e658a2e0207968895d2d7b2c2496a38cd6",
    "scripts/ert/e3_eval_bridge.py": "3f4556f5b09550f6e7caa3f31ca28503c41dcacfe9d385986b9d940508ba760d",
    "scripts/ert/e3_guard.py": "24ada885c0348cf3a87a567bb592250e1245bd14c0a0ee2d6172aaeeaa4daf50",
    "scripts/ert/r2ap_battery.py": "dfaee86cae88219473db86266a6ac5b72258c2b6c73a9fc2dfab6c85f9297bc4",
    "scripts/ert/r2ap_frontier.py": "6e6325e04838caa4a3ee122dc2294ddb3831042311d11b2eb1c86149503c0a57",
    "scripts/ert/r2ap_queries.py": "0d868459dc42325aabce4cd8b783bd45a610ec16585187bca4f2e2e9e7b6ff4f",
    "scripts/ert/r2ap_floors.py": "075c27ec7bf60e189355113ff98002bc7ea68eabc218c31620bce106bb08b542",
    "scripts/ert/r2ap_stream.py": "31250da550677179750227bca30280920964197ae4edaec984a936bd09e48d0a",
    "scripts/ert/e2_mono.py": "b3d4f741462d3f8fc10b0438831f3a2dc832319ca5070ee9a026bc90acecc902",
}


def _checkpoint(arm):
    return f"{RUN}/ckpt/e3_eval_dev_s99_{arm}_s99_completion.jsonl"


def _evaluation(arm):
    return f"{RUN}/E3_EVAL_dev_{arm}_s99_completion.json"


DATA = {
    QUERIES: "85f2a50c29c2adc1839b312f12c54205b0bf5f79f0778fff8680c622994e55f0",
    STRATA: "7638da4a2cbb1f7c6535d7fd12b742fcad4f32d2f10082ebb44cb917db39a49f",
    _checkpoint("structure"): "a64290ad8237a1a66f86c2d1551a73045b397e460d4b9250655a3c4b7cdcded0",
    _checkpoint("flat"): "482835a7b0a36ca367e69cdd8f64f500db3a0a486e9e9019f347a926aa264d17",
    _checkpoint("shuffled"): "6bfd1aeb2b1957e5b797ea6a95a07723f1a0249bf8a5590da80f11485b6b958f",
    _evaluation("structure"): "f88b1c14c4c1209eae6524fac2eac200cfe65500f969652e7935b6f00cc6f674",
    _evaluation("flat"): "7162e36bff215233771f490657c349f65542c4c479b92cc247b0394a3897365f",
    _evaluation("shuffled"): "3333e682ee635f9e182f5a296531adfdbbd9ed23542f4e593714bbdf676b6c94",
}
DECISION_SHA = "a3c4b47ec8ea0481cbf2afee42ba00865b3d8a70df3ee1ed896f98e98965c2cc"
RECOVERY_SOURCE = "scripts/ert/e3_order_recover.py"
RECOVERY_SHA = "57b889db7e26b3c1108b1cd8517da33a0f5eb1fe34e8e87bff32805cda2a3893"
CORRECTION_SHA = "db8181cb02e044a6ee9b5efebc67c1dd1f67602e10036d9228edc964915c5c9b"
RECOVERED_SHA = "608aa3d0e7184ad9227b23a50c1e6be7cd00c476de7b9337919eb11284b55d4e"


class ReplayError(ValueError):
    """A required input, join or historical comparison failed verification."""


def _require(condition, message):
    if not condition:
        raise ReplayError(message)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _git(root, *args):
    # Do not lazy-fetch missing blobs from a partial clone, including on old Git.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_NO_REPLACE_OBJECTS="1",
               GIT_GRAFT_FILE=os.devnull, GIT_TERMINAL_PROMPT="0")
    result = subprocess.run(["git", "-C", str(root), *args], stdin=subprocess.DEVNULL,
                            capture_output=True, env=env)
    _require(result.returncode == 0, f"missing local Git evidence or ancestry: {' '.join(args)}")
    return result.stdout


def _evidence(root, name, sha, commit, citations):
    data = _git(root, "cat-file", "blob", f"{commit}:{name}")
    _require(_digest(data) == sha, f"SHA-256 mismatch: {name}")
    citations[name] = {"commit": commit, "sha256": sha, "bytes": len(data)}
    return data


def _json_rows(data):
    return [json.loads(line) for line in data.splitlines()]


def _order_records(rows, ask_ids, queries, arm, build_prompt):
    """Verify original ask order, raw prose and the exact prompt for every response."""
    _require([r["qidx"] for r in rows] == ask_ids, f"{arm}: checkpoint differs from frozen draw")
    records = {}
    for r in rows:
        idx = r["qidx"]
        _require(type(idx) is int and 0 <= idx < len(queries), f"{arm}: invalid query index")
        q = queries[idx]
        _require(q["split"] == "eval" and q["cell"] == r["cell"], f"{arm}: wrong query at {idx}")
        _require(r["model"] == f"{arm}_s99_completion" and r["style"] == "completion",
                 f"{arm}: wrong checkpoint identity at {idx}")
        _require(_digest(r["prose"].encode()) == r["prose_sha256"], f"{arm}: prose mismatch at {idx}")
        _require(_digest(build_prompt(q, "completion").encode()) == r["prompt_sha256"],
                 f"{arm}: prompt mismatch at {idx}")
        if q["cell"] == "ORDER":
            label, a, b = q["answer_a_first"], q["seg_a"], q["seg_b"]
            _require(type(label) is bool and type(a) is int and type(b) is int and a != b
                     and label == (a < b), f"{arm}: inconsistent chronology at {idx}")
            records[idx] = r
    return records


def _original_arm(bridge, queries, eligible, ask_ids, data, arm):
    saved = json.loads(data[_evaluation(arm)])
    cfg = saved["cfg"]
    _require((cfg["mode"], cfg["query_seed"], cfg["queries_sha256"], cfg["base_model"],
              cfg["base_revision"], cfg["adapter_meta"]["arm"], cfg["adapter_meta"]["step"],
              cfg["style"], cfg["parse_law"]) ==
             ("dev", 99, DATA[QUERIES], MODEL, REVISION, arm, 1500, "completion", "e1-parse-v3"),
             f"{arm}: evaluation metadata mismatch")
    records = _order_records(_json_rows(data[_checkpoint(arm)]), ask_ids, queries, arm,
                             bridge.build_eval_prompt)
    mapped = {i: dict(r, prose=bridge.completion_to_contract(r["prose"])) for i, r in records.items()}
    answers, _, parsed = bridge.answers_from_records(queries, mapped, {})
    archived = [r for r in saved["per_query"] if r["cell"] == "ORDER"]
    _require(parsed == archived, f"{arm}: parsed ORDER records differ from July")
    metrics, cells = bridge.score_arm(queries, eligible, answers)
    _require(metrics["ORDER"] == saved["metrics"]["ORDER"], f"{arm}: ORDER metrics differ from July")
    _require(len(parsed) == 406 and all(r["rule"] == "ab" and r["p_a_first"] == r["conf"] == 0.5
                                       for r in parsed), f"{arm}: ORDER parsing differs from July")
    result = {"metrics": metrics["ORDER"], "correct": sum(r["ok"] for r in cells["ORDER"]),
              "parsed_ab_at_half": len(parsed), "predicted_a_first": sum(p >= 0.5 for p, _ in answers.values()),
              "written_utc": saved["written_utc"]}
    return records, result


def _comparison(queries, per_arm, strata, recovery):
    acc, premium = {}, {}
    correct = {}
    counts = {}
    for arm, records in per_arm.items():
        correct[arm] = {}
        picks = Counter()
        for idx, r in records.items():
            pick = recovery.pick_from_prose(r["prose"])
            _require(pick in {"a", "b"}, f"{arm}: unrecovered pick at {idx}")
            correct[arm][idx] = (pick == "a") == queries[idx]["answer_a_first"]
            picks[pick] += 1
        counts[arm] = dict(picks)
    # The original bootstrap drew rows in checkpoint order (not sorted qidx).
    ids = list(per_arm["structure"])
    strata_at = {i: strata.get((queries[i]["title"], queries[i]["field"]), "untagged") for i in ids}
    for label in ("all", "non-MONO", "MONO"):
        selected = [i for i in ids if label == "all" or strata_at[i] == label]
        n = len(selected)
        acc[label], premium[label] = {}, {}
        for arm in ARMS:
            hits = sum(correct[arm][i] for i in selected)
            acc[label][arm] = {"n": n, "correct": hits, "acc": round(hits / n, 4)}
        for arm in ("shuffled", "flat"):
            diffs = [int(correct["structure"][i]) - int(correct[arm][i]) for i in selected]
            lo, hi = recovery.boot_ci(diffs)
            reading = "NEG(CI<0)" if hi < 0 else "POS(CI>0)" if lo > 0 else "straddles0"
            premium[label][f"structure_minus_{arm}"] = {
                "observed": round(sum(diffs) / n, 4), "ci90": [round(lo, 4), round(hi, 4)],
                "n": n, "reading": reading}
    return {"recovered_acc": acc, "recovered_premium": premium, "raw_pick_counts": counts,
            "stratum_counts": dict(Counter(strata_at.values())),
            "interval_method": "July paired query-row bootstrap, 2000 draws, seed 7, 5th/95th percentiles"}


def _load_original_bridge(root, source_dir, citations):
    for name, sha in SOURCES.items():
        path = source_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_evidence(root, name, sha, METRICS_COMMIT, citations))
    # Only the isolated child modifies sys.path/cwd. Historical scripts prepend
    # '.' themselves, so the child runs in the verified temporary source tree.
    os.chdir(source_dir)
    sys.path.insert(0, str(source_dir))
    return importlib.import_module("scripts.ert.e3_eval_bridge")


def _execute(root, stage, source_dir):
    citations = {}
    _git(root, "merge-base", "--is-ancestor", METRICS_COMMIT, DECISION_COMMIT)
    _evidence(root, DECISION, DECISION_SHA, DECISION_COMMIT, citations)
    bridge = _load_original_bridge(root, source_dir, citations)
    data = {name: _evidence(root, name, sha, METRICS_COMMIT, citations) for name, sha in DATA.items()}
    queries = _json_rows(data.pop(QUERIES))
    eligible = bridge.answerable_set(queries)
    ask_ids = bridge.frozen_ask_order(eligible, LIMIT)
    _require(len(queries) == 111301 and len(eligible) == 21460 and len(set(ask_ids)) == LIMIT,
             "seed-99 query population differs from July")
    per_arm, original = {}, {}
    for arm in ARMS:
        per_arm[arm], original[arm] = _original_arm(bridge, queries, eligible, ask_ids, data, arm)
    ids = list(per_arm["structure"])
    label_a = sum(queries[i]["answer_a_first"] for i in ids)
    base = round(label_a / len(ids), 4)
    _require(all(r["correct"] == label_a for r in original.values()), "base rate differs from frozen score")
    result = {"schema": "catechism.e3_order_replay.v1", "stage": stage, "mode": "development",
              "model": MODEL, "model_revision": REVISION, "seed": 99, "steps": 1500,
              "decision_commit": DECISION_COMMIT, "metrics_commit": METRICS_COMMIT,
              "decision_record": DECISION, "n_queries": len(queries), "n_answerable": len(eligible),
              "n_drawn_per_arm": len(ask_ids), "n_order_per_arm": len(ids),
              "label_a_first": label_a, "label_a_fraction": base,
              "frozen_order": original, "citations": citations}
    if stage == "decision":
        return result

    _git(root, "merge-base", "--is-ancestor", DECISION_COMMIT, CORRECTION_COMMIT)
    _evidence(root, CORRECTION, CORRECTION_SHA, CORRECTION_COMMIT, citations)
    path = source_dir / RECOVERY_SOURCE
    path.write_bytes(_evidence(root, RECOVERY_SOURCE, RECOVERY_SHA, CORRECTION_COMMIT, citations))
    recovery = importlib.import_module("scripts.ert.e3_order_recover")
    entries = json.loads(data[STRATA])["strata"]
    strata = {(e["title"], e["field"]): e["stratum"] for e in entries}
    report = _comparison(queries, per_arm, strata, recovery)
    archived = json.loads(_evidence(root, RECOVERED, RECOVERED_SHA, CORRECTION_COMMIT, citations))
    for name in ("recovered_acc", "recovered_premium"):
        _require(report[name] == archived[name], f"comparison differs from July: {name}")
    _require(base == archived["sanity_base_rate_answer_a_first"], "base rate differs from July recovery")
    result.update(correction_commit=CORRECTION_COMMIT, correction_record=CORRECTION,
                  comparison=report, verified_against=RECOVERED)
    return result


def run_replay(engine_root: Path | str, *, stage: str = "comparison") -> dict:
    """Verify and score the exact July artifacts in an isolated offline subprocess."""
    _require(stage in {"decision", "comparison"}, "stage must be decision or comparison")
    args = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--isolated-worker",
            "--engine-root", str(Path(engine_root).resolve()), "--stage", stage]
    run = subprocess.run(args, capture_output=True, text=True)
    if run.returncode:
        raise ReplayError(run.stderr.strip() or "offline replay failed")
    return json.loads(run.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True, help="local cruxia-engine Git checkout")
    parser.add_argument("--stage", choices=("decision", "comparison"), default="comparison")
    parser.add_argument("--isolated-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.isolated_worker:
            _require(sys.flags.isolated and sys.dont_write_bytecode, "worker requires isolated Python")
            root = args.engine_root.resolve(strict=True)
            with TemporaryDirectory(prefix="catechism-e3-") as tmp:
                result = _execute(root, args.stage, Path(tmp).resolve())
        else:
            result = run_replay(args.engine_root, stage=args.stage)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
