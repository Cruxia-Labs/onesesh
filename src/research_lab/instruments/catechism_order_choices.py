"""Read selected decision-time ORDER observations and compare explicit A/B selections from their original text."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from . import catechism_order_replay as original
from ..contracts import canonical_json, require, require_digest

LETTER = re.compile(r"(?<!\w)[aAbB](?!\w)")
MAX_TRANSCRIPT_BYTES = 64 * 1024


def packet_bytes(data):
    """Use the original observation and comparison encoding, including its terminal newline."""
    return canonical_json(data) + b"\n"


def _bounds(arm, start, count):
    original._require(arm in original.ARMS and type(start) is int and type(count) is int
                      and 0 <= start < 406 and 1 <= count <= 406 - start,
                      "Select one saved arm and a range within the 406 ORDER observations")


def _select(engine_root, arm, start, count, temp):
    _bounds(arm, start, count)
    citations = {}
    original._git(engine_root, "merge-base", "--is-ancestor", original.METRICS_COMMIT, original.DECISION_COMMIT)
    bridge = original._load_original_bridge(engine_root, temp, citations)

    def source(path):
        return original._evidence(engine_root, path, original.DATA[path], original.METRICS_COMMIT, citations)

    queries = original._json_rows(source(original.QUERIES))
    checkpoints = original._json_rows(source(original._checkpoint(arm)))
    evaluation = json.loads(source(original._evaluation(arm)))
    draw = bridge.frozen_ask_order(bridge.answerable_set(queries), original.LIMIT)
    observations = original._order_records(checkpoints, draw, queries, arm, bridge.build_eval_prompt)
    original._require(len(observations) == 406 and evaluation["cfg"]["queries_sha256"] == original.DATA[original.QUERIES],
                      "Saved evaluation refers to a different draw")
    score_rows = [row for row in evaluation["per_query"] if row["cell"] == "ORDER"]
    by_index = {row["qidx"]: row for row in score_rows}
    original._require(len(score_rows) == len(observations) and set(by_index) == set(observations),
                      "Saved scoring records do not cover the same observations")
    checkpoint_positions = {query_index: pos for pos, query_index in enumerate(draw)}
    rows = []
    for pos, (index, recorded) in enumerate(observations.items()):
        scored = by_index[index]
        original._require(scored["prose_sha256"] == recorded["prose_sha256"], "Different response in saved score")
        if start <= pos < start + count:
            rows.append(dict(order_position=pos, draw_position=checkpoint_positions[index], query_index=index,
                             question=queries[index], prompt=bridge.build_eval_prompt(queries[index], "completion"),
                             checkpoint=recorded, saved_scoring_record=scored))
    return dict(schema="catechism-july-order-observations/1", available_by_commit=original.DECISION_COMMIT,
                observation_commit=original.METRICS_COMMIT, arm=arm, seed=99, total_order_observations=len(observations),
                start=start, count=count, citations=citations, observations=rows)


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        require(key not in fields, "Duplicate field in choice transcript")
        fields[key] = value
    return fields


def _selected_letter(prose, offset):
    if offset is None:
        return None
    raw = prose.encode("utf-8")
    require(type(offset) is int and 0 <= offset < len(raw), "Invalid UTF-8 answer offset")
    position = len(raw[:offset].decode("utf-8"))
    token = LETTER.match(prose, position)
    require(token is not None, "Selected byte must start a standalone A or B")
    return token.group().upper()


def compare(packet_bytes, transcript_bytes):
    """Leaves the choice of span, including an explicit abstention, to the caller."""
    packet = json.loads(packet_bytes, object_pairs_hook=_unique_fields)
    require(0 < len(transcript_bytes) <= MAX_TRANSCRIPT_BYTES, "Invalid choice transcript size")
    transcript = json.loads(transcript_bytes, object_pairs_hook=_unique_fields)
    source = hashlib.sha256(packet_bytes).hexdigest()
    require(isinstance(transcript, dict) and set(transcript) == {"observations_sha256", "choices"}
            and transcript["observations_sha256"] == source, "Transcript belongs to a different observation packet")
    _bounds(packet["arm"], packet["start"], packet["count"])
    require(type(packet["seed"]) is int and packet["seed"] == 99, "Different July draw")
    observations, choices = packet["observations"], transcript["choices"]
    require(packet["schema"] == "catechism-july-order-observations/1" and isinstance(choices, list)
            and 0 < len(choices) == len(observations) == packet["count"] <= 406,
            "Supply one ordered choice or abstention for every reviewed observation")
    rows = []
    seen = set()
    for position, (obs, choice) in enumerate(zip(observations, choices, strict=True), packet["start"]):
        index = obs["query_index"]
        require(isinstance(choice, dict) and set(choice) == {"query_index", "byte_offset"}
                and type(choice["query_index"]) is int and choice["query_index"] == index
                and index not in seen and obs["order_position"] == position, "Different row, order or duplicate choice")
        seen.add(index)
        checkpoint, question, score = obs["checkpoint"], obs["question"], obs["saved_scoring_record"]
        prose = checkpoint["prose"]
        digest = hashlib.sha256(prose.encode("utf-8")).hexdigest()
        require(checkpoint["qidx"] == score["qidx"] == index and checkpoint["cell"] == score["cell"] == question["cell"] == "ORDER"
                and checkpoint["prose_sha256"] == digest == score["prose_sha256"], "Response and score do not join")
        a, b, label = question["seg_a"], question["seg_b"], question["answer_a_first"]
        require(type(a) is int and type(b) is int and a != b and type(label) is bool and label == (a < b),
                "Question label disagrees with its segment order")
        probability = score["p_a_first"]
        require(type(probability) in (float, int) and 0 <= probability <= 1, "Invalid saved ORDER probability")
        archived_pick = "A" if probability >= 0.5 else "B"
        picked = _selected_letter(prose, choice["byte_offset"])
        gold = "A" if label else "B"
        rows.append(dict(query_index=index, order_position=position, prose_sha256=digest, byte_offset=choice["byte_offset"],
                         selected_choice=picked, saved_p_a_first=probability, scored_choice=archived_pick, label=gold,
                         selected_correct=None if picked is None else picked == gold, scored_correct=archived_pick == gold))
    paired = [row for row in rows if row["selected_choice"] is not None]
    return dict(schema="catechism-july-order-choice-check/1", observations_sha256=source,
                choice_transcript_sha256=hashlib.sha256(transcript_bytes).hexdigest(),
                choice_method="Caller-selected UTF-8 byte offset of a standalone A/B token, or null for abstention.",
                score_method="July ORDER threshold: p_a_first >= 0.5 selects A.", arm=packet["arm"], seed=packet["seed"],
                start=packet["start"], count=len(rows), input_evidence_available_by_commit=packet["available_by_commit"],
                observation_commit=packet["observation_commit"], citations=packet["citations"],
                summary=dict(paired=len(paired), abstained=len(rows)-len(paired),
                             selected_correct_paired=sum(row["selected_correct"] for row in paired),
                             scored_correct_paired=sum(row["scored_correct"] for row in paired),
                             scored_correct_all=sum(row["scored_correct"] for row in rows),
                             differing_choices_paired=sum(row["selected_choice"] != row["scored_choice"] for row in paired)),
                comparisons=rows)


def _report(check_bytes):
    report = json.loads(check_bytes, object_pairs_hook=_unique_fields)
    require(isinstance(report, dict) and report.get("schema") == "catechism-july-order-choice-check/1",
            "Expected the original July ORDER comparison")
    require_digest(report["observations_sha256"])
    require_digest(report["choice_transcript_sha256"])
    return report


def verify_comparison(check_bytes, rows_bytes, *, transcript=None):
    """Reproduce a report from its original rows. A supplied transcript also verifies its byte identity."""
    report = _report(check_bytes)
    require(original._digest(rows_bytes) == report["observations_sha256"], "Original rows differ from the reported digest")
    if transcript is None:
        # Offsets describe the selections in this report. They do not establish
        # the bytes or authorship of the investigator's original transcript.
        selections = [{k: row[k] for k in ("query_index", "byte_offset")} for row in report["comparisons"]]
        transcript_input = packet_bytes(dict(observations_sha256=report["observations_sha256"], choices=selections))
    else:
        require(original._digest(transcript) == report["choice_transcript_sha256"], "Original choice transcript digest differs")
        transcript_input = transcript

    recomputed = compare(rows_bytes, transcript_input)
    expected = report.copy()
    if transcript is None:
        del expected["choice_transcript_sha256"]
        del recomputed["choice_transcript_sha256"]
    # Compare serialized values so True, 1 and 1.0 cannot pass for one another.
    require(packet_bytes(recomputed) == packet_bytes(expected),
            "The retained comparison differs from the original rows and replayed choices")
    return dict(status="verified", comparison_sha256=original._digest(check_bytes),
                observations_sha256=original._digest(rows_bytes), arm=recomputed["arm"], start=recomputed["start"],
                count=recomputed["count"], summary=recomputed["summary"],
                choice_transcript_sha256=report["choice_transcript_sha256"],
                original_transcript_verified=transcript is not None)



def read_observations(engine_root, *, arm, start=0, count=1):
    """Read a slice of the frozen July draw in a separate interpreter with no network Git operations."""
    _bounds(arm, start, count)
    # Isolated Python excludes the caller's checkout and environment. Add only the installed package root.
    program = ("import sys; sys.path.insert(0, sys.argv.pop(1)); "
               "from research_lab.instruments.catechism_order_choices import main; main()")
    code_root = Path(__file__).resolve().parents[2]
    run = subprocess.run([sys.executable, "-I", "-B", "-c", program, str(code_root), "--isolated-worker",
                          "--engine-root", str(Path(engine_root).resolve()), "--arm", arm,
                          "--start", str(start), "--count", str(count)], stdin=subprocess.DEVNULL, capture_output=True)
    if run.returncode:
        raise original.ReplayError(run.stderr.decode(errors="replace").strip() or "Could not read July observations")
    return json.loads(run.stdout)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--arm", choices=original.ARMS, required=True)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--choice-spans", type=Path, help="Reviewed UTF-8 byte offsets for the selected original rows")
    parser.add_argument("--isolated-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.isolated_worker:
            require(sys.flags.isolated and sys.dont_write_bytecode and args.choice_spans is None,
                    "Use the instrument's ordinary entry point")
            with TemporaryDirectory(prefix="order-observations-") as temp:
                result = _select(args.engine_root.resolve(strict=True), args.arm, args.start, args.count, Path(temp))
        else:
            result = read_observations(args.engine_root, arm=args.arm, start=args.start, count=args.count)
            if args.choice_spans:
                with args.choice_spans.open("rb") as stream:
                    result = compare(packet_bytes(result), stream.read(MAX_TRANSCRIPT_BYTES + 1))
        sys.stdout.buffer.write(packet_bytes(result))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
