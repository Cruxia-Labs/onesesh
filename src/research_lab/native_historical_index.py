"""Admit the reviewed public Qwen history index as a cited scientific observation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from .catechism_adoption import _envelope, _read
from .catechism_codex import CodexEpisodeClient
from .catechism_origin import _id
from .catechism_record_return import read_record
from .contracts import require
from .draining_service import _read_token
from .history import capture_document
from .order_visit_journal import derived_grant
from .rust_client_v1 import NotFound, RustLabClient, RustLabError, canonical_bytes


PUBLIC_INDEX = "ce47bd98f057a0b5aef6c5a499c33cb4aff55161d338e60d3285d54dca5aaa20"
MEASURED_HISTORY = "f2737822e0b27b2cea1a4012b24d87c51ce7f9d01b0de389936d0d1dd0e0a891"
LABELS = {
    "native_candidate": "Candidate",
    "native_default": "Matched native",
    "complete_evidence": "Complete evidence",
}


def _grant(episode, handle, role, body, parents):
    inv = handle["investigation_id"]
    pin = hashlib.sha256(body).hexdigest()
    binding = dict(grant_id=_id(role, inv, pin), grant_version=1, sha256=pin)
    derived_grant(episode, handle, binding, parents,
                  retain=lambda: episode.lab.retain_artifact(body, expected_sha256=pin))
    require(_read(episode, handle, binding) == body, "Historical evidence readback differs")
    return binding


def _publish(episode, handle, rid, note_role, statement, sources):
    inv = handle["investigation_id"]
    document = canonical_bytes(dict(schema_version=1, kind="observation", statement=statement,
                                    sources=[dict(kind="artifact", grant_id=s["grant_id"]) for s in sources],
                                    dependencies=[], revises=None))
    own = _grant(episode, handle, note_role, document, sources)

    def current():
        return read_record(episode, handle, rid, episode.lab.info()["head"])

    try:
        view = current()
    except NotFound:
        registry = "scientific_registry:" + inv
        try:
            version = episode.lab.entity(registry)["version"]
        except NotFound:
            version = 0
        grants = [s["grant_id"] for s in [*sources, own]]
        before = {registry: version, "scientific_record:" + rid: 0}
        before.update({"scientific_grant:" + gid: 1 for gid in grants})
        episode.lab.execute_scientific_record(_envelope(rid, "record.publish", before, dict(
            record_id=rid, investigation_id=inv, document_sha256=own["sha256"], grant_ids=sorted(grants))))
        view = current()
    require(view["document_json"].encode() == document and view["cited_evidence"] == sources,
            "Published historical observation differs")


def _selected_measurements(index_doc, path):
    raw = capture_document(path, MEASURED_HISTORY, max_bytes=11413).content
    report = json.loads(raw)
    require(report["index_sha256"] == PUBLIC_INDEX
            and report["evaluation_audit_sha256"] == index_doc["verified_source_index_sha256"],
            "Measurements belong to a different historical audit")
    measured = []
    for row, source in zip(report["rows"], index_doc["rows"], strict=True):
        require(row["arm"] == source["arm"] and row["checkpoint_sha256"] == source["checkpoint_sha256"]
                and row["generated_history_id"] == source["generated_history_id"]
                and row["bounds_history_identity"] == source["bounds_identity"]
                and row["sources"]["scientific_result"] == source["selected_result_sha256"]
                and row["sources"]["selected_predictions"] == source["predictions_sha256"],
                "Historical score or measurement does not match its arm, model and result")
        # Publish the selected development observations. The source also includes
        # batch-wide deployment metadata which is unnecessary for this episode.
        measured.append(dict(arm=row["arm"], checkpoint_sha256=row["checkpoint_sha256"],
                             generated_history_id=row["generated_history_id"], sources=row["sources"],
                             selected_history=row["selected_history"]))
    return dict(schema="native-selected-development-observations/1", index_sha256=PUBLIC_INDEX,
                measurement_report_sha256=MEASURED_HISTORY, phase=24, split="development",
                limits=report["scope"], rows=measured)


def admit(episode, handle, path, measurements_path=None):
    raw = capture_document(path, PUBLIC_INDEX, max_bytes=6751).content
    index_doc = json.loads(raw)
    rows = index_doc["rows"]
    require([row["arm"] for row in rows] == list(LABELS), "Unexpected historical arm selection")
    measured = _selected_measurements(index_doc, measurements_path) if measurements_path is not None else None
    episode.reopen(handle)
    inv = handle["investigation_id"]
    rid = _id("qwen-history", inv, PUBLIC_INDEX)
    index = _grant(episode, handle, "qwen-index", raw, [])
    lines = ["Archived Qwen3.5-4B development evidence for one selected full history."]
    for row in rows:
        role = row["arm"]
        lines.append(f"{LABELS[role]} ({role}) used checkpoint {row['checkpoint_sha256']} "
                     f"and recorded result {row['selected_result_sha256']}.")
    _publish(episode, handle, rid, "qwen-index-note", "\n".join(lines), [index])
    result = dict(record_id=rid, index=index, size_bytes=len(raw))
    if measured is not None:
        # The artifact retains real-valued measurements. The control protocol
        # receives only its digest and integer byte count.
        body = json.dumps(measured, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        measurement = _grant(episode, handle, "qwen-measurements", body, [index])
        record = _id("qwen-measured", inv, measurement["sha256"])
        lines = ["Independent scoring of one archived phase-24 development history per Qwen3.5-4B arm."]
        for row in measured["rows"]:
            selected = row["selected_history"]
            score, timing = selected["independently_rescored"], selected["timing"]
            lines.append(f"{LABELS[row['arm']]} answered {score['correct']} of {score['decisions']} correctly. "
                         f"Its evaluation phase took {timing['total_seconds']:.2f} seconds and reached "
                         f"{timing['resources']['peak_allocated_bytes']} peak allocated CUDA bytes.")
        lines.append("The timers exclude loading and scoring. Host RSS, transfer duration and billed cost "
                     "are unknown from these receipts. Fresh-input evaluation remains open.")
        _publish(episode, handle, record, "qwen-measured-note", "\n".join(lines), [measurement])
        result["measurements"] = dict(record_id=record, source=measurement)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["admit"])
    parser.add_argument("--index", type=Path, required=True, help="Absolute path to representative-originals-03.json")
    parser.add_argument("--measurements", type=Path,
                        help="Include selected development results from historical-selected-history-measurements.json")
    parser.add_argument("--url", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--generation", required=True)
    args = parser.parse_args(argv)
    try:
        thread = os.environ.get("CODEX_THREAD_ID")
        require(bool(thread), "Run admission from the originating Codex chat")
        lab = RustLabClient(args.url, token=_read_token(args.token_file))
        episode = CodexEpisodeClient(lab, generation=args.generation, host=args.host_id, thread=thread)
        print(json.dumps(admit(episode, json.load(sys.stdin), args.index, args.measurements)))
    except (ValueError, OSError, RustLabError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
