"""Discover published records and their cited evidence from the originating Codex handle."""
import hashlib
import json
from urllib.parse import urlencode

from .catechism_origin import _name
from .contracts import require, require_digest
from .rust_client_v1 import Conflict


KINDS = {"observation", "hypothesis", "interpretation", "contradiction", "decision"}


def snapshot(episode, handle, expected_head):
    if isinstance(handle, str):
        view = episode.reopen_selected(handle)
        handle = dict(schema="catechism-codex-read-selection/1", generation=episode.generation,
                      session_id=episode.session, investigation_id=handle)
    else:
        view = episode.reopen(handle)
    if expected_head is not None:
        require_digest(expected_head)
        if view["head"] != expected_head:
            raise Conflict("The episode changed. Reopen its record list before continuing.")
    return handle, view["head"]


def list_records(episode, handle, *, offset=0, expected_head=None):
    require(type(offset) is int and 0 <= offset <= 256 and (offset == 0 or expected_head is not None),
            "A later page requires the head of the original record list")
    handle, head = snapshot(episode, handle, expected_head)
    inv = handle["investigation_id"]
    limit = 16
    query = urlencode(dict(generation=episode.generation, expected_head=head, offset=offset, limit=limit))
    page = episode.lab._read(f"/v2/sessions/{episode.session}/investigations/{inv}/records?{query}", dict)
    total = page.get("total_slots")
    require(type(total) is int and offset <= total <= 256, "Invalid scientific record count")
    end = min(offset + limit, total)
    expected = dict(schema="episode-records/1", read_only=True, generation=episode.generation, head=head,
                    session_id=episode.session, investigation_id=inv, offset=offset, limit=limit, total_slots=total,
                    next_offset=end if end < total else None)
    items = page.get("items")
    require(type(items) is list and len(items) == end-offset and page == dict(expected, items=items),
            "Record list differs from the selected investigation or page")
    previous = ""
    for row in items:
        if row == {"accessible": False}:
            continue
        require(isinstance(row, dict) and set(row) == {"accessible", "kind", "record_id"} and row["accessible"] is True
                and row["kind"] in KINDS and _name(row["record_id"]) > previous, "Invalid scoped record entry")
        previous = row["record_id"]
    return page


def read_record(episode, handle, record_id, expected_head):
    from .catechism_adoption import _view

    require_digest(expected_head)
    handle, head = snapshot(episode, handle, expected_head)
    result = _view(episode, handle, _name(record_id), head=head)
    row, review, raw = result["record"], result["review_state"], result["document_json"].encode("utf-8")
    data, inv = row["data"], handle["investigation_id"]
    sha = hashlib.sha256(raw).hexdigest()
    require(row["key"] == "scientific_record:" + record_id and row["kind"] == "scientific_record"
            and row["version"] == 1 and data["record_id"] == record_id and data["investigation_id"] == inv
            and data["document"] == {"sha256": sha, "size_bytes": len(raw)},
            "Scientific record bytes or investigation differ")
    doc = json.loads(raw)
    require(doc["kind"] in KINDS and all(doc[key] == data[key] for key in ("kind", "sources", "dependencies", "revises"))
            and data["scientific_validity_established"] is False, "Record body differs from retained metadata")
    require(review["key"] == "scientific_review_state:" + record_id and review["kind"] == "scientific_review_state"
            and review["data"]["record_id"] == record_id, "Review state belongs to another record")
    grants = {}
    for binding in data["grant_bindings"]:
        grant = _name(binding["grant_id"])
        require_digest(binding["artifact_sha256"])
        require(grant not in grants and type(binding["version"]) is int and binding["version"] > 0, "Invalid evidence binding")
        grants[grant] = dict(grant_id=grant, grant_version=binding["version"], sha256=binding["artifact_sha256"])
    cited = dict.fromkeys(s["grant_id"] for s in doc["sources"] if s["kind"] != "native_concept")
    require(cited.keys() <= grants.keys(), "A cited grant is missing")
    return dict(handle=handle, head=head, record_id=record_id, document_sha256=sha, document_json=result["document_json"],
                open_review_ids=[_name(key) for key in review["data"]["open_review_ids"]],
                cited_evidence=[grants[key] for key in cited])
