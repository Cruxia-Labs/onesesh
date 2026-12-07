"""Event-bound owner return projection; reads never repair or acknowledge work.

This first composition is deliberately limited to the exact local human command
service. Coordinator sequence numbers classify the closed away interval; human
timeline ordinals identify focus records, and are never compared with sequences.
An arrived result is not proof of complete delivery or scientific agreement.
"""
from __future__ import annotations

import hashlib
import json

from .contracts import Conflict, canonical_json, digest, require, require_digest
from .human_session_service_v1 import HumanSessionCommandService
from .human_sessions_v1 import (MAX_SESSION_BYTES,
                                MAX_TEXT_BYTES, MAX_TIMELINE_EVENTS, PREFIX,
                                _identifier)
from .investigation_modes_v1 import _get, _plan, _state
from .result_arrivals_v1 import MAX_ARRIVALS, ResultArrivalStore

SCHEMA = "onesesh-return/1"
SUPPORT = {"schema": "onesesh-return-support/1", "human_return": SCHEMA}
LIMITATIONS = (
    "current_work_not_projected",
    "semantic_decisions_not_instrumented",
    "complete_delivery_not_established_by_arrival",
    "scientific_agreement_not_asserted",
)
MAX_SOURCE_EVENTS = 16_384  # Includes successful no-op/duplicate commands.
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
HUMAN_KINDS = ("human_session.started", "human_session.message_appended",
               "human_session.focus_changed")
RESULT_KINDS = ("human_session.result_arrived.v1", "human_session.result_seen.v1")
MODE_KINDS = ("investigation.plan_accepted.v1", "investigation.mode_changed.v1")


def _exact(value, fields, label):
    require(type(value) is dict and set(value) == set(fields), label)
    return value


def _integer(value, minimum=0):
    require(type(value) is int and value >= minimum, "Exact nonnegative integer required")
    return value


def _same(left, right):
    # Python equality conflates True/1. Original record types are part of the
    # saved contract, not just visually similar values.
    return canonical_json(left) == canonical_json(right)


def _event(c, row):
    """Same canonical hash and adjacent-chain joins as existing event readers."""
    value = dict(row)
    _integer(value["seq"], 1)
    require(type(value["payload"]) is str and len(value["payload"].encode("utf-8")) <= 65_536,
            "Bounded original event payload required")
    payload = json.loads(value["payload"])
    require(type(payload) is dict, "Original event payload required")
    material = {key: value[key] for key in ("seq", "id", "kind", "previous_hash", "created_at")}
    require(digest({**material, "payload": payload}) == value["hash"],
            "Original event hash differs")
    previous = c.execute("SELECT hash FROM events WHERE seq=?", (value["seq"] - 1,)).fetchone()
    following = c.execute("SELECT previous_hash FROM events WHERE seq=?", (value["seq"] + 1,)).fetchone()
    require((value["seq"] == 1 or previous is not None)
            and value["previous_hash"] == (previous[0] if previous else "0" * 64)
            and (following is None or following[0] == value["hash"]),
            "Original event chain differs")
    return {**value, "payload": payload}


def _events(c, kinds, key, identity):
    # Closed callers below supply the only two JSON keys. No arbitrary SQL path.
    require(key in {"session_id", "branch_id"}, "Fixed event owner key required")
    marks = ",".join("?" for _ in kinds)
    rows = c.execute(
        "SELECT * FROM events WHERE kind IN (" + marks + ") "
        "AND json_extract(payload, '$." + key + "')=? ORDER BY seq LIMIT ?",
        (*kinds, identity, MAX_SOURCE_EVENTS + 1)).fetchall()
    require(len(rows) <= MAX_SOURCE_EVENTS, "Return event bound exceeded; no truncation")
    return [_event(c, row) for row in rows]


def _focus_ref(event, attention):
    return {"event_seq": event["seq"], "event_hash": event["hash"],
            "human_ordinal": attention["ordinal"],
            "after_message_id": attention["after_message_id"]}


def _timeline(runtime, c, owner, saved):
    """Reconstruct exact saved rows from original commands, including no-ops."""
    _exact(saved, {"schema_version", "session_id", "version", "focus_branch_id",
                   "messages", "attention_events"}, "Exact human timeline required")
    require(saved["schema_version"] == 1 and saved["session_id"] == owner,
            "Configured human timeline required")
    _integer(saved["version"])
    require(saved["version"] <= MAX_TIMELINE_EVENTS
            and type(saved["messages"]) is list and type(saved["attention_events"]) is list
            and len(saved["messages"]) + len(saved["attention_events"]) == saved["version"]
            and len(canonical_json(saved)) <= MAX_SESSION_BYTES, "Bounded complete human timeline required")
    messages = {}
    for row in saved["messages"]:
        _exact(row, {"message_id", "text", "branch_id", "ordinal"}, "Exact saved message required")
        _identifier(row["message_id"], "message_id")
        require(row["message_id"] not in messages and type(row["text"]) is str
                and bool(row["text"].strip())
                and len(row["text"].encode("utf-8")) <= MAX_TEXT_BYTES, "Distinct bounded message required")
        _integer(row["ordinal"], 1)
        messages[row["message_id"]] = row
    replay = {"schema_version": 1, "session_id": owner, "version": 0,
              "focus_branch_id": None, "messages": [], "attention_events": []}
    events = _events(c, HUMAN_KINDS, "session_id", owner)
    require(events and events[0]["kind"] == HUMAN_KINDS[0], "Original human start event required")
    focus = []
    for index, event in enumerate(events):
        p = event["payload"]
        kind = event["kind"]
        if kind == HUMAN_KINDS[0]:
            _exact(p, {"session_id", "result"}, "Exact human start event required")
            require(index == 0 and _same(p["result"], {"session_id": owner, "version": 0}),
                    "Unique original human start required")
            continue
        if kind == HUMAN_KINDS[1]:
            _exact(p, {"session_id", "message_id", "text_sha256", "text_bytes", "expected_version", "result"},
                   "Exact original message event required")
            require(type(p["expected_version"]) is int and p["expected_version"] == replay["version"],
                    "Original human version differs")
            require(p["message_id"] in messages, "Original message row missing")
            row = messages[p["message_id"]]
            raw = row["text"].encode("utf-8")
            require(p["text_sha256"] == hashlib.sha256(raw).hexdigest()
                    and type(p["text_bytes"]) is int and p["text_bytes"] == len(raw),
                    "Original message content differs")
            duplicate = any(item["message_id"] == row["message_id"] for item in replay["messages"])
            if not duplicate:
                replay["version"] += 1
                require(row["ordinal"] == replay["version"] and row["branch_id"] == replay["focus_branch_id"],
                        "Saved message routing or ordinal differs")
                replay["messages"].append(row)
            expected = {"session_id": owner, "version": replay["version"],
                        "message_id": row["message_id"], "duplicate": duplicate}
            require(_same(p["result"], expected),
                    "Original message receipt differs")
        else:
            _exact(p, {"session_id", "branch_id", "expected_version", "result"},
                   "Exact original focus event required")
            require(type(p["expected_version"]) is int and p["expected_version"] == replay["version"],
                    "Original human version differs")
            target = p["branch_id"]
            if target is not None:
                _identifier(target, "branch_id")
                runtime._row(c, "branches", target)
            unchanged = replay["focus_branch_id"] == target
            if not unchanged:
                replay["version"] += 1
                attention = {"ordinal": replay["version"], "from_branch_id": replay["focus_branch_id"],
                             "to_branch_id": target,
                             "after_message_id": replay["messages"][-1]["message_id"] if replay["messages"] else None}
                replay["attention_events"].append(attention)
                replay["focus_branch_id"] = target
                focus.append((event, attention))
            expected = {"session_id": owner, "version": replay["version"],
                        "focus_branch_id": target, "unchanged": unchanged}
            require(_same(p["result"], expected),
                    "Original focus receipt differs")
    require(_same(replay, saved), "Saved timeline differs from original events")
    return focus


def _current_mode(runtime, c, branch):
    replay = {"schema_version": 1, "branch_id": branch, "version": 0,
              "mode": "Exploration", "plan_digest": None}
    changes = []
    for event in _events(c, MODE_KINDS, "branch_id", branch):
        p = event["payload"]
        accepted = event["kind"] == MODE_KINDS[0]
        _exact(p, {"branch_id", "expected_version", "result", "plan_digest" if accepted else "mode"},
               "Exact original mode event required")
        require(type(p["expected_version"]) is int and p["expected_version"] == replay["version"],
                "Original investigation version differs")
        if accepted:
            require_digest(p["plan_digest"])
            plan = _get(c, "plan:" + p["plan_digest"])
            require(plan is not None and _plan(plan)[1] == p["plan_digest"], "Original accepted plan missing or corrupt")
            replay.update(mode="Planning", plan_digest=p["plan_digest"])
        else:
            require(p["mode"] in {"Exploration", "Planning", "Execution"}
                    and (p["mode"] != "Execution" or replay["plan_digest"] is not None),
                    "Original explicit mode differs")
            replay["mode"] = p["mode"]
        replay["version"] += 1
        require(_same(p["result"], replay), "Original investigation receipt differs")
        changes.append((event, dict(replay)))
    require(_same(_state(c, branch), replay), "Current investigation state differs from original events")
    plan = _get(c, "plan:" + replay["plan_digest"]) if replay["plan_digest"] else None
    return {"mode": replay["mode"], "mode_version": replay["version"],
            "plan_digest": replay["plan_digest"], "accepted_plan": plan}, changes


def _results(runtime, c, owner):
    store = ResultArrivalStore(runtime)
    saved = store._load(c, owner)
    _exact(saved, {"schema_version", "session_id", "arrivals"}, "Exact result inbox required")
    require(type(saved["schema_version"]) is int and saved["schema_version"] == 1 and saved["session_id"] == owner
            and type(saved["arrivals"]) is list and len(saved["arrivals"]) <= MAX_ARRIVALS,
            "Bounded configured result inbox required")
    replay, original, sources = [], {}, {}
    for event in _events(c, RESULT_KINDS, "session_id", owner):
        p = _exact(event["payload"], {"session_id", "outcome_id", "result"}, "Exact original result event required")
        oid = _identifier(p["outcome_id"], "outcome_id")
        item = next((row for row in replay if row["outcome_id"] == oid), None)
        if event["kind"] == RESULT_KINDS[0]:
            if oid not in sources:
                sources[oid] = store._source(c, oid)
            outcome, run, branch = sources[oid]
            duplicate = item is not None
            if item is None:
                item = {"outcome_id": outcome["id"], "execution_id": run["id"], "branch_id": branch,
                        "ordinal": len(replay) + 1, "seen": False}
                replay.append(item)
                original[oid] = event
            require(_same(p["result"], {**item, "duplicate": duplicate}), "Original result arrival differs")
        else:
            require(item is not None, "Result acknowledgement has no original arrival")
            expected = {"session_id": owner, "outcome_id": oid, "seen": True,
                        "unchanged": item["seen"], "scientific_agreement": "not_asserted"}
            require(_same(p["result"], expected), "Original result acknowledgement differs")
            item["seen"] = True
    require(_same(saved["arrivals"], replay), "Current result routing or seen state differs from original events")
    result = []
    for item in replay:
        outcome, run, branch = sources[item["outcome_id"]]
        event = original[item["outcome_id"]]
        accepted = bool(outcome["accepted"]) and run["accepted_result_id"] == outcome["id"]
        reconcile = bool(run["needs_reconciliation"])
        result.append({"outcome_id": item["outcome_id"], "execution_id": run["id"], "branch_id": branch,
                       "arrival_event_seq": event["seq"], "arrival_event_hash": event["hash"],
                       "seen": item["seen"], "observed_status": outcome["status"],
                       "current_execution_status": run["status"], "coordinator_accepted": accepted,
                       "needs_reconciliation": reconcile, "anomaly": bool(outcome["anomaly"]),
                       "acceptance_contested": accepted and reconcile})
    return result


class OneSeshReturnReadV1:
    """Captured exact owner service; no caller-selected session or read callbacks."""
    __slots__ = ("_service", "_runtime", "_owner", "_scoped_runtime")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed return reader")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable return reader")

    def __init__(self, service):
        require(type(service) is HumanSessionCommandService, "Exact local human command service required")
        _identifier(service.session_id, "session_id")
        require(service._coordinator.root == service.runtime.root, "Same original coordinator required")
        for key, value in {"_service": service, "_runtime": service._coordinator,
                           "_owner": service.session_id, "_scoped_runtime": service.runtime}.items():
            object.__setattr__(self, key, value)

    def _check(self):
        require(type(self._service) is HumanSessionCommandService
                and self._service.session_id == self._owner
                and self._service._coordinator is self._runtime
                and self._service.runtime is self._scoped_runtime
                and self._runtime.root == self._scoped_runtime.root, "Captured original owner service changed")

    def snapshot(self, *, expected_head=None):
        self._check()
        if expected_head is not None:
            require_digest(expected_head)
        with self._runtime._read() as c:
            head = self._runtime._head(c)
            if expected_head is not None and head != expected_head:
                raise Conflict("Return snapshot changed; request a fresh snapshot")
            value = self._snapshot(c, head)
            require(len(canonical_json(value)) <= MAX_SNAPSHOT_BYTES, "Return snapshot exceeds bound; no truncation")
            self._check()
            require(self._runtime._head(c) == head, "Original return head changed")
            return value

    def _snapshot(self, c, head):
        value = {"schema": SCHEMA, "human_session_id": self._owner, "head": head, "read_only": True,
                 "availability": "unavailable", "reason": "no_human_session", "branch_id": None,
                 "question": None, "interval": None, "current": None, "changes": None,
                 "limitations": list(LIMITATIONS)}
        saved = self._runtime._meta(c, PREFIX + self._owner)
        if saved is None:
            require(not _events(c, HUMAN_KINDS + RESULT_KINDS, "session_id", self._owner),
                    "Missing saved human session has original events")
            return value
        focus = _timeline(self._runtime, c, self._owner, saved)
        results = _results(self._runtime, c, self._owner)
        branch = saved["focus_branch_id"]
        if branch is None:
            value.update(availability="not_applicable", reason="general_conversation")
            return value
        branch_row = self._runtime._row(c, "branches", branch)
        question = self._runtime._row(c, "questions", branch_row["question_id"])
        current, mode_changes = _current_mode(self._runtime, c, branch)
        current.update(unseen_results=[row for row in results if row["branch_id"] == branch and not row["seen"]],
                       work_association="not_projected")
        value.update(reason="no_prior_departure", branch_id=branch,
                     question={"question_id": question["id"], "text": question["text"]}, current=current)
        # Last genuine focus change entering today's focus is the actual return;
        # no-op refocus commands and subsequent messages cannot move it forward.
        returned_event, returned = focus[-1]
        require(returned["to_branch_id"] == branch, "Current focus has no original entry")
        departures = [(event, row) for event, row in focus
                      if row["from_branch_id"] == branch and event["seq"] < returned_event["seq"]]
        if not departures:
            return value
        departure_event, departure = departures[-1]
        low, high = departure_event["seq"], returned_event["seq"]
        during = lambda seq: low < seq < high
        modes, plans = [], []
        for event, state in mode_changes:
            if not during(event["seq"]):
                continue
            item = {"event_seq": event["seq"], "event_hash": event["hash"],
                    "plan_digest": state["plan_digest"], "mode_version": state["version"]}
            if event["kind"] == MODE_KINDS[0]:
                plans.append(item)
            else:
                modes.append({**item, "mode": state["mode"]})
        value.update(availability="available", reason=None,
                     interval={"departure": _focus_ref(departure_event, departure),
                               "returned": _focus_ref(returned_event, returned)},
                     changes={"results": [row for row in results if row["branch_id"] == branch
                                          and during(row["arrival_event_seq"])],
                              "modes": modes, "plans": plans})
        return value
