"""Bounded owner continuity projection. Authentication belongs to its transport.

No command, preparation, delivery, reconciliation or implicit repair surface.
Explicit QueueV4 successor; V3 rows are not adopted. Not installed by import.
"""
import json

from .contracts import Conflict, canonical_json, digest, require, require_digest
from .human_sessions_v1 import HumanSessionStore
from .human_inbox_v1 import HumanInbox, PREFIX as INBOX, MAX_ITEMS
from .human_initial_input_v1 import HumanInitialInput, INTENT, OCCURRENCE, BINDING
from .human_initial_delivery_v1 import HumanInitialDelivery, ACK
from .human_followups_v1 import HumanFollowups, OCCURRENCE as FOLLOWUP
from .human_inbox_v2 import HumanInboxV2, BINDING as FOLLOW_BINDING, ACK as FOLLOW_ACK
from .investigation_modes_v1 import _state, _get, _plan
from .result_arrivals_v1 import ResultArrivalStore, MAX_ARRIVALS
from .onesesh_assembly_v1 import OneSeshAssembly
from .onesesh_visible_replies_v1 import OneSeshVisibleReplies
from .research_operating_queue_v4 import ResearchOperatingQueueV4, PREFIX as QUEUE

MAX_ROWS = 4096
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024


class OneSeshContinuityReadV2:
    """Exact assembly owner only; no caller-selected arbitrary runtime/session."""
    def __init__(self, assembly, *, queue=None):
        require(type(assembly) is OneSeshAssembly, "Exact assembly required")
        require(type(queue) is ResearchOperatingQueueV4
                and queue._assembly is assembly and queue._graph is assembly._graph,
                "Exact same-assembly queue required")
        self.assembly, self.queue = assembly, queue
        self.runtime, self.store = assembly._graph.runtime, assembly._graph.investigators

    def _rows(self, c, prefix, bound):
        rows = c.execute("SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT ?",
                         (len(prefix), prefix, bound + 1)).fetchall()
        require(len(rows) <= bound, "Continuity inventory exceeds bound; no truncation")
        return [(row[0][len(prefix):], json.loads(row[1])) for row in rows]

    def _input(self, c, message, item):
        row = dict(message, admission=None, destination=None, binding=None,
                   acknowledgement=None, delivery_validity="not_admitted")
        if item is None:
            return row
        item_id = item["item_id"]
        _, source_text = HumanInitialInput(self.store)._source(c, item_id)
        events = self._events(c, "human_inbox.enqueued", "item_id", item_id)
        require(any(e["payload"].get("session_id") == item["source"]["session_id"]
                    and e["payload"].get("message_id") == item["source"]["message_id"]
                    and e["payload"]["result"].get("item_id") == item_id for e in events),
                "Original inbox admission event required")
        row.update(admission=dict(item_id=item_id, status="pending"), delivery_validity="pending")
        initial = self.runtime._meta(c, OCCURRENCE + item_id)
        follow = self.runtime._meta(c, FOLLOWUP + item_id)
        intent = self.runtime._meta(c, INTENT + item_id)
        require(not (initial and follow), "Input has conflicting occurrence identities")
        occurrence = initial or follow
        origin = occurrence or intent
        if origin is None:
            # Legacy v1 records are retained but never promoted to typed proof.
            if item.get("acknowledgement"):
                row["delivery_validity"] = "retained_ack_unverified"
            return row
        destination = origin["destination_id"]
        config = self.assembly.configuration()
        current = destination in [config["discussion_session_id"], *config["worker_session_ids"]]
        # Delivery proof belongs to the retained owner input, not today's
        # operating roster. Never invent a role for separately operated actors.
        purpose = self.assembly._purpose(destination) if current else None
        state, _ = self.store._load(c, destination)
        require(state["branch_id"] == item["source"]["branch_id"], "Destination branch differs")
        require(origin["source"] == item["source"], "Destination source differs")
        if initial or intent:
            initial_api = HumanInitialInput(self.store)
            initial_api._release(c, origin["release_id"], origin["release_sha256"])
            require(intent is not None and intent["source"] == item["source"], "Initial intent missing")
            require(intent["question_digest"] == digest(source_text), "Initial intent question differs")
            if initial:
                first, event = self.store._proposal_state(c, destination, 1)
                turn = first["conversation"]["turns"][0]
                require(initial["intent_sha256"] == digest(intent)
                        and event["hash"] == initial["initial_event_hash"]
                        and digest(turn) == initial["turn_sha256"]
                        and json.loads(turn["content"])["question"] == source_text, "Initial occurrence changed")
        elif follow:
            HumanFollowups(self.store)._release(c, follow["release_id"], follow["release_sha256"])
            HumanInboxV2(self.store)._occurrence(c, item_id, dict(
                followup_release_id=follow["release_id"], followup_release_sha256=follow["release_sha256"]))
        row["destination"] = dict(session_id=destination, route_name=state["conversation"]["route_name"],
                                  purpose=purpose, version=state["version"],
                                  assembly_membership="current" if current else "outside_current_assembly")
        binding = self.runtime._meta(c, (BINDING if initial else FOLLOW_BINDING) + item_id)
        ack = self.runtime._meta(c, (ACK if initial else FOLLOW_ACK) + item_id)
        if binding is None:
            require(ack is None, "Acknowledgement without binding")
            return row
        require(occurrence is not None and binding["occurrence_sha256"] == digest(occurrence)
                and binding["destination_id"] == destination, "Request occurrence differs")
        if follow:
            inbox = HumanInboxV2(self.store)
            release = inbox._release(c, binding["release_id"], binding["release_sha256"])
            inbox._occurrence(c, item_id, release)
        original, _ = self.store._proposal_state(c, destination, binding["destination_version"])
        run, attempt, _ = self.store._request_binding(c, original, binding["execution_id"],
            binding["attempt_id"], binding["request_sha256"], queued=False)
        row["binding"] = {key: binding[key] for key in
            ("request_sha256", "execution_id", "attempt_id", "destination_version")}
        row["delivery_validity"] = "request_bound"
        if ack is not None:
            row["acknowledgement"] = {key: ack[key] for key in
                ("outcome_id", "execution_id", "attempt_id", "provider_status")}
            row["delivery_validity"] = "retained_ack_unverified"
            # Late uncertainty does not erase a historical ACK, nor prove current delivery.
            if not run["needs_reconciliation"]:
                if initial:
                    HumanInitialDelivery(self.store).validate_ack(c, item_id)
                else:
                    self.store._provider_history(c, state)
                    outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (ack["outcome_id"],)).fetchone()
                    require(outcome is not None, "Consumed outcome missing")
                    require(ack == dict(item_id=item_id, outcome_id=outcome["id"],
                        execution_id=run["id"], attempt_id=attempt["id"],
                        provider_status=outcome["status"], status="acknowledged")
                        and outcome["attempt_id"] == attempt["id"]
                        and outcome["status"] in {"completed", "refused"}
                        and outcome["id"] in state["observed_outcomes"], "Consumed acknowledgement differs")
                row["delivery_validity"] = "verified_consumed"
        return row

    def _events(self, c, kind, key, value):
        require(key in {"item_id", "branch_id", "session_id"}, "Closed event selector")
        rows = c.execute("SELECT * FROM events WHERE kind=? AND json_extract(payload,?)=? ORDER BY seq LIMIT ?",
                         (kind, "$." + key, value, MAX_ROWS + 1)).fetchall()
        require(len(rows) <= MAX_ROWS, "Event inventory exceeds bound")
        return [self.store._proposal_event(c, row) for row in rows]

    def snapshot(self, human_session_id, *, expected_head=None):
        if expected_head is not None:
            require_digest(expected_head)
        with self.runtime._read() as c:
            config = self.assembly._validated(c)
            require(human_session_id == config["human_session_id"], "Configured owner required")
            head = self.runtime._head(c)
            if expected_head is not None and head != expected_head:
                raise Conflict("Continuity cursor is stale; refresh whole snapshot")
            messages = OneSeshVisibleReplies(self.assembly)._human_events(c, human_session_id)
            human = HumanSessionStore(self.runtime)._load(c, human_session_id)
            owned = {}
            for key, item in self._rows(c, INBOX, MAX_ITEMS):
                if item["source"]["session_id"] != human_session_id:
                    continue
                require(item["item_id"] == key, "Inbox identity differs")
                message_id = item["source"]["message_id"]
                require(message_id not in owned, "Source has multiple admissions")
                owned[message_id] = item
            require(set(owned) <= {m["message_id"] for m in messages}, "Inbox source absent")
            inputs = [self._input(c, m, owned.get(m["message_id"])) for m in messages]
            arrivals = ResultArrivalStore(self.runtime)
            results = []
            retained = arrivals._load(c, human_session_id)["arrivals"]
            require(len(retained) <= MAX_ARRIVALS, "Result inventory exceeds bound")
            for item in retained:
                outcome, run, branch = arrivals._source(c, item["outcome_id"])
                require(item["branch_id"] == branch and item["execution_id"] == run["id"], "Arrival source differs")
                require(any(e["payload"].get("outcome_id") == item["outcome_id"]
                            and e["payload"]["result"].get("ordinal") == item["ordinal"]
                            and e["payload"]["result"].get("branch_id") == branch
                            for e in self._events(c, "human_session.result_arrived.v1", "session_id", human_session_id)),
                        "Original arrival event required")
                require(type(item["seen"]) is bool, "Exact seen state required")
                seen_events = self._events(c, "human_session.result_seen.v1", "session_id", human_session_id)
                require(item["seen"] == any(e["payload"].get("outcome_id") == item["outcome_id"] for e in seen_events),
                        "Seen state differs from owner event")
                results.append({**{k: item[k] for k in ("outcome_id", "execution_id", "branch_id", "ordinal", "seen")},
                    "observed_status": outcome["status"], "current_execution_status": run["status"],
                    "needs_reconciliation": bool(run["needs_reconciliation"]),
                    "coordinator_accepted": bool(outcome["accepted"]) and run["accepted_result_id"] == outcome["id"],
                    "scientific_agreement": "not_asserted"})
            branches = {m["branch_id"] for m in messages} | {r["branch_id"] for r in results}
            branches.add(human["focus_branch_id"])
            for event in human["attention_events"]:
                branches.update((event["from_branch_id"], event["to_branch_id"]))
            branches.discard(None)
            require(len(branches) <= MAX_ROWS, "Branch inventory exceeds bound")
            investigations = []
            for branch in sorted(branches):
                mode = _state(c, branch)
                mode_events = self._events(c, "investigation.plan_accepted.v1", "branch_id", branch) + self._events(
                    c, "investigation.mode_changed.v1", "branch_id", branch)
                if mode_events:
                    require(max(mode_events, key=lambda e: e["seq"])["payload"]["result"] == mode,
                            "Current mode differs from original owner event")
                else:
                    require(mode == dict(schema_version=1, branch_id=branch, version=0,
                                         mode="Exploration", plan_digest=None), "Unrecorded mode state")
                plan = None
                if mode["plan_digest"] is not None:
                    plan = _get(c, "plan:" + mode["plan_digest"])
                    require(plan is not None and _plan(plan)[1] == mode["plan_digest"], "Accepted plan differs")
                    require(any(e["payload"].get("plan_digest") == mode["plan_digest"]
                                for e in self._events(c, "investigation.plan_accepted.v1", "branch_id", branch)),
                            "Original owner plan acceptance required")
                investigations.append(dict(branch_id=branch, mode=mode["mode"], mode_version=mode["version"],
                    plan_digest=mode["plan_digest"], accepted_plan=plan,
                    plan_availability="none" if plan is None else "verified", decisions="not_instrumented"))
            work = []
            if self.queue is not None:
                require(self.queue._source == self.queue.source_sha256()
                        and self.queue._assembly_sha == self.assembly._configuration_sha256
                        and self.queue._composition == digest(self.assembly._graph.binding()),
                        "Queue source/composition differs")
                for key, _ in self._rows(c, QUEUE, min(MAX_ROWS, self.queue._config["max_items"])):
                    state, intent = self.queue._load(c, key)
                    summary = self.queue._summary(c, state, intent)
                    # Never resolve dependencies or inspect arbitrary operation documents.
                    args = intent["arguments"]
                    dest = args.get("session_id", args.get("destination_id"))
                    branch = None
                    if type(dest) is str and dest in [config["discussion_session_id"], *config["worker_session_ids"]]:
                        actor, _ = self.store._load(c, dest)
                        branch = actor["branch_id"]
                        require(branch in branches, "Owned work branch lacks owner continuity")
                    else:
                        dest = None
                    work.append({**{k: summary[k] for k in ("item_id", "operation", "state", "intent_sha256", "receipt_sha256",
                        "reconciliation_required")}, "branch_id": branch, "destination_id": dest,
                        "association": "verified" if branch is not None else "unavailable"})
            require(self.runtime._head(c) == head, "Read head changed")
            result = dict(schema="onesesh-continuity/2", human_session_id=human_session_id, head=head,
                read_only=True, inputs=inputs, investigations=investigations, work=work, results=results,
                unknowns=["context_inspection", "semantic_decisions", "simultaneous_reasoning"]
                         + (["queue_not_supplied"] if self.queue is None else []))
            require(len(canonical_json(result)) <= MAX_SNAPSHOT_BYTES, "Continuity byte bound exceeded; no truncation")
            return result
