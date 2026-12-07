"""Owner-scoped normalized conversation query; reads never send or recover."""
import hashlib
import json

from research_lab.contracts import digest, require, require_digest
from research_lab.onesesh_assembly_v1 import OneSeshAssembly, DISPATCH
from research_lab.onesesh_composition_v2 import DISPATCH as COMPOSITION_DISPATCH
from research_lab.human_initial_input_v1 import BINDING
from research_lab.provider_execution import EXECUTION_PREFIX
from research_lab.human_sessions_v1 import HumanSessionStore, MAX_TIMELINE_EVENTS, MAX_TEXT_BYTES as MAX_HUMAN_TEXT_BYTES

MAX_ACTORS = 16
MAX_HISTORY = 256
SNAPSHOT_TEXT_BYTES = 65536
MAX_TEXT_BYTES = 16 * 1024 * 1024
MAX_HUMAN_RECORDS = 8192


class OneSeshVisibleReplies:
    """Reads only normalized text from genuinely assembly-dispatched outcomes.

    All history is revalidated on each query. Missing/corrupt provenance fails
    closed; valid direct-provider history is counted but never displayed. This
    component cannot receive, recover, send, mark seen or alter focus.
    """
    def __init__(self, assembly):
        require(type(assembly) is OneSeshAssembly, "Exact installed assembly required")
        self.assembly = assembly
        self.runtime = assembly._graph.runtime
        self.store = assembly._graph.investigators

    def _provenance(self, c, config, state, execution_id):
        role = self.runtime._meta(c, DISPATCH + execution_id)
        if role is None:
            return None
        binding = self.runtime._meta(c, EXECUTION_PREFIX + execution_id)
        require(type(binding) is dict and binding["session_id"] == state["session_id"], "Owned provider binding required")
        require(role == dict(configuration_sha256=self.assembly._configuration_sha256,
            purpose=self.assembly._purpose(state["session_id"]), session_id=state["session_id"],
            execution_id=execution_id, attempt_id=binding["attempt_id"]), "Assembly dispatch proof changed")
        release = self.assembly._conversation._validated(c)
        item = self.assembly._conversation._owner(c, state["session_id"], release)
        initial = self.runtime._meta(c, BINDING + item)
        require(initial is not None, "Initial owned request binding missing")
        provenance = dict(schema_version=2, execution_id=execution_id, attempt_id=binding["attempt_id"],
            request_sha256=binding["request_sha256"], initial_item_id=item, initial_binding_sha256=digest(initial),
            composition_release_id=release["release_id"], composition_release_sha256=digest(release),
            graph_binding_sha256=release["graph_binding_sha256"], provider_release_id=release["provider_release_id"],
            provider_release_sha256=release["provider_release_sha256"], initial_release_id=release["initial_release_id"],
            initial_release_sha256=release["initial_release_sha256"])
        require(self.runtime._meta(c, COMPOSITION_DISPATCH + execution_id) == provenance, "Composition dispatch proof changed")
        # Validate the actual immutable pre-request conversation, not today's state.
        original, _ = self.store._proposal_state(c, state["session_id"], binding["request_session_version"])
        run, attempt, prepared = self.store._request_binding(c, original, execution_id,
            binding["attempt_id"], binding["request_sha256"], queued=False)
        claims = c.execute("SELECT * FROM events WHERE kind='attempt.claimed' AND json_extract(payload,'$.execution_id')=? LIMIT 2",
                           (execution_id,)).fetchall()
        require(len(claims) == 1, "One original claim event required")
        event = self.store._proposal_event(c, claims[0])
        require(event["payload"]["result"]["attempt_id"] == attempt["id"], "Claim event attempt differs")
        return binding, run, attempt, prepared, event

    def _human_events(self, c, human_session_id):
        """Verify metadata chronology; never replay commands or duplicate text."""
        state = HumanSessionStore(self.runtime)._load(c, human_session_id)
        require(state["session_id"] == human_session_id and type(state["version"]) is int
                and 0 <= state["version"] <= MAX_TIMELINE_EVENTS
                and type(state["messages"]) is list and len(state["messages"]) <= MAX_TIMELINE_EVENTS,
                "Bounded original human state required")
        messages = {}
        for message in state["messages"]:
            require(type(message) is dict and set(message) == {"message_id", "text", "branch_id", "ordinal"}
                    and type(message["message_id"]) is str and message["message_id"] not in messages
                    and type(message["text"]) is str and message["text"].strip()
                    and type(message["ordinal"]) is int, "Exact unique human message required")
            raw = message["text"].encode("utf-8")
            require(len(raw) <= MAX_HUMAN_TEXT_BYTES, "Human message exceeds original bound")
            messages[message["message_id"]] = (message, hashlib.sha256(raw).hexdigest(), len(raw))
        rows = c.execute("SELECT * FROM events WHERE kind IN ('human_session.started','human_session.message_appended','human_session.focus_changed') "
                         "AND json_extract(payload,'$.session_id')=? ORDER BY seq LIMIT ?",
                         (human_session_id, MAX_HUMAN_RECORDS + 1)).fetchall()
        require(0 < len(rows) <= MAX_HUMAN_RECORDS, "Human event inventory missing or exceeds bound")
        version, focus, created, attention = 0, None, {}, []
        for index, row in enumerate(rows):
            event = self.store._proposal_event(c, row)
            payload, kind = event["payload"], event["kind"]
            result = payload["result"]
            require(type(result) is dict and type(result.get("version")) is int
                    and result["session_id"] == payload["session_id"] == human_session_id,
                    "Human event owner differs")
            if index == 0:
                require(kind == "human_session.started" and payload == dict(session_id=human_session_id,
                        result=dict(session_id=human_session_id, version=0)), "Original human start required")
                continue
            require(kind != "human_session.started" and type(payload["expected_version"]) is int
                    and payload["expected_version"] == version, "Human event version continuity differs")
            if kind == "human_session.message_appended":
                require(set(payload) == {"session_id", "message_id", "text_sha256", "text_bytes", "expected_version", "result"}
                        and payload["message_id"] in messages, "Human message creation missing current body")
                message, sha, size = messages[payload["message_id"]]
                require(payload["text_sha256"] == sha and type(payload["text_bytes"]) is int and payload["text_bytes"] == size,
                        "Human message bytes differ from original event")
                duplicate = message["message_id"] in created
                if not duplicate:
                    version += 1
                    require(message["ordinal"] == version and message["branch_id"] == focus,
                            "Human message ordinal or original focus differs")
                    created[message["message_id"]] = dict(message_id=message["message_id"], ordinal=version,
                        branch_id=focus, event_seq=event["seq"], event_hash=event["hash"], text_sha256=sha, text_bytes=size)
                require(type(result.get("duplicate")) is bool and result == dict(session_id=human_session_id, version=version,
                        message_id=message["message_id"], duplicate=duplicate), "Creation/duplicate receipt differs")
            else:
                require(kind == "human_session.focus_changed" and set(payload) == {"session_id", "branch_id", "expected_version", "result"},
                        "Exact human focus event required")
                new = payload["branch_id"]
                if new is not None:
                    require(type(new) is str, "Human focus identity invalid")
                    self.runtime._row(c, "branches", new)
                unchanged = new == focus
                if not unchanged:
                    version += 1
                    attention.append(dict(ordinal=version, from_branch_id=focus, to_branch_id=new,
                        after_message_id=next(reversed(created)) if created else None))
                    focus = new
                require(type(result.get("unchanged")) is bool and result == dict(session_id=human_session_id, version=version,
                        focus_branch_id=new, unchanged=unchanged), "Human focus receipt differs")
        require(version == state["version"] and focus == state["focus_branch_id"]
                and attention == state["attention_events"] and list(created) == [m["message_id"] for m in state["messages"]],
                "Current human timeline differs from original event chronology")
        return list(created.values())

    def _read(self, human_session_id, *, complete_outcome=None):
        with self.runtime._read() as c:
            config = self.assembly._validated(c)
            require(human_session_id == config["human_session_id"], "Configured human owner required")
            human_events = self._human_events(c, human_session_id)
            actors = [config["discussion_session_id"], *config["worker_session_ids"]]
            require(len(actors) <= MAX_ACTORS, "Visible actor inventory exceeds bound")
            entries, pending, excluded = [], [], 0
            for actor in actors:
                state, _ = self.store._load(c, actor)
                require(len(state["observed_outcomes"]) <= MAX_HISTORY, "Visible history exceeds bound")
                self.store._provider_history(c, state)
                rows = c.execute("SELECT * FROM events WHERE kind='investigator.response_received' AND json_extract(payload,'$.session_id')=? ORDER BY seq LIMIT ?",
                                 (actor, MAX_HISTORY + 1)).fetchall()
                require(len(rows) <= MAX_HISTORY, "Response event inventory exceeds bound")
                observed = set()
                for row in rows:
                    event = self.store._proposal_event(c, row)
                    payload = event["payload"]
                    outcome_id = payload["outcome_id"]
                    require(outcome_id in state["observed_outcomes"] and outcome_id not in observed, "Response observation changed")
                    observed.add(outcome_id)
                    proof = self._provenance(c, config, state, payload["execution_id"])
                    if proof is None:
                        excluded += 1
                        continue
                    binding, run, attempt, prepared, claim = proof
                    require(payload["attempt_id"] == attempt["id"] and event["seq"] > claim["seq"], "Response/claim ordering differs")
                    received, retained_event = self.store._proposal_state(c, actor, payload["expected_version"] + 1)
                    require(retained_event["hash"] == event["hash"] and outcome_id in received["observed_outcomes"], "Received state does not join event")
                    outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
                    require(outcome is not None and outcome["attempt_id"] == attempt["id"], "Response outcome attempt differs")
                    text, normalized_status, response_sha256 = None, "uncertain", None
                    # An uncertain observation never becomes text or an invented reply.
                    if outcome["status"] != "uncertain":
                        reply = self.store._receipt_reply(c, run, attempt, outcome, prepared, payload["response_artifact_sha256"])
                        require(reply is not None, "Known normalized response required")
                        # The private transport envelope and its raw provider body
                        # have distinct hashes. Only the verified safe receipt
                        # supplies the latter; uncertain metadata asserts no proof.
                        response_sha256 = json.loads(outcome["receipt"])["response_sha256"]
                        require_digest(response_sha256)
                        text = reply.text
                        normalized_status = reply.outcome
                        require(type(text) is str and len(text.encode("utf-8")) <= MAX_TEXT_BYTES, "Normalized text exceeds bound")
                    entries.append(dict(event_seq=event["seq"], event_hash=event["hash"], human_session_id=human_session_id,
                        investigator_id=actor, branch_id=state["branch_id"], purpose=self.assembly._purpose(actor),
                        route=state["conversation"]["route_name"], execution_id=run["id"], attempt_id=attempt["id"], outcome_id=outcome_id,
                        request_sha256=prepared.sha256, response_sha256=response_sha256,
                        response_artifact_sha256=payload["response_artifact_sha256"],
                        observed_status=outcome["status"], normalized_status=normalized_status, current_execution_status=run["status"],
                        needs_reconciliation=bool(run["needs_reconciliation"]), text=text))
                require(observed == set(state["observed_outcomes"]), "Consumed history lacks exact response events")
                current = state["pending_provider"]
                if current is not None:
                    proof = self._provenance(c, config, state, current["execution_id"])
                    if proof is not None:
                        binding, run, attempt, _, claim = proof
                        pending.append(dict(investigator_id=actor, branch_id=state["branch_id"], execution_id=run["id"],
                            attempt_id=attempt["id"], request_sha256=binding["request_sha256"], claim_event_seq=claim["seq"],
                            status=run["status"], needs_reconciliation=bool(run["needs_reconciliation"]), text_available=False))
            entries.sort(key=lambda item: item["event_seq"])
            require(len(entries) <= MAX_HISTORY, "Combined visible history exceeds bound")
            if complete_outcome is not None:
                selected = [item for item in entries if item["outcome_id"] == complete_outcome]
                require(len(selected) == 1 and selected[0]["text"] is not None, "No verified owned normalized text for outcome")
                item = selected[0]
                return {"schema_version": 1, "head": self.runtime._head(c), "read_only": True,
                    "complete_normalized_text": True, **item, **self._text_metadata(item)}
            remaining = SNAPSHOT_TEXT_BYTES
            for item in entries:
                text = item.pop("text")
                item.update(self._text_metadata({**item, "text": text}))
                size = item["text_size_bytes"]
                if text is not None and size <= remaining:
                    item.update(text=text, text_omission=None); remaining -= size
                else:
                    item.update(text=None, text_omission="unverified_or_uncertain" if text is None else "snapshot_text_budget",
                        complete_text_outcome_id=None if text is None else item["outcome_id"])
            return dict(schema_version=1, human_session_id=human_session_id, head=self.runtime._head(c), read_only=True,
                replies=entries, pending=pending, human_message_events=human_events, excluded_nonassembly_observations=excluded,
                complete_delivery_asserted=False, scientific_agreement="not_asserted")

    @staticmethod
    def _text_metadata(item):
        text = item["text"]
        return dict(outcome_id=item["outcome_id"], text_size_bytes=None if text is None else len(text.encode("utf-8")),
                    text_sha256=None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest())

    def snapshot(self, human_session_id):
        return self._read(human_session_id)

    def text(self, human_session_id, outcome_id):
        require(type(outcome_id) is str and 0 < len(outcome_id) <= 120, "Bounded outcome identity required")
        return self._read(human_session_id, complete_outcome=outcome_id)

