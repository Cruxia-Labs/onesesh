"""Exact owner-source admission for the real remote typed initial question.

Preparation is recoverable in explicit stages, never a send. A future dispatch
composition must call validate_request within its writer-local claim validator.
"""
import hashlib
import json
from pathlib import Path
from .contracts import canonical_json, digest, require, require_digest
from .human_sessions_v1 import HumanSessionStore, _identifier
from .human_inbox_v1 import HumanInbox
from .human_followups_v1 import OCCURRENCE as FOLLOWUP
from .investigator_remote_tools import InvestigatorRemoteTools
from .providers import KIMI

RELEASE = "human.initial.release.v1:"
INTENT = "human.initial.intent.v1:"
OWNER = "human.initial.owner.v1:"
OCCURRENCE = "human.initial.occurrence.v1:"
BINDING = "human.initial.binding.v1:"


class HumanInitialInput:
    def __init__(self, store):
        require(type(store) is InvestigatorRemoteTools, "Actual remote consumer required")
        self.store, self.runtime = store, store.runtime

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**InvestigatorRemoteTools.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("human_sessions_v1.py", "human_inbox_v1.py", "human_followups_v1.py", "human_initial_input_v1.py")}}

    def install_release(self, release_id, *, source_sha256, consumer_release_id,
                        consumer_release_sha256, expected_head, command_id):
        _identifier(release_id, "release_id")
        require_digest(expected_head)
        body = dict(release_id=release_id, schema_version=1, source_sha256=source_sha256,
                    consumer_release_id=consumer_release_id, consumer_release_sha256=consumer_release_sha256)
        def action(c):
            require(source_sha256 == self.source_fingerprints(), "Exact initial-input source pins required")
            require(digest(self.store._release(c, consumer_release_id)) == consumer_release_sha256, "Consumer release differs")
            old = self.runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Immutable release required")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return self.runtime._mutate("human_initial.release_installed", body, action, expected_head=expected_head, command_id=command_id)

    def _release(self, c, release_id, release_sha256):
        value = self.runtime._meta(c, RELEASE + release_id)
        require(value is not None and digest(value) == release_sha256 and value["source_sha256"] == self.source_fingerprints(),
                "Initial-input release missing or changed")
        require(digest(self.store._release(c, value["consumer_release_id"])) == value["consumer_release_sha256"], "Consumer release changed")
        return value

    def _source(self, c, item_id):
        item = HumanInbox(self.runtime)._load(c, item_id)
        source = item["source"]
        state = HumanSessionStore(self.runtime)._load(c, source["session_id"])
        message = next((m for m in state["messages"] if m["message_id"] == source["message_id"]), None)
        require(message is not None and message["branch_id"] == source["branch_id"] and message["ordinal"] == source["ordinal"]
                and hashlib.sha256(message["text"].encode()).hexdigest() == source["text_sha256"], "Exact source occurrence changed")
        return item, message["text"]

    def reserve(self, item_id, destination_id, route_name, *, capabilities, evidence=(), allowance=24,
                release_id, release_sha256, expected_head, command_id):
        for value in (item_id, destination_id, release_id, command_id): _identifier(value, "identity")
        require_digest(expected_head)
        payload = dict(item_id=item_id, destination_id=destination_id, route_name=route_name,
                       capabilities=capabilities, evidence=list(evidence), allowance=allowance,
                       release_id=release_id, release_sha256=release_sha256)
        def action(c):
            release = self._release(c, release_id, release_sha256)
            item, text = self._source(c, item_id)
            intent = {**payload, "source": item["source"], "consumer_release_id": release["consumer_release_id"],
                      "question_digest": digest(text), "start_command_id": "initial-start:" + digest(payload)}
            old = self.runtime._meta(c, INTENT + item_id)
            if old is not None:
                require(old == intent, "Source already owns a different initial intent")
                return dict(item_id=item_id, status="reserved", dispatch_authorized=False)
            require(item["status"] == "pending" and item["binding"] is None
                    and self.runtime._meta(c, FOLLOWUP + item_id) is None, "Source already admitted elsewhere")
            require(self.runtime._meta(c, OWNER + destination_id) is None, "Destination already owns an initial source")
            self.store._validate_scope(c, destination_id, item["source"]["branch_id"], release["consumer_release_id"], capabilities)
            require(set(evidence) <= set(capabilities["evidence_ids"]), "Initial evidence exceeds scope")
            self.store._evidence(c, list(evidence))
            from .investigators import SESSION_PREFIX, ROUTES
            require(self.runtime._meta(c, SESSION_PREFIX + destination_id) is None and route_name in ROUTES,
                    "Fresh destination and exact supported route required")
            require(type(allowance) is int and 1 <= allowance <= 1024 and bool(text.strip())
                    and len(text.encode()) <= 32768, "Bounded initial question required")
            c.execute("INSERT INTO meta VALUES(?,?)", (INTENT + item_id, canonical_json(intent).decode()))
            c.execute("INSERT INTO meta VALUES(?,?)", (OWNER + destination_id, canonical_json(item_id).decode()))
            item["status"] = "initial_reserved"
            HumanInbox._save(c, item)
            return dict(item_id=item_id, status="reserved", dispatch_authorized=False)
        return self.runtime._mutate("human_initial.reserved", payload, action, expected_head=expected_head, command_id=command_id)

    def start(self, item_id):
        """Explicit resumable construction; does not prepare or dispatch a call."""
        with self.runtime._read() as c:
            intent = self.runtime._meta(c, INTENT + item_id)
            require(intent is not None, "Reserved initial source required")
            self._release(c, intent["release_id"], intent["release_sha256"])
            item, text = self._source(c, item_id)
            require(item["source"] == intent["source"] and digest(text) == intent["question_digest"], "Reserved source changed")
        self.store.start(intent["destination_id"], intent["route_name"], text,
            release_id=intent["consumer_release_id"], capabilities=intent["capabilities"], branch_id=intent["source"]["branch_id"],
            evidence=intent["evidence"], allowance=intent["allowance"], command_id=intent["start_command_id"])
        def action(c):
            self._release(c, intent["release_id"], intent["release_sha256"])
            item, current_text = self._source(c, item_id)
            require(item["source"] == intent["source"] and current_text == text, "Source changed before initial publication")
            state, event = self.store._proposal_state(c, intent["destination_id"], 1)
            require(event["kind"] == "investigator.v2.started" and state["parent_session_id"] is None,
                    "Exact initial typed state required")
            turn = state["conversation"]["turns"][0]
            envelope = json.loads(turn["content"])
            require(state["branch_id"] == intent["source"]["branch_id"] and state["release_id"] == intent["consumer_release_id"]
                    and state["conversation"]["route_name"] == intent["route_name"] and len(state["conversation"]["turns"]) == 1
                    and set(envelope) == {"question", "evidence", "tool_interface", "capabilities", "branch_id", "limitations"}
                    and envelope["question"] == text and envelope["capabilities"] == intent["capabilities"]
                    and envelope["evidence"] == self.store._visible(c, self.store._scope(c, state), intent["evidence"]),
                    "Initial question envelope is not the exact reserved source and scope")
            occurrence = dict(schema_version=1, item_id=item_id, intent_sha256=digest(intent), destination_id=intent["destination_id"],
                source=intent["source"], initial_version=1, turn_index=0, turn_sha256=digest(turn), initial_event_hash=event["hash"],
                release_id=intent["release_id"], release_sha256=intent["release_sha256"])
            old = self.runtime._meta(c, OCCURRENCE + item_id)
            require(old is None or old == occurrence, "Initial occurrence immutable")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (OCCURRENCE + item_id, canonical_json(occurrence).decode()))
            item["status"] = "initial_inserted"
            HumanInbox._save(c, item)
            return dict(item_id=item_id, destination_id=intent["destination_id"], initial_version=1, dispatch_authorized=False)
        return self.runtime._mutate("human_initial.published", dict(item_id=item_id, intent_sha256=digest(intent)), action,
                                    expected_head=None, command_id="initial-publish:" + digest(intent))

    def validate_request(self, c, item_id, execution_id, attempt_id):
        """Writer-compatible validation; future dispatch must invoke atomically."""
        occurrence = self.runtime._meta(c, OCCURRENCE + item_id)
        require(occurrence is not None, "Initial occurrence missing")
        self._release(c, occurrence["release_id"], occurrence["release_sha256"])
        item, text = self._source(c, item_id)
        require(item["source"] == occurrence["source"], "Initial source differs")
        state, _ = self.store._load(c, occurrence["destination_id"])
        self.store._provider_history(c, state)
        pending = state["pending_provider"]
        require(pending is not None and pending["execution_id"] == execution_id and pending["attempt_id"] == attempt_id
                and pending["request_session_version"] == 1 and not pending.get("uncertain"), "Exact first prepared request required")
        initial, event = self.store._proposal_state(c, occurrence["destination_id"], 1)
        require(event["hash"] == occurrence["initial_event_hash"] and initial["branch_id"] == occurrence["source"]["branch_id"],
                "Initial state identity changed")
        turn = initial["conversation"]["turns"][0]
        require(digest(turn) == occurrence["turn_sha256"] and json.loads(turn["content"])["question"] == text,
                "Initial full question differs")
        _, _, request = self.store._request_binding(c, initial, execution_id, attempt_id, pending["request_sha256"], queued=True)
        body = json.loads(request.body)
        offset = int(request.route == KIMI and body["messages"][0].get("role") == "system")
        require(body["messages"][offset] == turn, "Initial request does not contain exact typed question")
        return dict(schema_version=1, item_id=item_id, occurrence_sha256=digest(occurrence), execution_id=execution_id,
                    attempt_id=attempt_id, destination_id=occurrence["destination_id"], destination_version=1,
                    request_sha256=request.sha256, route_name=request.route.name)

    def bind_request(self, item_id, execution_id, attempt_id, *, expected_head, command_id):
        def action(c):
            binding = self.validate_request(c, item_id, execution_id, attempt_id)
            old = self.runtime._meta(c, BINDING + item_id)
            require(old is None or old == binding, "Initial request binding is immutable")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (BINDING + item_id, canonical_json(binding).decode()))
            return dict(binding=binding, dispatch_authorized=False)
        return self.runtime._mutate("human_initial.request_bound", dict(item_id=item_id, execution_id=execution_id, attempt_id=attempt_id),
                                    action, expected_head=expected_head, command_id=command_id)
