"""Occurrence-bound delivery ledger for remote owner followups, not a sender."""
import hashlib
import json
from pathlib import Path

from .contracts import Conflict, canonical_json, digest, require, require_digest
from .human_followups_v1 import HumanFollowups, OCCURRENCE
from .human_inbox_v1 import HumanInbox
from .human_sessions_v1 import HumanSessionStore, _identifier
from .investigator_remote_tools import InvestigatorRemoteTools
from .providers import KIMI

RELEASE = "human.inbox.release.v2:"
BINDING = "human.inbox.binding.v2:"
ACK = "human.inbox.ack.v2:"


class HumanInboxV2:
    def __init__(self, investigators):
        require(type(investigators) is InvestigatorRemoteTools, "Exact remote consumer required")
        self.store, self.runtime = investigators, investigators.runtime

    @staticmethod
    def source_fingerprints():
        return {**HumanFollowups.source_fingerprints(), "human_inbox_v2.py":
                hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    def install_release(self, release_id, *, source_sha256, followup_release_id,
                        followup_release_sha256, expected_head, command_id):
        _identifier(release_id, "release_id")
        require_digest(expected_head)
        _identifier(command_id, "command_id")
        require(source_sha256 == self.source_fingerprints(), "Exact inbox extension source map required")
        body = dict(schema_version=2, release_id=release_id, source_sha256=source_sha256,
                    followup_release_id=followup_release_id, followup_release_sha256=followup_release_sha256)
        def action(c):
            HumanFollowups(self.store)._release(c, followup_release_id, followup_release_sha256)
            require(body["source_sha256"] == self.source_fingerprints(), "Inbox sources changed")
            old = self.runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Immutable inbox release required")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return self.runtime._mutate("human_inbox_v2.release_installed", body, action,
                                    expected_head=expected_head, command_id=command_id)

    def _release(self, c, release_id, sha):
        require_digest(sha)
        body = self.runtime._meta(c, RELEASE + release_id)
        require(body is not None and digest(body) == sha and body["source_sha256"] == self.source_fingerprints(),
                "Inbox release missing or changed")
        HumanFollowups(self.store)._release(c, body["followup_release_id"], body["followup_release_sha256"])
        return body

    def _occurrence(self, c, item_id, release):
        occurrence = self.runtime._meta(c, OCCURRENCE + item_id)
        require(occurrence is not None, "Followup insertion required; initial typed input unsupported")
        require(occurrence["release_id"] == release["followup_release_id"]
                and occurrence["release_sha256"] == release["followup_release_sha256"], "Occurrence release mismatch")
        item = HumanInbox(self.runtime)._load(c, item_id)
        require(item["source"] == occurrence["source"] and item["binding"] is None,
                "Source changed or already claimed by legacy inbox")
        source = occurrence["source"]
        human = HumanSessionStore(self.runtime)._load(c, source["session_id"])
        message = next((m for m in human["messages"] if m["message_id"] == source["message_id"]), None)
        require(message is not None and message["ordinal"] == source["ordinal"] and message["branch_id"] == source["branch_id"]
                and hashlib.sha256(message["text"].encode()).hexdigest() == source["text_sha256"], "Source identity changed")
        state, _ = self.store._proposal_state(c, occurrence["destination_id"], occurrence["inserted_version"])
        index = occurrence["turn_index"]
        require(type(index) is int and 0 <= index < len(state["conversation"]["turns"]), "Invalid occurrence index")
        turn = state["conversation"]["turns"][index]
        expected = dict(role="user", content=canonical_json(dict(kind="owner_followup_v1", item_id=item_id,
            session_id=source["session_id"], message_id=source["message_id"], text=message["text"])).decode())
        require(turn == expected and digest(turn) == occurrence["turn_sha256"]
                and state["branch_id"] == source["branch_id"], "Inserted occurrence differs from source")
        return occurrence, turn

    def bind_request(self, item_id, execution_id, attempt_id, *, release_id, release_sha256,
                     expected_head, command_id):
        for value in (item_id, execution_id, attempt_id, release_id, command_id):
            _identifier(value, "identity")
        require_digest(expected_head)
        payload = dict(item_id=item_id, execution_id=execution_id, attempt_id=attempt_id,
                       release_id=release_id, release_sha256=release_sha256)
        def action(c):
            release = self._release(c, release_id, release_sha256)
            occurrence, turn = self._occurrence(c, item_id, release)
            destination = occurrence["destination_id"]
            current, _ = self.store._load(c, destination)
            self.store._provider_history(c, current)
            pending = current["pending_provider"]
            require(pending is not None and pending["execution_id"] == execution_id and pending["attempt_id"] == attempt_id
                    and not pending.get("uncertain"), "Exact prepared pending request required before dispatch")
            version = pending["request_session_version"]
            request_state, _ = self.store._proposal_state(c, destination, version)
            require(version >= occurrence["inserted_version"] and request_state["branch_id"] == occurrence["source"]["branch_id"],
                    "Request precedes occurrence or belongs to another branch")
            _, _, prepared = self.store._request_binding(c, request_state, execution_id, attempt_id,
                                                         pending["request_sha256"], queued=True)
            body = json.loads(prepared.body)
            offset = int(prepared.route == KIMI and bool(body["messages"]) and body["messages"][0].get("role") == "system")
            index = occurrence["turn_index"]
            require(index < len(request_state["conversation"]["turns"])
                    and request_state["conversation"]["turns"][index] == turn
                    and body["messages"][index + offset] == turn, "Exact occurrence absent from request position")
            binding = dict(schema_version=2, item_id=item_id, occurrence_sha256=digest(occurrence),
                destination_id=destination, destination_version=version, request_sha256=prepared.sha256,
                execution_id=execution_id, attempt_id=attempt_id, route_name=prepared.route.name,
                release_id=release_id, release_sha256=release_sha256)
            old = self.runtime._meta(c, BINDING + item_id)
            if old is not None and old != binding:
                raise Conflict("Input already bound to another immutable request")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (BINDING + item_id, canonical_json(binding).decode()))
            return dict(item_id=item_id, status="request_bound", binding=binding, dispatch_authorized=False)
        return self.runtime._mutate("human_inbox_v2.request_bound", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def acknowledge(self, item_id, outcome_id, *, expected_head, command_id):
        for value in (item_id, outcome_id, command_id):
            _identifier(value, "identity")
        require_digest(expected_head)
        def action(c):
            binding = self.runtime._meta(c, BINDING + item_id)
            require(binding is not None, "Input has no request binding")
            release = self._release(c, binding["release_id"], binding["release_sha256"])
            occurrence, _ = self._occurrence(c, item_id, release)
            require(digest(occurrence) == binding["occurrence_sha256"], "Bound occurrence changed")
            state, _ = self.store._load(c, binding["destination_id"])
            self.store._provider_history(c, state)
            require(outcome_id in state["observed_outcomes"], "Destination has not consumed outcome")
            outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
            require(outcome is not None, "Consumed outcome missing")
            run = self.runtime._row(c, "executions", binding["execution_id"])
            attempt = self.runtime._row(c, "attempts", binding["attempt_id"])
            require(outcome["attempt_id"] == attempt["id"] and attempt["execution_id"] == run["id"]
                    and outcome["status"] in {"completed", "refused"} and not run["needs_reconciliation"],
                    "Exact known consumed outcome required; ambiguity retains obligation")
            specification = c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
            require(specification is not None, "Bound specification missing")
            spec = json.loads(specification["body"])
            require(spec["session_version"] == binding["destination_version"]
                    and spec["request_sha256"] == binding["request_sha256"], "Outcome request mismatch")
            ack = dict(item_id=item_id, outcome_id=outcome_id, execution_id=run["id"], attempt_id=attempt["id"],
                       provider_status=outcome["status"], status="acknowledged")
            old = self.runtime._meta(c, ACK + item_id)
            require(old is None or old == ack, "Acknowledgement identity is immutable")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (ACK + item_id, canonical_json(ack).decode()))
            return ack
        return self.runtime._mutate("human_inbox_v2.acknowledged", dict(item_id=item_id, outcome_id=outcome_id), action,
                                    expected_head=expected_head, command_id=command_id)

    def read(self, item_id):
        _identifier(item_id, "item_id")
        with self.runtime._read() as c:
            item = HumanInbox(self.runtime)._load(c, item_id)
            binding, acknowledgement = self.runtime._meta(c, BINDING + item_id), self.runtime._meta(c, ACK + item_id)
            return dict(item_id=item_id, source=item["source"], binding=binding, acknowledgement=acknowledgement,
                        status="acknowledged" if acknowledgement else "request_bound" if binding else "pending",
                        head=self.runtime._head(c), read_only=True, current_delivery_validity="not_revalidated")
