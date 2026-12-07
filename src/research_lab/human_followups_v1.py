"""Source-occurrence-bound owner turns for the actual remote investigator store.

No dispatch, acknowledgement, recovery migration or release qualification occurs
implicitly. This is a trusted coordinator extension, not an HTTP authorization.
"""
from dataclasses import replace, asdict
import hashlib
from pathlib import Path

from .contracts import Conflict, canonical_json, digest, require, require_digest
from .human_inbox_v1 import HumanInbox
from .human_sessions_v1 import HumanSessionStore, _identifier
from .investigator_remote_tools import InvestigatorRemoteTools
from .investigators import _conversation, _plain

RELEASE = "human.followup.release.v1:"
OCCURRENCE = "human.followup.occurrence.v1:"


class HumanFollowups:
    def __init__(self, investigators):
        require(type(investigators) is InvestigatorRemoteTools,
                "Exact remote investigator consumer required; legacy/recovery migration unsupported")
        self.store = investigators
        self.runtime = investigators.runtime

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**InvestigatorRemoteTools.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("human_sessions_v1.py", "human_inbox_v1.py", "human_followups_v1.py")}}

    def install_release(self, release_id, *, source_sha256, consumer_release_id,
                        consumer_release_sha256, expected_head, command_id):
        _identifier(release_id, "release_id")
        require_digest(expected_head)
        _identifier(command_id, "command_id")
        require_digest(consumer_release_sha256)
        require(source_sha256 == self.source_fingerprints(), "Exact extension source pins required")
        body = dict(schema_version=1, release_id=release_id, source_sha256=_plain(source_sha256),
                    consumer_release_id=consumer_release_id, consumer_release_sha256=consumer_release_sha256)
        def action(connection):
            require(digest(self.store._release(connection, consumer_release_id)) == consumer_release_sha256,
                    "Consumer release pin mismatch")
            require(body["source_sha256"] == self.source_fingerprints(), "Extension source changed")
            old = self.runtime._meta(connection, RELEASE + release_id)
            require(old is None or old == body, "Extension release identity is immutable")
            connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return self.runtime._mutate("human_followup.release_installed", body, action,
                                    expected_head=expected_head, command_id=command_id)

    def _release(self, connection, release_id, release_sha256):
        require_digest(release_sha256)
        body = self.runtime._meta(connection, RELEASE + release_id)
        require(body is not None and digest(body) == release_sha256
                and body["source_sha256"] == self.source_fingerprints(), "Extension release missing or changed")
        require(digest(self.store._release(connection, body["consumer_release_id"])) == body["consumer_release_sha256"],
                "Pinned consumer release changed")
        return body

    def append(self, item_id, destination_id, *, expected_destination_version, release_id,
               release_sha256, expected_head, command_id):
        for label, value in (("item_id", item_id), ("destination_id", destination_id),
                             ("release_id", release_id), ("command_id", command_id)):
            _identifier(value, label)
        require_digest(expected_head)
        require(type(expected_destination_version) is int and expected_destination_version > 0, "Exact destination version required")
        payload = dict(item_id=item_id, destination_id=destination_id,
                       expected_destination_version=expected_destination_version,
                       release_id=release_id, release_sha256=release_sha256)
        kind = "human_followup.inserted"
        if previous := self.store._replay(kind, payload, command_id):
            return previous

        def checked(connection):
            release = self._release(connection, release_id, release_sha256)
            item = HumanInbox(self.runtime)._load(connection, item_id)
            require(item["status"] == "pending" and item["binding"] is None,
                    "Only unbound pending source occurrences may be inserted")
            require(self.runtime._meta(connection, OCCURRENCE + item_id) is None, "Source occurrence already inserted")
            source = item["source"]
            human = HumanSessionStore(self.runtime)._load(connection, source["session_id"])
            message = next((m for m in human["messages"] if m["message_id"] == source["message_id"]), None)
            require(message is not None and message["ordinal"] == source["ordinal"]
                    and message["branch_id"] == source["branch_id"]
                    and hashlib.sha256(message["text"].encode()).hexdigest() == source["text_sha256"],
                    "Source occurrence changed")
            state, _ = self.store._load(connection, destination_id)
            if state["version"] != expected_destination_version:
                raise Conflict("Destination version changed")
            require(state["branch_id"] == source["branch_id"] and state["release_id"] == release["consumer_release_id"],
                    "Destination branch or consumer release mismatch")
            require(state["pending_provider"] is None, "Pending provider obligation must be reconciled first")
            self.store._provider_history(connection, state)
            _conversation(state["conversation"]).ready_messages()
            return state, source, message["text"]

        with self.runtime._read() as connection:
            before, source, text = checked(connection)
        turn = dict(role="user", content=canonical_json(dict(kind="owner_followup_v1", item_id=item_id,
                    session_id=source["session_id"], message_id=source["message_id"], text=text)).decode())
        state = _plain(before)
        conversation = _conversation(state["conversation"])
        state["conversation"] = asdict(replace(conversation, turns=(*conversation.turns, turn)))
        occurrence = dict(schema_version=1, item_id=item_id, source=source, destination_id=destination_id,
                          inserted_version=expected_destination_version + 1, turn_index=len(conversation.turns),
                          turn_sha256=digest(turn), release_id=release_id, release_sha256=release_sha256)
        def validate(connection):
            require(checked(connection) == (before, source, text), "Input or destination changed before publication")
            connection.execute("INSERT INTO meta VALUES(?,?)", (OCCURRENCE + item_id, canonical_json(occurrence).decode()))
        # Keep the EXACT ordinary result shape for retained proposal verification.
        return self.store._commit(kind, payload, state, expected_destination_version,
                                  expected_head=expected_head, command_id=command_id, validate=validate)

    def read_occurrence(self, item_id):
        _identifier(item_id, "item_id")
        with self.runtime._read() as connection:
            value = self.runtime._meta(connection, OCCURRENCE + item_id)
            require(value is not None, "Unknown inserted occurrence")
            return {**value, "head": self.runtime._head(connection), "read_only": True}
