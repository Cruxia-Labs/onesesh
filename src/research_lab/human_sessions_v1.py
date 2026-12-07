"""Owner-authored, coordinator-owned timelines; no provider or execution effects."""
from __future__ import annotations

import hashlib
import re

from .contracts import Conflict, ContractError, canonical_json

PREFIX = "human_session_v1:"
MAX_TEXT_BYTES = 65_536
MAX_SESSION_BYTES = 1_048_576
MAX_TIMELINE_EVENTS = 4096
MAX_SESSIONS = 256


def _identifier(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
        raise ContractError(f"{label} must be a 1–128 character ASCII identifier")
    return value


def _version(value):
    if type(value) is not int or value < 0:
        raise ContractError("expected_version must be a nonnegative integer")


class HumanSessionStore:
    """Trusted owner-command API, not an authentication or provider-delivery API.

    Transcripts stay in namespaced coordinator meta, not event/command receipts or
    registered evidence artifacts. Generic event readers see identities/hashes.
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def _load(self, connection, session_id):
        state = self.runtime._meta(connection, PREFIX + session_id)
        if state is None:
            raise ContractError("Unknown human session")
        if state.get("schema_version") != 1:
            raise ContractError("Unsupported human session version")
        return state

    @staticmethod
    def _save(connection, state):
        encoded = canonical_json(state)
        if len(encoded) > MAX_SESSION_BYTES:
            raise ContractError("Human session storage bound exceeded; no truncation performed")
        connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (PREFIX + state["session_id"], encoded.decode()))

    @staticmethod
    def _receipt(state, **extra):
        return {"session_id": state["session_id"], "version": state["version"], **extra}

    def start(self, session_id, *, expected_head=None, command_id=None):
        _identifier(session_id, "session_id")
        def action(connection):
            if self.runtime._meta(connection, PREFIX + session_id) is not None:
                raise Conflict("Human session already exists")
            count = connection.execute("SELECT COUNT(*) FROM meta WHERE substr(key,1,?)=?", (len(PREFIX), PREFIX)).fetchone()[0]
            if count >= MAX_SESSIONS:
                raise ContractError("Human session count bound exceeded")
            state = {"schema_version": 1, "session_id": session_id, "version": 0,
                     "focus_branch_id": None, "messages": [], "attention_events": []}
            self._save(connection, state)
            return self._receipt(state)
        return self.runtime._mutate("human_session.started", {"session_id": session_id}, action,
                                    expected_head=expected_head, command_id=command_id)

    def append_message(self, session_id, message_id, text, *, expected_version,
                       expected_head=None, command_id=None):
        _identifier(session_id, "session_id")
        _identifier(message_id, "message_id")
        _version(expected_version)
        if not isinstance(text, str) or not text.strip():
            raise ContractError("Message text must be nonempty")
        try:
            encoded = text.encode("utf-8")
        except UnicodeError as exc:
            raise ContractError("Message text must be valid UTF-8") from exc
        if len(encoded) > MAX_TEXT_BYTES:
            raise ContractError("Message text bound exceeded; no truncation performed")
        payload = {"session_id": session_id, "message_id": message_id,
                   "text_sha256": hashlib.sha256(encoded).hexdigest(), "text_bytes": len(encoded),
                   "expected_version": expected_version}
        def action(connection):
            state = self._load(connection, session_id)
            if state["version"] != expected_version:
                raise Conflict("Expected human session version is stale")
            for message in state["messages"]:
                if message["message_id"] == message_id:
                    if message["text"] != text:
                        raise Conflict("Message ID already has different content")
                    return self._receipt(state, message_id=message_id, duplicate=True)
            if state["version"] >= MAX_TIMELINE_EVENTS:
                raise ContractError("Human timeline event bound exceeded")
            state["version"] += 1
            state["messages"].append({"message_id": message_id, "text": text,
                                      "branch_id": state["focus_branch_id"], "ordinal": state["version"]})
            self._save(connection, state)
            return self._receipt(state, message_id=message_id, duplicate=False)
        return self.runtime._mutate("human_session.message_appended", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def set_focus(self, session_id, branch_id_or_none, *, expected_version,
                  expected_head=None, command_id=None):
        _identifier(session_id, "session_id")
        _version(expected_version)
        if branch_id_or_none is not None:
            _identifier(branch_id_or_none, "branch_id")
        payload = {"session_id": session_id, "branch_id": branch_id_or_none, "expected_version": expected_version}
        def action(connection):
            state = self._load(connection, session_id)
            if state["version"] != expected_version:
                raise Conflict("Expected human session version is stale")
            if branch_id_or_none is not None and not connection.execute("SELECT 1 FROM branches WHERE id=?", (branch_id_or_none,)).fetchone():
                raise ContractError("Unknown branch")
            if state["focus_branch_id"] == branch_id_or_none:
                return self._receipt(state, focus_branch_id=branch_id_or_none, unchanged=True)
            if state["version"] >= MAX_TIMELINE_EVENTS:
                raise ContractError("Human timeline event bound exceeded")
            state["version"] += 1
            state["attention_events"].append({"ordinal": state["version"], "from_branch_id": state["focus_branch_id"],
                                              "to_branch_id": branch_id_or_none,
                                              "after_message_id": state["messages"][-1]["message_id"] if state["messages"] else None})
            state["focus_branch_id"] = branch_id_or_none
            self._save(connection, state)
            return self._receipt(state, focus_branch_id=branch_id_or_none, unchanged=False)
        return self.runtime._mutate("human_session.focus_changed", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def read(self, session_id):
        _identifier(session_id, "session_id")
        with self.runtime._read() as connection:
            return {**self._load(connection, session_id), "head": self.runtime._head(connection), "read_only": True}
