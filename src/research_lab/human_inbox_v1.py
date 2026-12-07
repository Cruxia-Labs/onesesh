"""Durable owner-input obligations. No sending, retries, or inferred delivery."""
from __future__ import annotations

import hashlib
import json

from .contracts import Conflict, canonical_json, require, require_digest
from .human_sessions_v1 import HumanSessionStore, _identifier
from .investigators import InvestigatorStore, ROUTES, _conversation
from .providers import KIMI, ProviderAdapter

PREFIX = "human_inbox_v1:"
MAX_ITEMS = 16_384


class HumanInbox:
    """Trusted coordinator interface; transport authentication belongs to its caller.

    Text is resolved from the owner timeline, never copied into event receipts.
    Binding is not sending; acknowledgement requires verified consumed history.
    """

    def __init__(self, runtime):
        self.runtime = runtime

    def _load(self, connection, item_id):
        item = self.runtime._meta(connection, PREFIX + item_id)
        require(item is not None and item.get("schema_version") == 1, "Unknown inbox item")
        return item

    @staticmethod
    def _save(connection, item):
        connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (PREFIX + item["item_id"], canonical_json(item).decode()))

    def enqueue(self, item_id, session_id, message_id, *, expected_head=None, command_id=None):
        for label, value in (("item_id", item_id), ("session_id", session_id), ("message_id", message_id)):
            _identifier(value, label)
        payload = dict(item_id=item_id, session_id=session_id, message_id=message_id)
        def action(connection):
            session = HumanSessionStore(self.runtime)._load(connection, session_id)
            message = next((m for m in session["messages"] if m["message_id"] == message_id), None)
            require(message is not None, "Unknown source message")
            require(message["branch_id"] is not None, "Unassociated input requires an explicit association before routing")
            source = dict(session_id=session_id, message_id=message_id, branch_id=message["branch_id"],
                          text_sha256=hashlib.sha256(message["text"].encode()).hexdigest(), ordinal=message["ordinal"])
            old = self.runtime._meta(connection, PREFIX + item_id)
            if old is not None:
                if old["source"] != source:
                    raise Conflict("Inbox identity already belongs to another input")
                return dict(item_id=item_id, status=old["status"], duplicate=True)
            rows = connection.execute("SELECT value FROM meta WHERE substr(key,1,?)=?", (len(PREFIX), PREFIX)).fetchall()
            require(len(rows) < MAX_ITEMS, "Inbox storage bound exceeded; no eviction")
            for row in rows:
                previous = json.loads(row[0])["source"]
                if (previous["session_id"], previous["message_id"]) == (session_id, message_id):
                    raise Conflict("Source message already owns an inbox item")
            self._save(connection, dict(schema_version=1, item_id=item_id, source=source, status="pending",
                                        binding=None, acknowledgement=None))
            return dict(item_id=item_id, status="pending", duplicate=False)
        return self.runtime._mutate("human_inbox.enqueued", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def bind_request(self, item_id, destination_id, route_name, request_sha256, *,
                     expected_destination_version, expected_head=None, command_id=None):
        """Bind once at a ready boundary. Exact user text must be in private request.

        This records preparation, not provider acceptance or permission to send.
        Existing InvestigatorStore still validates request construction at dispatch.
        """
        _identifier(item_id, "item_id")
        _identifier(destination_id, "destination_id")
        _identifier(route_name, "route_name")
        require_digest(request_sha256)
        require(type(expected_destination_version) is int and expected_destination_version > 0, "Invalid destination version")
        binding = dict(destination_id=destination_id, route_name=route_name, request_sha256=request_sha256,
                       destination_version=expected_destination_version)
        def action(connection):
            item = self._load(connection, item_id)
            if item["binding"] is not None:
                if item["binding"] != binding:
                    raise Conflict("Inbox request binding is immutable, including uncertain outcomes")
                return dict(item_id=item_id, status=item["status"], duplicate=True, dispatch_authorized=False)
            investigators = InvestigatorStore(self.runtime)
            state, _ = investigators._load(connection, destination_id)
            require(state["version"] == expected_destination_version, "Destination version changed")
            require(state["branch_id"] == item["source"]["branch_id"], "Input belongs to another branch")
            require(state["conversation"]["route_name"] == route_name, "Destination route mismatch")
            require(state["pending_provider"] is None, "Destination has a pending provider obligation")
            require(state["version"] == 1 and state["conversation"]["consumed_responses"] == 0
                    and len(state["conversation"]["turns"]) == 1,
                    "Inbox binding currently supports only the initial investigator question; followup insertion is unqualified")
            for row in connection.execute("SELECT value FROM meta WHERE substr(key,1,?)=?", (len(PREFIX), PREFIX)):
                previous = json.loads(row[0])
                previous_binding = previous.get("binding")
                if previous_binding is not None and previous_binding["destination_id"] == destination_id:
                    raise Conflict("Initial destination question already belongs to another inbox source occurrence")
            _conversation(state["conversation"]).ready_messages()
            investigators._provider_history(connection, state)
            _, blob = investigators._registered(connection, request_sha256, private=True)
            request = json.loads(blob)
            require(type(request) is dict and type(request.get("messages")) is list, "Malformed request messages")
            route = ROUTES[route_name]
            system = request.get("system")
            if route == KIMI and request["messages"] and type(request["messages"][0]) is dict and request["messages"][0].get("role") == "system":
                system = request["messages"][0].get("content")
            exact = ProviderAdapter(route).prepare(_conversation(state["conversation"]).ready_messages(),
                       max_output_tokens=request.get("max_tokens"), tools=request.get("tools"), system=system)
            require(blob == exact.body, "Request is not the exact destination continuation")
            session = HumanSessionStore(self.runtime)._load(connection, item["source"]["session_id"])
            message = next((m for m in session["messages"] if m["message_id"] == item["source"]["message_id"]), None)
            require(message is not None and hashlib.sha256(message["text"].encode()).hexdigest() == item["source"]["text_sha256"],
                    "Source text identity changed")
            included = False
            for turn in request["messages"]:
                if type(turn) is not dict or turn.get("role") != "user":
                    continue
                content = turn.get("content")
                included |= content == message["text"]
                # InvestigatorStore's initial user message uses its explicit
                # question/evidence envelope. This is not a substring match.
                if isinstance(content, str):
                    try:
                        envelope = json.loads(content)
                    except ValueError:
                        envelope = None
                    if type(envelope) is dict and set(envelope) == {"question", "evidence"} and type(envelope["evidence"]) is list:
                        included |= envelope["question"] == message["text"]
                if type(content) is list:
                    included |= any(type(block) is dict and block.get("type") == "text" and block.get("text") == message["text"] for block in content)
            require(included, "Complete source text is not an exact user text part in request")
            item.update(binding=binding, status="request_bound")
            self._save(connection, item)
            return dict(item_id=item_id, status=item["status"], duplicate=False, dispatch_authorized=False)
        return self.runtime._mutate("human_inbox.request_bound", dict(item_id=item_id, **binding), action,
                                    expected_head=expected_head, command_id=command_id)

    def acknowledge(self, item_id, outcome_id, *, expected_head=None, command_id=None):
        """Acknowledge request consumption, not comprehension, agreement or success."""
        _identifier(item_id, "item_id")
        _identifier(outcome_id, "outcome_id")
        def action(connection):
            item = self._load(connection, item_id)
            binding = item["binding"]
            require(binding is not None, "Input has no request binding")
            investigators = InvestigatorStore(self.runtime)
            state, _ = investigators._load(connection, binding["destination_id"])
            require(state["branch_id"] == item["source"]["branch_id"] and state["conversation"]["route_name"] == binding["route_name"],
                    "Destination identity changed")
            require(outcome_id in state["observed_outcomes"], "Outcome has not been consumed by destination")
            investigators._provider_history(connection, state)
            outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
            require(outcome is not None, "Missing consumed outcome")
            require(outcome["status"] in {"completed", "refused"}, "Uncertain outcomes do not acknowledge delivery")
            attempt = self.runtime._row(connection, "attempts", outcome["attempt_id"])
            execution = self.runtime._row(connection, "executions", attempt["execution_id"])
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (execution["spec_id"],)).fetchone()[0])
            require(spec.get("request_sha256") == binding["request_sha256"] and spec.get("session_version") == binding["destination_version"],
                    "Outcome belongs to another request")
            acknowledgement = dict(outcome_id=outcome_id, execution_id=execution["id"], attempt_id=attempt["id"],
                                   provider_status=outcome["status"])
            if item["acknowledgement"] is not None and item["acknowledgement"] != acknowledgement:
                raise Conflict("Input already acknowledged by another outcome")
            item.update(status="acknowledged", acknowledgement=acknowledgement)
            self._save(connection, item)
            return dict(item_id=item_id, status="acknowledged", **acknowledgement)
        return self.runtime._mutate("human_inbox.acknowledged", dict(item_id=item_id, outcome_id=outcome_id), action,
                                    expected_head=expected_head, command_id=command_id)

    def read(self, item_id):
        _identifier(item_id, "item_id")
        with self.runtime._read() as connection:
            return {**self._load(connection, item_id), "head": self.runtime._head(connection), "read_only": True}
