"""Pure, versioned investigator continuation reducer.

This is not an executor. Persist its output atomically as a coordinator-owned
private artifact before authorizing another model call. Complete tool deliveries
and evidence exposure survive restart; no conversation-offset repair scripts.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
from typing import Any, Mapping
from .contracts import canonical_json, require
from .providers import ProviderReply, Route, FABLE, KIMI


def clone(value: Any) -> Any:
    import json
    return json.loads(canonical_json(value))


@dataclass(frozen=True)
class Conversation:
    investigator_id: str
    route_name: str
    turns: tuple[dict[str, Any], ...]
    pending: tuple[dict[str, Any], ...] = ()
    consumed_responses: int = 0
    allowance: int = 24
    exposed_evidence: tuple[str, ...] = ()
    outcome: str = "ready"
    schema_version: int = 1

    @classmethod
    def start(cls, investigator_id: str, route: Route, question: str,
              evidence: tuple[str, ...], allowance: int = 24) -> Conversation:
        require(bool(investigator_id) and bool(question.strip()), "Investigator and question required")
        require(type(allowance) is int and allowance > 0, "Invalid response allowance")
        require(route in (FABLE, KIMI), "Unsupported route")
        return cls(investigator_id, route.name, ({"role": "user", "content": question},),
                   allowance=allowance, exposed_evidence=tuple(sorted(set(evidence))))

    def ready_messages(self) -> list[dict[str, Any]]:
        require(self.outcome == "ready" and not self.pending, "Investigator needs result/recovery, not another send")
        require(self.consumed_responses < self.allowance, "Response allowance exhausted")
        return clone(self.turns)

    def receive(self, reply: ProviderReply, route: Route) -> Conversation:
        self.ready_messages()
        require(route.name == self.route_name and reply.requested_model == route.model,
                "Continuation belongs to another provider route")
        require(reply.returned_model == route.model, "Response model not verified")
        require(reply.outcome in {"completed", "refused", "incomplete"},
                "Uncertain external result requires reconciliation before continuation")
        require(bool(reply.private_continuation), "Retained provider continuation missing")
        pending = tuple(clone(reply.tool_calls)) if reply.outcome == "completed" else ()
        outcome = "awaiting_tools" if pending else ("ready" if reply.outcome == "completed" else reply.outcome)
        return replace(self, turns=(*self.turns, clone(reply.private_continuation)), pending=pending,
                       consumed_responses=self.consumed_responses + 1, outcome=outcome)

    def deliver(self, results: Mapping[str, dict[str, Any]]) -> Conversation:
        require(self.outcome == "awaiting_tools", "No owned pending tools")
        require(set(results) == {c["id"] for c in self.pending}, "Deliver every owned result exactly once")
        messages: list[dict[str, Any]] = []
        blocks: list[dict[str, Any]] = []
        exposure = set(self.exposed_evidence)
        for call in self.pending:
            result = clone(results[call["id"]])
            require(result.get("status") in {"completed", "failed", "refused", "uncertain", "pending"},
                    "Truthful explicit result status required")
            require("content" in result, "Full permitted result content required, not only a pointer")
            # Result scope is checked by the coordinator before entering reducer.
            exposure.update(result.get("exposed_evidence", []))
            content = canonical_json(result).decode("utf-8")
            if self.route_name == FABLE.name:
                blocks.append({"type": "tool_result", "tool_use_id": call["id"], "content": content,
                               "is_error": result["status"] in {"failed", "refused"}})
            else:
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": content})
        if blocks:
            messages.append({"role": "user", "content": blocks})
        return replace(self, turns=(*self.turns, *messages), pending=(), outcome="ready",
                       exposed_evidence=tuple(sorted(exposure)))

    def fork(self, investigator_id: str, route: Route, visible_context: str) -> Conversation:
        require(investigator_id != self.investigator_id, "Fork needs a new investigator session")
        require(not self.pending and self.outcome == "ready", "Fork only at settled investigator boundary")
        # This intentionally starts a new session even for the same route. A
        # fork is not byte-identical continuation and inherits exposure history.
        return Conversation.start(investigator_id, route, visible_context,
                                  self.exposed_evidence, self.allowance)

