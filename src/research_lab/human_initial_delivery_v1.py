"""Verified consumption of an exact typed initial owner request; no sending."""
import hashlib
import json
from pathlib import Path
from .contracts import canonical_json, digest, require, require_digest
from .human_initial_input_v1 import HumanInitialInput, OCCURRENCE, BINDING, INTENT
from .investigator_remote_tools import InvestigatorRemoteTools

ACK = "human.initial.ack.v1:"


class HumanInitialDelivery:
    def __init__(self, store):
        require(type(store) is InvestigatorRemoteTools, "Exact remote store required")
        self.store, self.runtime = store, store.runtime

    @staticmethod
    def source_fingerprints():
        return {**HumanInitialInput.source_fingerprints(), "human_initial_delivery_v1.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    def proof(self, c, item_id, outcome_id):
        initial = HumanInitialInput(self.store)
        occurrence = self.runtime._meta(c, OCCURRENCE + item_id)
        binding = self.runtime._meta(c, BINDING + item_id)
        require(occurrence is not None and binding is not None, "Initial occurrence and request binding required")
        initial._release(c, occurrence["release_id"], occurrence["release_sha256"])
        item, text = initial._source(c, item_id)
        intent = self.runtime._meta(c, INTENT + item_id)
        require(intent is not None and digest(intent) == occurrence["intent_sha256"]
                and occurrence["source"] == item["source"] == intent["source"]
                and binding["occurrence_sha256"] == digest(occurrence)
                and binding["destination_id"] == occurrence["destination_id"] and binding["destination_version"] == 1,
                "Initial source/binding identity changed")
        first, event = self.store._proposal_state(c, occurrence["destination_id"], 1)
        turn = first["conversation"]["turns"][0]
        require(event["hash"] == occurrence["initial_event_hash"] and digest(turn) == occurrence["turn_sha256"]
                and json.loads(turn["content"])["question"] == text, "Initial retained question changed")
        state, _ = self.store._load(c, occurrence["destination_id"])
        self.store._provider_history(c, state)
        require(outcome_id in state["observed_outcomes"], "Initial outcome not consumed by destination")
        outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
        run = self.runtime._row(c, "executions", binding["execution_id"])
        attempt = self.runtime._row(c, "attempts", binding["attempt_id"])
        spec = json.loads(c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        require(outcome is not None and outcome["status"] in {"completed", "refused"}
                and outcome["attempt_id"] == attempt["id"] and attempt["execution_id"] == run["id"]
                and run["investigator_id"] == state["session_id"] and not run["needs_reconciliation"]
                and spec["session_version"] == 1 and spec["request_sha256"] == binding["request_sha256"],
                "Exact known initial outcome required; ambiguity retains obligation")
        return dict(item_id=item_id, outcome_id=outcome_id, binding_sha256=digest(binding),
                    execution_id=run["id"], attempt_id=attempt["id"], provider_status=outcome["status"], status="acknowledged")

    def validate_ack(self, c, item_id):
        acknowledgement = self.runtime._meta(c, ACK + item_id)
        require(acknowledgement is not None and self.proof(c, item_id, acknowledgement["outcome_id"]) == acknowledgement,
                "Verified initial acknowledgement required before subsequent turns")
        return acknowledgement

    def acknowledge(self, item_id, outcome_id, *, expected_head, command_id):
        require_digest(expected_head)
        def action(c):
            proof = self.proof(c, item_id, outcome_id)
            old = self.runtime._meta(c, ACK + item_id)
            require(old is None or old == proof, "Initial acknowledgement immutable")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (ACK + item_id, canonical_json(proof).decode()))
            return proof
        return self.runtime._mutate("human_initial.acknowledged", dict(item_id=item_id, outcome_id=outcome_id), action,
                                    expected_head=expected_head, command_id=command_id)
