"""Read-only assembly and finite-director normalized replies.

The finite root must already be installed and its original compositions enrolled.
No registration, claim, recovery, request preparation or effect occurs on read.
Historical validation is not authority to dispatch. Private envelopes are only
read by the original receipt validator; their bodies are never returned here.
"""
import json

from .contracts import digest, require, require_digest
from .onesesh_visible_replies_v1 import (
    OneSeshVisibleReplies, MAX_ACTORS, MAX_HISTORY, MAX_TEXT_BYTES, SNAPSHOT_TEXT_BYTES)
from . import finite_director_continuation_v1 as director
from .finite_stage_preparation_v3 import _policy
from .finite_stage_claim_v3 import require_historical
from .provider_execution import EXECUTION_PREFIX
from .human_initial_input_v1 import INTENT, BINDING
from .human_initial_delivery_v1 import ACK, HumanInitialDelivery


class OneSeshVisibleRepliesV2(OneSeshVisibleReplies):
    def __init__(self, assembly, *, root_sha256):
        super().__init__(assembly)
        require_digest(root_sha256)
        self.root_sha256 = root_sha256

    def _normalized(self, c, run, attempt, outcome, prepared, artifact):
        require(outcome is not None and outcome["attempt_id"] == attempt["id"], "Outcome attempt differs")
        if outcome["status"] == "uncertain" or run["needs_reconciliation"]:
            return None, "uncertain", None
        reply = self.store._receipt_reply(c, run, attempt, outcome, prepared, artifact)
        require(reply is not None, "Known normalized response required")
        response_sha = json.loads(outcome["receipt"])["response_sha256"]
        require_digest(response_sha)
        require(type(reply.text) is str and len(reply.text.encode("utf-8")) <= MAX_TEXT_BYTES,
                "Normalized text bound")
        return reply.text, reply.outcome, response_sha

    def _director_provenance(self, c, state, execution_id, policy, batches):
        value = self.runtime._meta(c, director.PREFIX + execution_id)
        require(type(value) is dict and value.get("batch_id") in batches,
                "Owned consumed finite director record required")
        batch = batches[value["batch_id"]]
        owner, current, _ = director.validate_batch(self.runtime, c, policy["root"], batch)
        require(current["session_id"] == state["session_id"] == batch["session_id"],
                "Finite director session differs")
        stage, entry = director.entry(self.runtime, c, policy, execution_id)
        proof = require_historical(self.runtime, c, execution_id)
        require(proof["historical_validation_only"] is True and proof["dispatch_authorized"] is False
                and proof["entry"] == entry, "Exact historical director claim required")
        binding = self.runtime._meta(c, EXECUTION_PREFIX + execution_id)
        require(binding == proof["original"]["binding"], "Historical provider binding differs")
        original, _ = self.store._proposal_state(c, state["session_id"], binding["request_session_version"])
        require(digest(original) == value["context_sha256"], "Retained director request context differs")
        run, attempt, prepared = self.store._request_binding(c, original, execution_id,
            binding["attempt_id"], binding["request_sha256"], queued=False)
        claims = c.execute("SELECT * FROM events WHERE kind='attempt.claimed' AND json_extract(payload,'$.execution_id')=? LIMIT 2",
                           (execution_id,)).fetchall()
        require(len(claims) == 1, "One original director claim event required")
        claim = self.store._proposal_event(c, claims[0])
        require(claim["payload"]["result"]["attempt_id"] == attempt["id"], "Director claim attempt differs")
        item = owner._owner(c, state["session_id"], owner._validated(c))
        intent = self.runtime._meta(c, INTENT + item)
        if binding["request_session_version"] != 1:
            initial = self.runtime._meta(c, BINDING + item)
            ack = self.runtime._meta(c, ACK + item)
            require(type(ack) is dict and ack["item_id"] == item
                    and ack["binding_sha256"] == digest(initial)
                    and ack["execution_id"] == initial["execution_id"]
                    and ack["attempt_id"] == initial["attempt_id"], "Initial historical ACK binding differs")
            rows = c.execute("SELECT * FROM events WHERE kind='human_initial.acknowledged' "
                "AND json_extract(payload,'$.item_id')=? ORDER BY seq LIMIT ?", (item, MAX_HISTORY + 1)).fetchall()
            require(0 < len(rows) <= MAX_HISTORY, "Bounded original ACK publication required")
            events = [self.store._proposal_event(c, row) for row in rows]
            require(all(e["payload"] == dict(item_id=item, outcome_id=ack["outcome_id"], result=ack)
                        for e in events) and any(e["seq"] < claim["seq"] for e in events),
                    "Original ACK must precede the later director claim")
            initial_run = self.runtime._row(c, "executions", initial["execution_id"])
            if not initial_run["needs_reconciliation"]:
                HumanInitialDelivery(self.store).validate_ack(c, item)
            # A late competing outcome cannot erase an authentic historical ACK
            # or authorize a new send. The response path below suppresses text.
        # This is the original source anchor, never a claim to answer the latest
        # message. Autonomous continuation has no invented followup association.
        origin = dict(kind="finite_director", root_sha256=self.root_sha256, batch_id=batch["id"],
            submission_sha256=digest(value), claim_sha256=digest({k: v for k, v in proof.items()
                if k not in {"historical_validation_only", "dispatch_authorized"}}),
            initial_source={k: intent["source"][k] for k in
                ("session_id", "message_id", "branch_id", "ordinal", "text_sha256")})
        return (binding, run, attempt, prepared, claim), origin

    def _read(self, human_session_id, *, complete_outcome=None):
        with self.runtime._read() as c:
            config = self.assembly._validated(c)
            require(human_session_id == config["human_session_id"], "Configured human owner required")
            head = self.runtime._head(c)
            human_events = self._human_events(c, human_session_id)
            policy = _policy(self.runtime, c)
            require(policy is not None and digest(policy["root"]) == self.root_sha256,
                    "Exact already installed finite root required")
            batches = {b["id"]: b for b in policy["root"]["director_batches"]
                       if b["human_session_id"] == human_session_id}
            actors = list(dict.fromkeys([config["discussion_session_id"], *config["worker_session_ids"],
                *(b["session_id"] for b in batches.values())]))
            require(len(actors) <= MAX_ACTORS, "Combined visible actor bound exceeded")
            # Validate the complete consumed inventory before selectively exposing
            # an owner subset. A corrupt foreign row is not silently ignored.
            director.bindings(self.runtime, c, policy)
            entries, pending, excluded = [], [], 0
            def provenance(state, execution_id):
                if self.runtime._meta(c, director.PREFIX + execution_id) is not None:
                    return self._director_provenance(c, state, execution_id, policy, batches)
                proof = super(OneSeshVisibleRepliesV2, self)._provenance(c, config, state, execution_id)
                return (proof, dict(kind="assembly_investigator",
                    configuration_sha256=self.assembly._configuration_sha256)) if proof is not None else (None, None)
            for actor in actors:
                state, _ = self.store._load(c, actor)
                require(len(state["observed_outcomes"]) <= MAX_HISTORY, "Visible history exceeds bound")
                self.store._provider_history(c, state)
                rows = c.execute("SELECT * FROM events WHERE kind='investigator.response_received' AND json_extract(payload,'$.session_id')=? ORDER BY seq LIMIT ?",
                                 (actor, MAX_HISTORY + 1)).fetchall()
                require(len(rows) <= MAX_HISTORY, "Response event inventory exceeds bound")
                observed = set()
                for row in rows:
                    event = self.store._proposal_event(c, row); payload = event["payload"]
                    outcome_id = payload["outcome_id"]
                    require(outcome_id in state["observed_outcomes"] and outcome_id not in observed,
                            "Response observation differs")
                    observed.add(outcome_id)
                    proof, origin = provenance(state, payload["execution_id"])
                    if proof is None:
                        excluded += 1
                        continue
                    binding, run, attempt, prepared, claim = proof
                    require(payload["attempt_id"] == attempt["id"] and event["seq"] > claim["seq"],
                            "Response/claim ordering differs")
                    received, retained = self.store._proposal_state(c, actor, payload["expected_version"] + 1)
                    require(retained["hash"] == event["hash"] and outcome_id in received["observed_outcomes"],
                            "Received state does not join event")
                    outcome = c.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
                    text, normalized, response_sha = self._normalized(c, run, attempt, outcome, prepared,
                        payload["response_artifact_sha256"])
                    entries.append(dict(event_seq=event["seq"], event_hash=event["hash"], human_session_id=human_session_id,
                        investigator_id=actor, branch_id=state["branch_id"],
                        purpose="director" if origin["kind"] == "finite_director" else self.assembly._purpose(actor),
                        origin=origin, route=state["conversation"]["route_name"], execution_id=run["id"], attempt_id=attempt["id"],
                        outcome_id=outcome_id, request_sha256=prepared.sha256, response_sha256=response_sha,
                        response_artifact_sha256=payload["response_artifact_sha256"], observed_status=outcome["status"],
                        normalized_status=normalized, current_execution_status=run["status"],
                        needs_reconciliation=bool(run["needs_reconciliation"]), text=text))
                require(observed == set(state["observed_outcomes"]), "Consumed history lacks exact events")
                current = state["pending_provider"]
                if current is not None:
                    proof, origin = provenance(state, current["execution_id"])
                    if proof is not None:
                        binding, run, attempt, _, claim = proof
                        pending.append(dict(investigator_id=actor, branch_id=state["branch_id"], execution_id=run["id"],
                            attempt_id=attempt["id"], request_sha256=binding["request_sha256"], claim_event_seq=claim["seq"],
                            status=run["status"], needs_reconciliation=bool(run["needs_reconciliation"]),
                            origin=origin, text_available=False))
            entries.sort(key=lambda item: item["event_seq"])
            require(len(entries) <= MAX_HISTORY and len({e["outcome_id"] for e in entries}) == len(entries),
                    "Combined bounded unique reply inventory required")
            require(self.runtime._head(c) == head, "Read head changed")
            if complete_outcome is not None:
                selected = [e for e in entries if e["outcome_id"] == complete_outcome]
                require(len(selected) == 1 and selected[0]["text"] is not None, "No verified owned normalized text")
                item = selected[0]
                return {"schema_version": 2, "head": head, "read_only": True, "complete_normalized_text": True,
                    **item, **self._text_metadata(item)}
            remaining = SNAPSHOT_TEXT_BYTES
            for item in entries:
                text = item.pop("text"); item.update(self._text_metadata({**item, "text": text}))
                if text is not None and item["text_size_bytes"] <= remaining:
                    item.update(text=text, text_omission=None); remaining -= item["text_size_bytes"]
                else:
                    item.update(text=None, text_omission="unverified_or_uncertain" if text is None else "snapshot_text_budget",
                        complete_text_outcome_id=None if text is None else item["outcome_id"])
            return dict(schema_version=2, human_session_id=human_session_id, head=head, read_only=True,
                replies=entries, pending=pending, human_message_events=human_events,
                excluded_nonassembly_observations=excluded, complete_delivery_asserted=False,
                scientific_agreement="not_asserted")
