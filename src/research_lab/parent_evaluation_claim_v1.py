"""Closed parent-origin claim/request consumer; no provider send or retry path.

The original Runtime owns claim/capacity/accounting and its original event. A
fresh claim returns the exact existing worker ABI for later reviewed custody.
Losing that response does not renew permission. Fixed-role mounting remains a
separate new-release task; the legacy claim namespace is never fabricated.
"""
import json

from .contracts import canonical_json, digest, require, require_digest
from .investigators import _identifier
from .investigation_modes_v1 import _check_scope
from .runtime import Runtime
from .remote_worker_contracts import validate_request
from . import remote_intervention_records as records
from .remote_parent_evaluation_v1 import RemoteParentEvaluationV1, ADMISSION, _same

CLAIM = "remote.parent.evaluation.claim.v1:"
_CLAIM = Runtime.claim
_DERIVE = RemoteParentEvaluationV1._derive
_RETAINED = RemoteParentEvaluationV1._retained


class _ClaimRuntime(Runtime):
    """Private fixed original claim action joins the actual Runtime writer."""
    def __init__(self, owner, origin_id, execution_id, command_id):
        super().__init__(owner.runtime.root)
        self._owner, self._origin, self._execution, self._command = owner, origin_id, execution_id, command_id

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed" and payload["execution_id"] == self._execution
                and kwargs.get("command_id") == self._command, "Only original parent claim may join")
        def guarded(c):
            proof = self._owner._bound(c, self._origin, self._execution, self._command)
            require(type(payload["lease_seconds"]) is int and 0 < payload["lease_seconds"] <= proof["max_lease_seconds"],
                    "Parent claim lease exceeds the admitted evaluation bound")
            result = action(c)
            require(result["attempt_id"] == proof["attempt_id"] and result["spec_id"] == proof["scientific_spec_id"], "Original claim differs")
            require(self._owner.runtime._meta(c, CLAIM + self._execution) is None, "Parent claim already committed")
            c.execute("INSERT INTO meta VALUES(?,?)", (CLAIM + self._execution, canonical_json(proof).decode()))
            return result
        return self._owner.runtime._mutate(kind, payload, guarded, **kwargs)


class ParentEvaluationClaimV1:
    __slots__ = ("runtime", "preparer")
    def __init_subclass__(cls, **kwargs): raise TypeError("Closed parent-origin request consumer")
    def __setattr__(self, name, value): raise AttributeError("Immutable parent-origin consumer")
    def __delattr__(self, name): raise AttributeError("Immutable parent-origin consumer")

    def __init__(self, preparer):
        require(type(preparer) is RemoteParentEvaluationV1 and type(preparer.runtime) is Runtime, "Exact parent producer required")
        object.__setattr__(self, "runtime", preparer.runtime); object.__setattr__(self, "preparer", preparer)

    def _closed(self):
        require(Runtime.claim is _CLAIM and RemoteParentEvaluationV1._derive is _DERIVE
                and RemoteParentEvaluationV1._retained is _RETAINED, "Original parent claim dependencies changed")
        self.preparer._closed()

    def _bound(self, c, origin_id, execution_id, command_id):
        self._closed()
        pointer, envelope, run = _RETAINED(self.preparer, c, origin_id)
        current, _ = _DERIVE(self.preparer, c, envelope["arguments"])
        require(_same(current, envelope) and pointer["execution_id"] == execution_id, "Current parent origin differs")
        mode = self.preparer._gate(c, pointer["gate"], envelope, exact_version=False)
        attempts = c.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (execution_id,)).fetchall()
        require(run["status"] == "queued" and len(attempts) == 1 and attempts[0]["ordinal"] == 1
                and attempts[0]["status"] == "queued" and attempts[0]["id"] == pointer["attempt_id"], "Only first queued parent attempt; no recovery inheritance")
        gate = pointer["gate"]
        _check_scope(c, run, dict(branch_id=gate["branch_id"], plan_digest=gate["plan_digest"], execution_id=execution_id))
        return dict(schema_version=1, origin_kind="remote_parent_evaluation_v1", origin_id=origin_id, execution_id=execution_id,
            attempt_id=pointer["attempt_id"], scientific_spec_id=pointer["scientific_spec_id"], worker_spec_sha256=pointer["worker_spec_sha256"],
            pointer_sha256=digest(pointer), admission_sha256=digest(self.runtime._meta(c, ADMISSION + execution_id)),
            claim_command_id=command_id, mode_version=mode["version"],
            max_lease_seconds=min(3600, envelope["worker_spec"]["resources"]["timeout_seconds"]),
            source_sha256=self.preparer.source_fingerprints())

    def _receipt(self, c, origin_id, execution_id, command_id):
        """Original receipt join; current mode/financial readiness is not renewal."""
        pointer, envelope, run = _RETAINED(self.preparer, c, origin_id)
        proof = self.runtime._meta(c, CLAIM + execution_id)
        require(type(proof) is dict and proof["origin_kind"] == "remote_parent_evaluation_v1"
                and proof["origin_id"] == origin_id and proof["execution_id"] == execution_id == pointer["execution_id"]
                and proof["attempt_id"] == pointer["attempt_id"] and proof["claim_command_id"] == command_id
                and proof["scientific_spec_id"] == pointer["scientific_spec_id"]
                and proof["pointer_sha256"] == digest(pointer) and proof["worker_spec_sha256"] == envelope["worker_spec_sha256"]
                and proof["admission_sha256"] == digest(self.runtime._meta(c, ADMISSION + execution_id))
                and proof["source_sha256"] == self.preparer.source_fingerprints(), "Original parent claim receipt required")
        row = c.execute("SELECT response FROM commands WHERE id=?", (command_id,)).fetchone()
        require(row is not None, "Committed original parent claim required")
        receipt = json.loads(row[0]); event = records._event(c, receipt["head"])
        payload = {key: value for key, value in event["payload"].items() if key != "result"}
        require(set(payload) == {"execution_id", "worker_id", "lease_seconds"} and payload["execution_id"] == execution_id
                and type(payload["lease_seconds"]) is int and 0 < payload["lease_seconds"] <= proof["max_lease_seconds"]
                and receipt["attempt_id"] == pointer["attempt_id"] and receipt["spec_id"] == pointer["scientific_spec_id"]
                and receipt["spec"] == envelope["scientific_spec"] and receipt["dispatch_authorized"] is True
                and receipt["command_replayed"] is False, "Original parent claim event differs")
        records._command(c, command_id, "attempt.claimed", payload, {key: value for key, value in receipt.items() if key != "head"})
        policy, (_, worker, _) = self.preparer._policy(c, pointer["policy_id"])
        require(digest(policy) == pointer["policy_sha256"], "Parent claim policy changed")
        request = dict(schema_version=1, kind="remote_worker_request", binding=dict(execution_id=execution_id, attempt_id=pointer["attempt_id"],
            spec_id=pointer["scientific_spec_id"], claim_id=command_id, claim_head=receipt["head"]), spec=envelope["worker_spec"],
            worker_spec_sha256=envelope["worker_spec_sha256"])
        request["request_sha256"] = digest(request)
        return receipt, validate_request(request, release=worker), envelope["scientific_context"], run

    def claim_request(self, origin_id, execution_id, worker_id, *, lease_seconds, expected_head, command_id):
        """One actual claim plus exact request. No bind/send/SDK/token is created."""
        self._closed(); require_digest(expected_head)
        for value in (origin_id, execution_id, worker_id, command_id): _identifier(value)
        result = _CLAIM(_ClaimRuntime(self, origin_id, execution_id, command_id), execution_id, worker_id,
            lease_seconds=lease_seconds, expected_head=expected_head, command_id=command_id)
        with self.runtime._read() as c:
            receipt, request, context, _ = self._receipt(c, origin_id, execution_id, command_id)
            require(result["head"] == receipt["head"] and result["attempt_id"] == receipt["attempt_id"], "Original claim response changed")
        fresh = result["dispatch_authorized"] is True and result["command_replayed"] is False
        return dict(claim=result, origin_id=origin_id, request=request if fresh else None, scientific_context=context,
            fresh_claim_request=fresh, transport_send_authorized=False, start_authorized=False, settlement_authorized=False,
            reservation_released=False, scientific_cycle_complete=False)

    def receipt(self, origin_id, execution_id, command_id):
        """Inert original request for reconciliation, never permission to resend."""
        self._closed()
        for value in (origin_id, execution_id, command_id): _identifier(value)
        with self.runtime._read() as c:
            receipt, request, context, run = self._receipt(c, origin_id, execution_id, command_id)
            return dict(origin_id=origin_id, original_claim=receipt, original_request=request, scientific_context=context,
                current_execution_status=run["status"], read_only=True, head=self.runtime._head(c), fresh_claim_request=False,
                current_readiness="not_checked_historical_receipt",
                dispatch_authorized=False, transport_send_authorized=False, start_authorized=False, settlement_authorized=False,
                reservation_released=False, scientific_cycle_complete=False)
