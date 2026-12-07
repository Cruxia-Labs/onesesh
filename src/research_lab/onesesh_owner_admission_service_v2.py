"""Versioned owner inbox receipt bridge; no new operation or dispatch authority.

The original private journal binds command ID and the canonical owner/type/payload
hash. expected_head remains the original mutation precondition, NOT a historical
receipt identity. This adapter never manufactures a SQL committed_head.
"""
import hashlib
from pathlib import Path

from .contracts import require, require_digest
from .human_sessions_v1 import HumanSessionStore, _identifier
from .onesesh_command_service_v1 import COMMAND
from .onesesh_continuity_service_v2 import OneSeshContinuityServiceV2
from .source_phase import NOFOLLOW, source_map
from .service import CommandService

CAPABILITY = "onesesh-owner-admission/1"
RECEIPT = "onesesh-owner-admission-receipt/1"


class OneSeshOwnerAdmissionServiceV2:
    __slots__ = ("_service", "runtime")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable owner admission service")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed owner admission service")

    def __init__(self, service):
        require(type(service) is OneSeshContinuityServiceV2, "Exact continuity service required")
        service._check(service._service, service._continuity)
        object.__setattr__(self, "_service", service)
        object.__setattr__(self, "runtime", service.runtime)

    @staticmethod
    def source_fingerprints():
        return {**OneSeshContinuityServiceV2.source_fingerprints(),
                **{"src/research_lab/" + name: sha for name, sha in source_map(
                    Path(__file__).parent, ("onesesh_owner_admission_service_v2.py",), policy=NOFOLLOW).items()}}

    def snapshot(self):
        base = self._service.snapshot()
        return {**base, "supported_owner_admission": {
            "schema": CAPABILITY, "command": "lab_enqueue", "receipt_schema": RECEIPT,
            "human_session_id": base["configured_human_session_id"],
            "coordinator_id": base["coordinator_id"], "dispatch_authorized": False}}

    def _request(self, command):
        self._service._check(self._service._service, self._service._continuity)
        require(type(command) is dict and command.get("type") == "lab_enqueue",
                "Stored-message admission required")
        human = self._service._service._human
        request_hash = human._command(command)  # Original closed grammar/hash.
        for key in ("item_id", "message_id"):
            _identifier(command["payload"][key], key)
        return human, request_hash

    def _source(self, c, owner, message_id):
        state = HumanSessionStore(self.runtime)._load(c, owner)
        message = next((m for m in state["messages"] if m["message_id"] == message_id), None)
        require(message is not None and message["branch_id"] is not None,
                "Stored branch-associated owner message required")
        return dict(branch_id=message["branch_id"], ordinal=message["ordinal"],
                    text_sha256=hashlib.sha256(message["text"].encode()).hexdigest())

    def _receipt_for(self, command):
        human, request_hash = self._request(command)
        with self.runtime._read() as c:
            original = self._service.command_receipt_for(command)
            require(original["command_id"] == command["command_id"]
                    and original["request_hash"] == request_hash
                    and original["status"] in {"not_observed", "consumed_unresolved", "completed"}
                    and original["read_only"] is True and original["resend_authorized"] is False,
                    "Exact original admission journal observation required")
            source = self._source(c, human.session_id, command["payload"]["message_id"])
            result = original.get("result")
            if original["status"] == "completed":
                require(type(result) is dict and set(result) == {"item_id", "status", "duplicate", "head"}
                        and result["item_id"] == command["payload"]["item_id"]
                        and result["status"] in {"pending", "request_bound", "acknowledged"}
                        and type(result["duplicate"]) is bool, "Exact original inbox result required")
                require_digest(result["head"])
            else:
                require(result is None, "Unresolved admission cannot assert a result")
            return dict(schema=RECEIPT, coordinator_id=CommandService._coordinator_genesis_identity(c),
                        human_session_id=human.session_id, command_id=command["command_id"],
                        command_type="lab_enqueue", request_hash=request_hash,
                        request_hash_scope="configured-owner-type-payload", journal_namespace=COMMAND,
                        item_id=command["payload"]["item_id"], message_id=command["payload"]["message_id"],
                        source=source, status=original["status"], result=result,
                        observed_head=self.runtime._head(c), read_only=True, resend_authorized=False)

    def command_receipt_for(self, command):
        if type(command) is dict and command.get("type") == "lab_enqueue":
            return self._service._service._safe(lambda: self._receipt_for(command))
        return self._service.command_receipt_for(command)

    def execute(self, command):
        if type(command) is dict and command.get("type") == "lab_enqueue":
            def admit():
                human, _ = self._request(command)
                with self.runtime._read() as c:
                    self._source(c, human.session_id, command["payload"]["message_id"])
                # Original service alone consumes/invokes/completes. No writer is
                # held here; a lost return is never retried by this adapter.
                self._service.execute(command)
                return self._receipt_for(command)
            return self._service._service._safe(admit)
        return self._service.execute(command)

    def evidence(self, sha256):
        return self._service.evidence(sha256)

    def visible_reply(self, outcome_id):
        return self._service.visible_reply(outcome_id)

    def command_receipt(self, command_id, request_hash):
        # Legacy hash-only lookup remains unchanged. The new UI must use the
        # complete saved envelope via POST /api/command-receipts.
        return self._service.command_receipt(command_id, request_hash)
