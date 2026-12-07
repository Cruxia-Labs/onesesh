"""Typed reply-section unavailability without relaxing any history guard.

Owner messages, continuity and queue are independently read from their original
producers. Never call the older full snapshot: its reply reader can fail before
those independent sections are returned. No read triggers recovery or effects.
"""
from pathlib import Path

from .contracts import require
from .onesesh_owner_admission_service_v2 import OneSeshOwnerAdmissionServiceV2, CAPABILITY, RECEIPT
from .onesesh_visible_replies_v2 import OneSeshVisibleRepliesV2
from .onesesh_director_replies_service_v1 import OneSeshDirectorRepliesServiceV1
from .source_phase import NOFOLLOW, source_map


class OneSeshDirectorRepliesServiceV2:
    __slots__ = ("_service", "_replies", "runtime")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable director reply service")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed director reply service")

    def __init__(self, service, replies):
        require(type(service) is OneSeshOwnerAdmissionServiceV2
                and type(replies) is OneSeshVisibleRepliesV2
                and replies.assembly is service._service._service._assembly
                and replies.runtime is service.runtime, "Exact original owner and same-graph reply reader required")
        service._service._check(service._service._service, service._service._continuity)
        for k, v in dict(_service=service, _replies=replies, runtime=service.runtime).items():
            object.__setattr__(self, k, v)

    @staticmethod
    def source_fingerprints():
        return {**OneSeshDirectorRepliesServiceV1.source_fingerprints(),
            **{"src/research_lab/" + name: sha for name, sha in source_map(
                Path(__file__).parent, ("onesesh_director_replies_service_v2.py", "request_context_v1.py"), policy=NOFOLLOW).items()}}

    def snapshot(self):
        return self._service._service._service._safe(self._snapshot)

    def _snapshot(self):
        continuity_service = self._service._service
        ordinary = continuity_service._service
        continuity_service._check(ordinary, continuity_service._continuity)
        with self.runtime._read() as c:
            head = self.runtime._head(c)
            config = ordinary._assembly._validated(c)
            owner = ordinary._human.session_id
            require(owner == config["human_session_id"], "Exact configured human owner required")
            ordinary._human._release(c)
            base = ordinary._human.snapshot()
            require(base["head"] == head and base["configured_human_session_id"] == owner
                    and base["human_session"]["head"] == head and base["human_session"]["session_id"] == owner,
                    "Original same-head human snapshot required")
            human_events = self._replies._human_events(c, owner)
            continuity = continuity_service._continuity.snapshot(owner, expected_head=head)
            require(continuity["head"] == head and continuity["human_session_id"] == owner
                    and continuity["read_only"] is True and continuity["schema"] == "onesesh-continuity/2",
                    "Original same-head continuity required")
            queue = ordinary._queue.snapshot()
            require(queue["read_only"] is True, "Original read-only queue observation required")
            # Only the optional reply projection is isolated. Independent owner,
            # source, continuity or queue failures still refuse the whole read.
            try:
                replies = self._replies.snapshot(owner)
                require(replies["head"] == head and replies["human_session_id"] == owner
                        and replies["schema_version"] == 2 and replies["read_only"] is True
                        and replies["human_message_events"] == human_events, "Original reply identity differs")
            except Exception:
                replies = dict(schema_version=3, availability="unavailable", human_session_id=owner,
                    head=head, read_only=True, reason="validation_failed_or_uncertain", human_message_events=human_events,
                    text_available=False, accessor_available=False, resend_authorized=False,
                    complete_delivery_asserted=False, scientific_agreement="not_asserted")
            require(self.runtime._head(c) == head, "Read head changed")
            from .request_context_v1 import CAPABILITY as CONTEXT_CAPABILITY
            return {**base, "human_replies": replies, "human_continuity": continuity,
                "supported_request_context": dict(CONTEXT_CAPABILITY),
                "operating_queue": queue, "background_work_via": "operating_enqueue",
                "supported_read_models": {"schema": "onesesh-supported-read-models/3",
                    "human_continuity": "onesesh-continuity/2", "human_replies": "onesesh-reply-section/1"},
                "supported_owner_admission": {"schema": CAPABILITY, "command": "lab_enqueue", "receipt_schema": RECEIPT,
                    "human_session_id": owner, "coordinator_id": base["coordinator_id"], "dispatch_authorized": False}}

    def visible_reply(self, outcome_id):
        ordinary = self._service._service._service
        return ordinary._safe(self._replies.text, ordinary._human.session_id, outcome_id)

    def request_context(self, execution_id, attempt_id, request_sha256, expected_head):
        from .request_context_v1 import read
        ordinary = self._service._service._service
        return ordinary._safe(read, self._replies.assembly, ordinary._human.session_id,
            execution_id, attempt_id, request_sha256, expected_head, director_root_sha256=self._replies.root_sha256)

    def execute(self, command):
        return self._service.execute(command)

    def evidence(self, sha256):
        return self._service.evidence(sha256)

    def command_receipt(self, command_id, request_hash):
        return self._service.command_receipt(command_id, request_hash)

    def command_receipt_for(self, command):
        return self._service.command_receipt_for(command)
