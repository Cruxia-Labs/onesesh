"""Explicit additive read facade, never an implicit live-release upgrade."""
from pathlib import Path

from .contracts import require
from .onesesh_owner_admission_service_v2 import OneSeshOwnerAdmissionServiceV2
from .onesesh_visible_replies_v2 import OneSeshVisibleRepliesV2
from .source_phase import NOFOLLOW, source_map


class OneSeshDirectorRepliesServiceV1:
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
        for k, v in dict(_service=service, _replies=replies, runtime=service.runtime).items():
            object.__setattr__(self, k, v)

    @staticmethod
    def source_fingerprints():
        return {**OneSeshOwnerAdmissionServiceV2.source_fingerprints(),
            **{"src/research_lab/" + name: sha for name, sha in source_map(
                Path(__file__).parent, ("onesesh_visible_replies_v2.py",
                "onesesh_director_replies_service_v1.py"), policy=NOFOLLOW).items()}}

    def snapshot(self):
        return self._service._service._service._safe(self._snapshot)

    def _snapshot(self):
        with self.runtime._read() as c:
            head = self.runtime._head(c)
            base = self._service.snapshot()
            owner = base["configured_human_session_id"]
            replies = self._replies.snapshot(owner)
            require(base["head"] == replies["head"] == head == self.runtime._head(c)
                    and base["human_continuity"]["head"] == head,
                    "Same-head original owner/continuity and successor replies required")
            return {**base, "human_replies": replies, "supported_read_models": {
                "schema": "onesesh-supported-read-models/2", "human_continuity": "onesesh-continuity/2",
                "human_replies": "onesesh-visible-replies/2"}}

    def visible_reply(self, outcome_id):
        owner = self._service._service._service._human.session_id
        return self._service._service._service._safe(self._replies.text, owner, outcome_id)

    def execute(self, command):
        return self._service.execute(command)

    def evidence(self, sha256):
        return self._service.evidence(sha256)

    def command_receipt(self, command_id, request_hash):
        return self._service.command_receipt(command_id, request_hash)

    def command_receipt_for(self, command):
        return self._service.command_receipt_for(command)
