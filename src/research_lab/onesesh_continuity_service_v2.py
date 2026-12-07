"""Additive owner snapshot composition; no new command or send authority.

Mounting and authentication remain an explicit deployment responsibility.
"""
from pathlib import Path

from .contracts import require
from .onesesh_continuity_read_v2 import OneSeshContinuityReadV2
from .onesesh_operating_service_v3 import OneSeshOperatingServiceV3
from .source_phase import NOFOLLOW, source_map


class OneSeshContinuityServiceV2:
    __slots__ = ("_service", "_continuity", "runtime")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable continuity service")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed continuity service")

    def __init__(self, service, continuity):
        require(type(service) is OneSeshOperatingServiceV3
                and type(continuity) is OneSeshContinuityReadV2,
                "Exact original service and continuity reader required")
        self._check(service, continuity)
        for key, value in dict(_service=service, _continuity=continuity, runtime=service.runtime).items():
            object.__setattr__(self, key, value)

    @staticmethod
    def _check(service, continuity):
        require(continuity.assembly is service._assembly and continuity.queue is service._queue
                and continuity.runtime is service.runtime
                and continuity.store is service._assembly._graph.investigators
                and service._human.session_id == service._assembly.configuration()["human_session_id"],
                "Exact configured owner and same graph/queue required")

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        local = source_map(root, ("onesesh_continuity_read_v2.py", "onesesh_continuity_service_v2.py"), policy=NOFOLLOW)
        return {**OneSeshOperatingServiceV3.source_fingerprints(),
                **{"src/research_lab/" + name: sha for name, sha in local.items()}}

    def snapshot(self):
        return self._service._safe(self._snapshot)

    def _snapshot(self):
        self._check(self._service, self._continuity)
        # Hold the original shared lock across all nested reads. No write,
        # repair, remote wait or queue invocation occurs in this composition.
        with self.runtime._read() as c:
            head = self.runtime._head(c)
            owner = self._service._human.session_id
            base = self._service.snapshot()
            require(base["head"] == head and base["configured_human_session_id"] == owner
                    and base["human_session"]["session_id"] == owner
                    and base["human_session"]["head"] == head
                    and base["human_replies"]["human_session_id"] == owner
                    and base["human_replies"]["head"] == head,
                    "Exact original owner snapshot required")
            continuity = self._continuity.snapshot(owner, expected_head=head)
            require(continuity["human_session_id"] == owner and continuity["head"] == head
                    and continuity["read_only"] is True and continuity["schema"] == "onesesh-continuity/2"
                    and self.runtime._head(c) == head, "Exact continuity snapshot required")
            return {**base, "human_continuity": continuity,
                    "supported_read_models": {"schema": "onesesh-supported-read-models/1",
                                              "human_continuity": "onesesh-continuity/2"}}

    def execute(self, command):
        return self._service.execute(command)

    def evidence(self, sha256):
        return self._service.evidence(sha256)

    def visible_reply(self, outcome_id):
        return self._service.visible_reply(outcome_id)

    def command_receipt(self, command_id, request_hash):
        return self._service.command_receipt(command_id, request_hash)

    def command_receipt_for(self, command):
        return self._service.command_receipt_for(command)
