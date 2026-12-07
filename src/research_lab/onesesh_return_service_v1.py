"""Additive local human-service composition; no new command or transport grants."""
from pathlib import Path

from .contracts import require
from .human_session_service_v1 import HumanSessionCommandService
from .onesesh_return_read_v1 import OneSeshReturnReadV1, SUPPORT
from .source_phase import NOFOLLOW, source_map


class OneSeshReturnServiceV1:
    __slots__ = ("_service", "_return", "runtime")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed return service")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable return service")

    def __init__(self, service):
        require(type(service) is HumanSessionCommandService, "Exact local human command service required")
        reader = OneSeshReturnReadV1(service)
        for key, value in {"_service": service, "_return": reader, "runtime": service._coordinator}.items():
            object.__setattr__(self, key, value)

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        names = ("onesesh_return_read_v1.py", "onesesh_return_service_v1.py", "human_session_service_v1.py",
                 "human_sessions_v1.py", "investigation_modes_v1.py", "result_arrivals_v1.py")
        local = source_map(root, names, policy=NOFOLLOW)
        return {**HumanSessionCommandService.source_fingerprints(),
                **{"src/research_lab/" + name: sha for name, sha in local.items()}}

    def snapshot(self):
        self._return._check()
        require(self.runtime is self._return._runtime, "Captured coordinator changed")
        # Shared original lock encloses every nested base/return read. No writer
        # can commit between the two, including while the owner is in another view.
        with self.runtime._read() as c:
            head = self.runtime._head(c)
            base = self._service.snapshot()
            returned = self._return.snapshot(expected_head=head)
            require(base["head"] == head and base["configured_human_session_id"] == returned["human_session_id"]
                    and (base["human_session"] is None or (base["human_session"]["head"] == head
                         and base["human_session"]["session_id"] == returned["human_session_id"]))
                    and returned["head"] == head and returned["read_only"] is True
                    and self.runtime._head(c) == head, "Same-head owner return snapshot required")
            self._return._check()
            return {**base, "human_return": returned, "supported_return_read_models": dict(SUPPORT)}

    def execute(self, command):
        self._return._check()
        return self._service.execute(command)

    def evidence(self, sha256):
        self._return._check()
        return self._service.evidence(sha256)

    def command_receipt(self, command_id, request_hash):
        self._return._check()
        return self._service.command_receipt(command_id, request_hash)

    def command_receipt_for(self, command):
        self._return._check()
        return self._service.command_receipt_for(command)
