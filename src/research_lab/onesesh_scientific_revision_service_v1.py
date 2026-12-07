"""One additive, authenticated short scientific command around operatingV3.

No arbitrary record/factory callback or synchronous provider/compute path.
Mounting through the frozen outer continuity/return chain is a later release.
"""
import hmac

from .contracts import require, require_digest
from .onesesh_operating_service_v3 import OneSeshOperatingServiceV3
from .scientific_revision_bridge_v1 import ScientificRevisionBridgeV1, arguments

COMMAND = "scientific_revision_publish"


class OneSeshScientificRevisionServiceV1:
    __slots__ = ("_service", "_bridge", "runtime")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable scientific revision service")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed scientific revision service")

    def __init__(self, service, bridge):
        require(type(service) is OneSeshOperatingServiceV3 and type(bridge) is ScientificRevisionBridgeV1
                and service._assembly is bridge.assembly and service.runtime is bridge.runtime,
                "Exact same-assembly operating service and revision bridge required")
        for key, value in dict(_service=service, _bridge=bridge, runtime=bridge.runtime).items():
            object.__setattr__(self, key, value)

    @staticmethod
    def source_fingerprints():
        return {**OneSeshOperatingServiceV3.source_fingerprints(), **ScientificRevisionBridgeV1.source_fingerprints()}

    def _request(self, command):
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"}
                and command["type"] == COMMAND, "Exact scientific revision command required")
        require(type(command["command_id"]) is str and 0 < len(command["command_id"]) <= 120,
                "Bounded explicit command identity required")
        require_digest(command["expected_head"])
        p = command["payload"]
        require(type(p) is dict and set(p) == {"director_token", "arguments"}
                and type(p["director_token"]) is str
                and hmac.compare_digest(p["director_token"], self._service._director_token),
                "Explicit director authentication required")
        return arguments(p["arguments"])

    def execute(self, command):
        require(type(command) is dict, "Closed owner command required")
        if command.get("type") != COMMAND:
            return self._service.execute(command)
        args = self._request(command)
        return self._bridge.publish(args, expected_head=command["expected_head"], command_id=command["command_id"])

    def command_receipt_for(self, command):
        require(type(command) is dict, "Closed owner command required")
        if command.get("type") != COMMAND:
            return self._service.command_receipt_for(command)
        return self._bridge.receipt(self._request(command), command_id=command["command_id"])

    def command_receipt(self, command_id, request_hash):
        return self._service.command_receipt(command_id, request_hash)

    def snapshot(self):
        return self._service.snapshot()

    def evidence(self, sha256):
        return self._service.evidence(sha256)

    def visible_reply(self, outcome_id):
        return self._service.visible_reply(outcome_id)
