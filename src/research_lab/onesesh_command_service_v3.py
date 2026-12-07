"""Owner transport for explicitly plan-bound autonomous worker turns only."""
import hashlib
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .onesesh_command_service_v1 import OneSeshCommandService, FIELDS
from .onesesh_composition_v3 import OneSeshCompositionV3

RELEASE = "onesesh.command_service.release.v3:"


class OneSeshCommandServiceV3(OneSeshCommandService):
    def __init__(self, composition, *, session_id, release_id, release_sha256):
        require(type(composition) is OneSeshCompositionV3, "Exact mode composition required")
        # Initialize unchanged human transport/journal using the genuine v2 base.
        super().__init__(composition._base, session_id=session_id, release_id=release_id, release_sha256=release_sha256)
        self._composition = composition

    @staticmethod
    def source_fingerprints():
        return {**OneSeshCommandService.source_fingerprints(), **OneSeshCompositionV3.source_fingerprints(),
                "onesesh_command_service_v3.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    @staticmethod
    def install_service_release(composition, release_id, *, session_id, source_sha256, expected_head, command_id):
        require(type(composition) is OneSeshCompositionV3, "Exact mode composition required")
        runtime = composition._base._graph.runtime
        body = dict(release_id=release_id, session_id=session_id, source_sha256=source_sha256,
                    composition_release_id=composition._release_id, composition_release_sha256=composition._release_sha256)
        def action(c):
            composition._validated(c)
            require(source_sha256 == OneSeshCommandServiceV3.source_fingerprints(), "Exact service pins required")
            require(runtime._meta(c, RELEASE + release_id) in (None, body), "Immutable service release")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body))
        return runtime._mutate("onesesh_service.v3.release", body, action, expected_head=expected_head, command_id=command_id)

    def _historical_release(self, c):
        body = self._coordinator._meta(c, RELEASE + self._service_release_id)
        require(body is not None and digest(body) == self._service_release_sha256 and body["session_id"] == self.session_id
                and body["composition_release_id"] == self._composition._release_id
                and body["composition_release_sha256"] == self._composition._release_sha256, "Historical mode service identity changed")
        return body

    def _command(self, command):
        if type(command) is not dict or command.get("type") != "lab_prepare":
            return super()._command(command)
        require(set(command) == {"command_id", "expected_head", "type", "payload"}, "Exact command envelope required")
        require(type(command["command_id"]) is str and 1 <= len(command["command_id"]) <= 200, "Bounded command ID required")
        require_digest(command["expected_head"])
        require(type(command["payload"]) is dict and set(command["payload"]) == FIELDS["lab_prepare"] |
                {"branch_id", "plan_digest", "expected_mode_version"}, "Exact plan-bound preparation required")
        require(len(canonical_json(command)) <= 262144, "Bounded command required")
        return digest(dict(session_id=self.session_id, type=command["type"], payload=command["payload"]))

    def _invoke(self, command, token):
        if command["type"] != "lab_prepare": return super()._invoke(command, token)
        p = dict(command["payload"])
        destination = p.pop("destination_id")
        policy = p.pop("policy_id")
        return self._composition.prepare(destination, policy, **p, expected_head=self._coordinator.snapshot()["head"],
                                         command_id="onesesh-inner:" + token)
