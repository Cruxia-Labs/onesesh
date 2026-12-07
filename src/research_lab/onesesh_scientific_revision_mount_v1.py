"""2093 exact outer command mount, preserving the complete owner/read chain.

Only the revision command and its full-envelope receipt take the new route.
There is no raw-record fallback, source adoption, installation or send here.
"""
from pathlib import Path

from .contracts import digest, require
from .onesesh_return_operating_service_v1 import OneSeshReturnOperatingServiceV1
from .onesesh_scientific_revision_service_v1 import OneSeshScientificRevisionServiceV1, COMMAND
from .service import CommandService
from .source_phase import NOFOLLOW, source_map

CAPABILITY = "onesesh-scientific-revision-mount/1"
RECEIPT = "onesesh-scientific-revision-receipt/1"


class OneSeshScientificRevisionMountV1:
    __slots__ = ("_original", "_scientific", "_ordinary", "_bridge", "_release", "runtime")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed scientific revision mount")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable scientific revision mount")

    def __init__(self, original, scientific):
        require(type(original) is OneSeshReturnOperatingServiceV1
                and type(scientific) is OneSeshScientificRevisionServiceV1,
                "Exact original full return chain and scientific consumer required")
        original._check()
        ordinary = original._links[3]
        bridge = scientific._bridge
        require(scientific._service is ordinary and bridge.assembly is ordinary._assembly
                and bridge.store is original._links[11]
                and scientific.runtime is bridge.runtime is original.runtime,
                "Exact same original operating object, assembly, store and Runtime required")
        for key, value in dict(_original=original, _scientific=scientific, _ordinary=ordinary,
                _bridge=bridge, _release=(bridge._release_id, bridge._release_sha256),
                runtime=original.runtime).items():
            object.__setattr__(self, key, value)

    @staticmethod
    def source_fingerprints():
        result = {}
        maps = (OneSeshReturnOperatingServiceV1.source_fingerprints(),
                OneSeshScientificRevisionServiceV1.source_fingerprints(),
                source_map(Path(__file__).parent, ("onesesh_scientific_revision_mount_v1.py",), policy=NOFOLLOW))
        for mapping in maps:
            for name, sha in mapping.items():
                name = name if name.startswith(("src/", "deploy/")) else "src/research_lab/" + name
                require(name not in result or result[name] == sha, "Conflicting revision mount source closure")
                result[name] = sha
        return dict(sorted(result.items()))

    def _check(self):
        self._original._check()
        require(self._original._links[3] is self._ordinary is self._scientific._service
                and self._scientific._bridge is self._bridge
                and self._bridge.assembly is self._ordinary._assembly
                and self._bridge.store is self._original._links[11]
                and self.runtime is self._original.runtime is self._scientific.runtime is self._bridge.runtime
                and (self._bridge._release_id, self._bridge._release_sha256) == self._release,
                "Captured scientific mount graph changed")

    def _capability(self, base):
        return dict(schema=CAPABILITY, command=COMMAND, receipt_schema=RECEIPT,
                    coordinator_id=base["coordinator_id"], human_session_id=self._original._identities[0],
                    head=base["head"], release_id=self._release[0], release_sha256=self._release[1],
                    configuration_sha256=self._ordinary._assembly._configuration_sha256,
                    director_authentication_required=True, eligibility="revalidated_at_publication",
                    dispatch_authorized=False, automatic_retry=False)

    def snapshot(self):
        self._check()
        # No bridge eligibility check is added to old read/receipt paths. This
        # advertises an API, NOT current scientific eligibility or authority.
        base = self._original.snapshot()
        return {**base, "supported_scientific_revision": self._capability(base)}

    def _receipt_for(self, command):
        self._check()
        args = self._scientific._request(command)  # Existing director authentication, token stripped.
        with self.runtime._read() as c:
            head = self.runtime._head(c)
            coordinator = CommandService._coordinator_genesis_identity(c)
            original = self._bridge.receipt(args, command_id=command["command_id"])
            require(self.runtime._head(c) == head, "Revision receipt observation changed")
            if original is not None:
                require(original["status"] == "committed" and original["historical_receipt"] is True
                        and original["read_only"] is True and original["current_scientific_usability"] is None,
                        "Exact original historical revision receipt required")
            return dict(schema=RECEIPT, coordinator_id=coordinator,
                human_session_id=self._original._identities[0], command_id=command["command_id"],
                command_type=COMMAND, arguments_sha256=digest(args),
                request_identity_sha256=digest(self._bridge._identity(args)),
                release_id=self._release[0], release_sha256=self._release[1],
                configuration_sha256=self._ordinary._assembly._configuration_sha256,
                status="not_observed" if original is None else "committed",
                request_hash=None if original is None else original["request_hash"],
                result=None if original is None else original["result"],
                committed_head=None if original is None else original["result"]["head"],
                observed_head=head, historical_receipt=True, current_scientific_usability=None,
                read_only=True, resend_authorized=False)

    def execute(self, command):
        self._check()
        if type(command) is not dict or command.get("type") != COMMAND:
            return self._original.execute(command)
        def publish():
            # Exactly one original call. If response/receipt collection fails,
            # the caller retains uncertainty; this mount never retries it.
            self._scientific.execute(command)
            return self._receipt_for(command)
        return self._ordinary._safe(publish)

    def command_receipt_for(self, command):
        self._check()
        if type(command) is dict and command.get("type") == COMMAND:
            return self._ordinary._safe(self._receipt_for, command)
        return self._original.command_receipt_for(command)

    def command_receipt(self, command_id, request_hash):
        self._check()
        return self._original.command_receipt(command_id, request_hash)

    def evidence(self, sha256):
        self._check()
        return self._original.evidence(sha256)

    def visible_reply(self, outcome_id):
        self._check()
        return self._original.visible_reply(outcome_id)

    def request_context(self, execution_id, attempt_id, request_sha256, expected_head):
        self._check()
        return self._original.request_context(execution_id, attempt_id, request_sha256, expected_head)
