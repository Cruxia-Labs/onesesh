"""Explicit fixed-role successor of the original owner operating surface.

No raw graph-command fallback and no synchronous provider/Modal dispatch route.
The existing authenticated transport and ordered queue lifecycle remain external.
"""
import hmac
from pathlib import Path

from .contracts import Conflict, ContractError, require, require_digest
from .human_session_service_v1 import KINDS
from .onesesh_assembly_v1 import OneSeshAssembly
from .onesesh_command_service_v1 import SAFE_OWNER
from .onesesh_command_service_v3 import OneSeshCommandServiceV3
from .research_operating_queue_v4 import ResearchOperatingQueueV4
from .source_phase import NOFOLLOW, source_map
from .onesesh_visible_replies_v1 import OneSeshVisibleReplies

OPERATING = frozenset({"operating_enqueue", "operating_status", "operating_register_document"})
HUMAN = frozenset(KINDS) | SAFE_OWNER
# This one original owner-journal operation only records an existing message
# occurrence. It cannot create an investigator, prepare a request or send work.
# Keep it responsive while the background queue is waiting on remote work.
OWNER_INPUT = frozenset({"lab_enqueue"})


class OneSeshOperatingServiceV3:
    __slots__ = ("_assembly", "_human", "_queue", "_director_token", "runtime")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable operating service")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed operating service")

    @staticmethod
    def source_fingerprints():
        """Complete local deployment inventory; not installed authority."""
        result = dict(ResearchOperatingQueueV4.source_fingerprints())
        maps = [OneSeshAssembly.source_fingerprints(), OneSeshCommandServiceV3.source_fingerprints(),
                source_map(Path(__file__).parent, ("onesesh_operating_service_v3.py",
                    "onesesh_visible_replies_v1.py", "source_phase.py"), policy=NOFOLLOW)]
        for mapping in maps:
            for name, sha in mapping.items():
                name = name if name.startswith(("src/", "deploy/")) else "src/research_lab/" + name
                require(name not in result or result[name] == sha, "Conflicting operating-service source closure")
                result[name] = sha
        return result

    def __init__(self, assembly, human, operating, *, director_token):
        require(type(assembly) is OneSeshAssembly and type(human) is OneSeshCommandServiceV3
                and type(operating) is ResearchOperatingQueueV4
                and operating._assembly is assembly and operating._graph is assembly._graph
                and operating.runtime is assembly._graph.runtime is human._coordinator
                and human._composition is assembly._worker
                and human.session_id == assembly.configuration()["human_session_id"],
                "Exact same-graph owner service and operating queue required")
        require(type(director_token) is str and 32 <= len(director_token) <= 4096
                and all(33 <= ord(c) <= 126 for c in director_token), "Explicit private director credential required")
        for name, value in dict(_assembly=assembly, _human=human, _queue=operating,
                                _director_token=director_token, runtime=operating.runtime).items():
            object.__setattr__(self, name, value)

    @staticmethod
    def _safe(call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except Conflict:
            raise Conflict("Operating request conflicts with retained state") from None
        except Exception:
            raise ContractError("Operating request refused or outcome unavailable") from None

    def snapshot(self):
        # Separate queue observation, not a false single-head queue snapshot.
        base = self._human.snapshot()
        replies = self._safe(OneSeshVisibleReplies(self._assembly).snapshot, self._human.session_id)
        if replies["head"] != base["head"]:
            raise Conflict("Conversation changed during read; refresh the snapshot")
        return {**base, "human_replies": replies, "operating_queue": self._safe(self._queue.snapshot),
                "background_work_via": "operating_enqueue"}

    def visible_reply(self, outcome_id):
        # Scope comes from the installed owner service, never a URL/session hint.
        return self._safe(OneSeshVisibleReplies(self._assembly).text, self._human.session_id, outcome_id)

    def evidence(self, sha256):
        return self._human.evidence(sha256)

    def command_receipt(self, command_id, request_hash):
        # The human facade resolves its private journal and original SQL commands.
        return self._human.command_receipt(command_id, request_hash)

    def _director_command(self, command):
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"}
                and command["type"] == "operating_register_document", "Closed director envelope required")
        p = command["payload"]
        require(type(p) is dict and set(p) == {"director_token", "document"}
                and type(p["document"]) is dict and type(p["director_token"]) is str
                and hmac.compare_digest(self._director_token, p["director_token"]), "Director authentication required")
        return {**command, "payload": {"document": p["document"]}}

    def command_receipt_for(self, command):
        require(type(command) is dict, "Closed owner command required")
        kind = command.get("type")
        if kind in HUMAN | OWNER_INPUT:
            return self._human.command_receipt_for(command)
        if kind == "operating_register_document":
            return self._safe(self._queue.command_receipt_for, self._director_command(command))
        require(kind == "operating_enqueue", "Unsupported receipt request")
        return self._safe(self._queue.command_receipt_for, command)

    def execute(self, command):
        require(type(command) is dict, "Closed owner command required")
        if command.get("type") in HUMAN | OWNER_INPUT:
            if command.get("type") in OWNER_INPUT:
                with self.runtime._read() as c:
                    self._assembly._validated(c)
            return self._human.execute(command)
        require(command.get("type") in OPERATING, "Background work requires durable queue admission")
        return self._safe(self._execute_operating, command)

    def _execute_operating(self, command):
        require(set(command) == {"command_id", "expected_head", "type", "payload"}
                and type(command["command_id"]) is str and 1 <= len(command["command_id"]) <= 120,
                "Exact operating command envelope required")
        require_digest(command["expected_head"])
        p = command["payload"]
        require(type(p) is dict, "Exact operating payload required")
        if command["type"] == "operating_register_document":
            return self._queue.register_document(self._director_command(command)["payload"]["document"],
                expected_head=command["expected_head"], command_id=command["command_id"])
        if command["type"] == "operating_status":
            require(set(p) == {"item_id"}, "Exact queue status payload required")
            return self._queue.status(p["item_id"])
        require(set(p) == {"item_id", "operation", "arguments", "after"} and type(p["after"]) is list,
                "Exact queue admission payload required")
        return self._queue.enqueue(p["item_id"], p["operation"], p["arguments"], after=p["after"],
            expected_head=command["expected_head"], command_id=command["command_id"])
