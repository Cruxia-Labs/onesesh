"""Explicit owner-only session facade over the existing authenticated transport.

Not an investigator endpoint: possession of this service's owner credential permits
reading its configured human transcript. No automatic provider delivery or send.
"""
from .contracts import Conflict, ContractError, digest, require, require_digest
from .human_sessions_v1 import HumanSessionStore, PREFIX, _identifier
from .investigation_modes_v1 import ModeStore, _state
from .recovery_service import RecoveryCommandService
from .runtime import Runtime
from .result_arrivals_v1 import ResultArrivalStore

KINDS = {"human_start": "human_session.started",
         "human_message": "human_session.message_appended",
         "human_focus": "human_session.focus_changed",
         "human_accept_plan": "investigation.plan_accepted.v1",
         "human_mode": "investigation.mode_changed.v1",
         "human_result_seen": "human_session.result_seen.v1"}


class HumanSessionCommandService(RecoveryCommandService):
    def __init__(self, runtime, *, session_id):
        _identifier(session_id, "session_id")
        super().__init__(runtime)
        self.session_id = session_id

    def snapshot(self):
        base = super().snapshot()
        with self.runtime._read() as connection:
            head = self.runtime._head(connection)
            exists = self.runtime._meta(connection, PREFIX + self.session_id) is not None
            human = ({**HumanSessionStore(self.runtime)._load(connection, self.session_id),
                      "head": head, "read_only": True} if exists else None)
            modes = [_state(connection, branch["id"]) for branch in base["branches"]] if base["head"] == head else []
        if base["head"] != head:
            raise Conflict("Snapshot changed during read; request a fresh snapshot")
        results = ResultArrivalStore(self.runtime).read(self.session_id) if human is not None else None
        if results is not None and results["head"] != head:
            raise Conflict("Result inbox changed during read; request a fresh snapshot")
        return {**base, "human_session": human, "configured_human_session_id": self.session_id,
                "investigation_modes": modes, "human_results": results}

    def _human(self, command, runtime):
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"},
                "Exact owner command envelope required")
        require(type(command["command_id"]) is str and 1 <= len(command["command_id"]) <= 200
                and command["command_id"].strip(), "Bounded command identity required")
        require_digest(command["expected_head"])
        p = command["payload"]
        require(type(p) is dict, "Exact owner payload required")
        store = HumanSessionStore(runtime)
        kw = dict(expected_head=command["expected_head"], command_id=command["command_id"])
        match command["type"]:
            case "human_start":
                require(not p, "Start takes no payload; session is configured by the owner service")
                return store.start(self.session_id, **kw)
            case "human_message":
                require(set(p) == {"message_id", "text", "expected_version"}, "Exact message payload required")
                return store.append_message(self.session_id, **p, **kw)
            case "human_focus":
                require(set(p) == {"branch_id", "expected_version"}, "Exact focus payload required")
                return store.set_focus(self.session_id, p["branch_id"], expected_version=p["expected_version"], **kw)
            case "human_accept_plan":
                require(set(p) == {"branch_id", "plan", "expected_version"}, "Exact accepted plan payload required")
                _identifier(p["branch_id"], "branch_id")
                return ModeStore(runtime).accept_plan(**p, **kw)
            case "human_mode":
                require(set(p) == {"branch_id", "mode", "expected_version"}, "Exact mode payload required")
                _identifier(p["branch_id"], "branch_id")
                return ModeStore(runtime).set_mode(**p, **kw)
            case "human_result_seen":
                require(set(p) == {"outcome_id"}, "Exact result acknowledgement payload required")
                return ResultArrivalStore(runtime).mark_seen(self.session_id, p["outcome_id"], **kw)
            case _:
                raise ContractError("Unknown human command")

    def execute(self, command):
        if type(command) is dict and command.get("type") in KINDS:
            return self._human(command, self.runtime)
        # This new surface cannot submit unbound experiments while the new mode
        # and plan gate is not yet integrated. Existing service is unchanged.
        if type(command) is dict and command.get("type") == "propose_experiment":
            raise ContractError("1sesh experiment submission requires the qualified mode/plan gate")
        return super().execute(command)

    def command_receipt_for(self, command):
        if type(command) is not dict or command.get("type") not in KINDS:
            return super().command_receipt_for(command)
        expected = KINDS[command["type"]]

        class Projection(Runtime):
            def __init__(self):
                pass

            def _mutate(self, kind, payload, action, **kwargs):
                require(kind == expected, "Unexpected human command projection")
                return digest({"kind": kind, "payload": payload})

            def _read(self):
                raise ContractError("Receipt projection cannot read state")

        request_hash = self._human(command, Projection())
        return self.command_receipt(command["command_id"], request_hash)
