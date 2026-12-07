"""Owner-scoped closed command surface; remote waits never own the DB writer."""
import hashlib
import json
from pathlib import Path

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .human_session_service_v1 import HumanSessionCommandService, KINDS
from .human_inbox_v1 import HumanInbox
from .human_initial_input_v1 import OWNER, INTENT
from .onesesh_composition_v2 import OneSeshCompositionV2
from .provider_execution import EXECUTION_PREFIX
from .runtime import Runtime
from .service import CommandService

RELEASE = "onesesh.command_service.release.v1:"
COMMAND = "onesesh.command_service.command.v1:"
SAFE_OWNER = frozenset({"create_question", "create_branch", "pause"})
FIELDS = {
    "lab_enqueue": {"item_id", "message_id"},
    "lab_reserve": {"item_id", "destination_id", "route_name", "capabilities", "evidence", "allowance"},
    "lab_start": {"item_id"},
    "lab_append": {"item_id", "destination_id", "expected_destination_version"},
    "lab_prepare": {"destination_id", "policy_id", "expected_version", "max_output_tokens"},
    "lab_bind": {"item_id", "execution_id", "attempt_id"},
    "lab_dispatch": {"execution_id", "policy_sha256", "allow_send"},
    "lab_collect": {"execution_id"},
    "lab_acknowledge": {"item_id", "outcome_id"},
}


class _OwnerRuntime(Runtime):
    """Per-call writer guard for the original closed owner handlers."""
    def __init__(self, service):
        super().__init__(service._coordinator.root)
        self.service = service

    def _mutate(self, kind, payload, action, **kwargs):
        command_id = kwargs.get("command_id")
        require(isinstance(command_id, str) and bool(command_id), "Owner command identity required")
        def guarded(c):
            self.service._release(c)
            require(self._meta(c, COMMAND + digest(command_id)) is None,
                    "Command ID already belongs to the lab command journal")
            return action(c)
        return self.service._coordinator._mutate(kind, payload, guarded, **kwargs)


class _ClosedOwnerCommands(CommandService):
    """Use original validators without exact-type legacy auto-routing."""
    pass


class OneSeshCommandService(HumanSessionCommandService):
    """Mount only behind the existing authenticated owner transport, never public."""
    def __init__(self, composition, *, session_id, release_id, release_sha256):
        require(type(composition) is OneSeshCompositionV2, "Exact v2 continuation composition required")
        require_digest(release_sha256)
        super().__init__(composition._graph.runtime, session_id=session_id)
        self._composition = composition
        self._service_release_id, self._service_release_sha256 = release_id, release_sha256

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**OneSeshCompositionV2.source_fingerprints(), **HumanSessionCommandService.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in (
                "onesesh_command_service_v1.py", "human_session_service_v1.py", "investigation_modes_v1.py",
                "investigator_plan_admission_v1.py", "result_arrivals_v1.py")}}

    @staticmethod
    def install_service_release(composition, release_id, *, session_id, source_sha256, expected_head, command_id):
        require(type(composition) is OneSeshCompositionV2, "Exact composition required")
        require_digest(expected_head)
        runtime = composition._graph.runtime
        body = dict(schema_version=1, release_id=release_id, session_id=session_id, source_sha256=source_sha256,
            composition_release_id=composition._release_id, composition_release_sha256=composition._release_sha256)
        def action(c):
            require(source_sha256 == OneSeshCommandService.source_fingerprints(), "Exact service source pins required")
            composition._validated(c)
            old = runtime._meta(c, RELEASE + release_id)
            require(old is None or old == body, "Immutable service release required")
            c.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(body).decode()))
            return dict(release_id=release_id, release_sha256=digest(body), dispatch_authorized=False)
        return runtime._mutate("onesesh_service.release_installed", body, action, expected_head=expected_head, command_id=command_id)

    def _historical_release(self, c):
        body = self._coordinator._meta(c, RELEASE + self._service_release_id)
        require(body is not None and digest(body) == self._service_release_sha256
                and body["session_id"] == self.session_id
                and body["composition_release_id"] == self._composition._release_id
                and body["composition_release_sha256"] == self._composition._release_sha256, "Service release missing or changed")
        return body

    def snapshot(self):
        # Static API support, not per-branch permission, readiness or authority.
        return {**super().snapshot(), "supported_owner_commands": sorted(set(KINDS) | SAFE_OWNER)}

    def _release(self, c):
        body = self._historical_release(c)
        require(body["source_sha256"] == self.source_fingerprints(), "Service source changed")
        self._composition._validated(c)

    def _command(self, command):
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"}, "Exact command envelope required")
        require(type(command["command_id"]) is str and 1 <= len(command["command_id"]) <= 200, "Bounded command ID required")
        require_digest(command["expected_head"])
        require(command["type"] in FIELDS and type(command["payload"]) is dict
                and set(command["payload"]) == FIELDS[command["type"]], "Closed lab command payload required")
        # Cap retained/hash-processing work and reject non-JSON values.
        require(len(canonical_json(command)) <= 262144, "Bounded command payload required")
        return digest(dict(session_id=self.session_id, type=command["type"], payload=command["payload"]))

    def _owned_item(self, c, item_id):
        item = HumanInbox(self._coordinator)._load(c, item_id)
        require(item["source"]["session_id"] == self.session_id, "Input belongs to another owner session")
        return item

    def _owned_destination(self, c, destination):
        item_id = self._coordinator._meta(c, OWNER + destination)
        require(isinstance(item_id, str), "Destination has no initial owner binding")
        self._owned_item(c, item_id)

    def _owned_execution(self, c, execution):
        binding = self._coordinator._meta(c, EXECUTION_PREFIX + execution)
        require(binding is not None, "Unknown provider execution")
        self._owned_destination(c, binding["session_id"])

    def _authorize(self, c, kind, p):
        if kind == "lab_collect":
            self._historical_release(c)
        else:
            self._release(c)
        if kind == "lab_enqueue": return
        if "item_id" in p: self._owned_item(c, p["item_id"])
        if kind in {"lab_append", "lab_prepare"}: self._owned_destination(c, p["destination_id"])
        if "execution_id" in p: self._owned_execution(c, p["execution_id"])
        if kind == "lab_start":
            intent = self._coordinator._meta(c, INTENT + p["item_id"])
            require(intent is not None, "Initial reservation required")
            self._owned_destination(c, intent["destination_id"])

    def _receipt(self, row):
        return dict(command_id=row["command_id"], request_hash=row["request_hash"], status=row["status"],
                    result=row.get("result"), resend_authorized=False, read_only=True)

    def command_receipt_for(self, command):
        if type(command) is dict and command.get("type") in set(KINDS) | SAFE_OWNER:
            return super().command_receipt_for(command)
        request_hash = self._command(command)
        with self._coordinator._read() as c:
            row = self._coordinator._meta(c, COMMAND + digest(command["command_id"]))
            if row is None:
                return dict(command_id=command["command_id"], request_hash=request_hash, status="not_observed", resend_authorized=False, read_only=True)
            require(row["session_id"] == self.session_id and row["request_hash"] == request_hash, "Command identity belongs to another request")
            return self._receipt(row)

    def command_receipt(self, command_id, request_hash):
        require(type(command_id) is str and 1 <= len(command_id) <= 200 and command_id.strip(), "Bounded command identity required")
        require_digest(request_hash)
        with self._coordinator._read() as c:
            row = self._coordinator._meta(c, COMMAND + digest(command_id))
            if row is not None:
                require(row["session_id"] == self.session_id and row["request_hash"] == request_hash,
                        "Command identity belongs to another owner/request")
                return self._receipt(row)
        return super().command_receipt(command_id, request_hash)

    def _invoke(self, command, token):
        p, kind = command["payload"], command["type"]
        head = self._coordinator.snapshot()["head"]
        kw = dict(expected_head=head, command_id="onesesh-inner:" + token)
        facade = self._composition
        if kind == "lab_enqueue": return HumanInbox(self._coordinator).enqueue(p["item_id"], self.session_id, p["message_id"], **kw)
        if kind == "lab_reserve": return facade.reserve(**p, **kw)
        if kind == "lab_start": return facade.start(p["item_id"])
        if kind == "lab_append": return facade.append(**p, **kw)
        if kind == "lab_prepare":
            return facade.prepare(p["destination_id"], p["policy_id"], expected_version=p["expected_version"], max_output_tokens=p["max_output_tokens"], **kw)
        if kind == "lab_bind": return facade.bind(**p, **kw)
        if kind == "lab_dispatch": return facade.dispatch(**p)
        if kind == "lab_collect": return facade.collect(p["execution_id"])
        if kind == "lab_acknowledge": return facade.acknowledge(**p, **kw)
        raise ContractError("Unsupported command")

    def execute(self, command):
        if type(command) is dict and command.get("type") in set(KINDS) | SAFE_OWNER:
            with self._coordinator._read() as c: self._release(c)
            guarded = _OwnerRuntime(self)
            if command["type"] in KINDS:
                return self._human(command, guarded)
            return _ClosedOwnerCommands(guarded).execute(command)
        request_hash = self._command(command)  # All raw experiment/general commands rejected.
        token = digest(dict(command_id=command["command_id"], request_hash=request_hash))
        key = COMMAND + digest(command["command_id"])
        with self._coordinator._read() as c:
            old = self._coordinator._meta(c, key)
            if old is not None:
                require(old["session_id"] == self.session_id and old["request_hash"] == request_hash, "Command ID reused for another request")
                return self._receipt(old)
        claimed = False
        def accept(c):
            nonlocal claimed
            self._authorize(c, command["type"], command["payload"])
            require(c.execute("SELECT 1 FROM commands WHERE id=?", (command["command_id"],)).fetchone() is None,
                    "Command ID already belongs to an original coordinator command")
            old = self._coordinator._meta(c, key)
            if old is not None:
                require(old["session_id"] == self.session_id and old["request_hash"] == request_hash, "Command ID reused for another request")
                return self._receipt(old)
            row = dict(session_id=self.session_id, command_id=command["command_id"], request_hash=request_hash,
                       status="consumed_unresolved", result=None)
            c.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(row).decode()))
            claimed = True
            return self._receipt(row)
        # Fresh audit command; stable service journal, not automatic operation replay.
        retained = self._coordinator._mutate("onesesh_service.command_consumed",
            dict(command_id=command["command_id"], request_hash=request_hash, session_id=self.session_id), accept,
            expected_head=command["expected_head"], command_id=None)
        if not claimed: return retained
        try:
            result = self._invoke(command, token)
        except Exception:
            # Never expose exception text/private values; obligation remains inspectable.
            return dict(command_id=command["command_id"], request_hash=request_hash, status="consumed_unresolved",
                        result=None, resend_authorized=False, read_only=False)
        def complete(c):
            row = self._coordinator._meta(c, key)
            require(row is not None and row["request_hash"] == request_hash and row["status"] == "consumed_unresolved", "Consumed command identity changed")
            row.update(status="completed", result=result)
            c.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(row).decode(), key))
            return self._receipt(row)
        return self._coordinator._mutate("onesesh_service.command_completed", dict(command_id=command["command_id"], request_hash=request_hash),
            complete, expected_head=None, command_id="onesesh-complete:" + token)
