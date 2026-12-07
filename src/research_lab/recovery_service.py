"""Ownership-aware public commands with a separately pinned recovery rebind.

This is compatible with service.make_server, not a new transport. Public commands
cannot install authority/releases, resolve rejection evidence, bill, settle,
dispatch, supply callbacks or read private continuation. The privately resolved
same-session request can only be rebound through an exact installed service and
recovery release. Generic Runtime remains trusted private coordinator authority.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .investigators import _identifier
from .provider_execution import EXECUTION_PREFIX, ProviderExecutor
from .provider_recovery import (ACTIVE, BINDING, SESSION, RecoveryProviderExecutor,
                                _cas, _insert)
from .runtime import Runtime
from .service import CommandService

SERVICE_RELEASE = "provider.recovery.service.release:"
PREPARE = "prepare_provider_recovery"
PIN_FIELDS = {"service_release_id", "service_release_sha256", "recovery_release_id", "recovery_release_sha256"}
PREPARE_FIELDS = PIN_FIELDS | {"execution_id", "rejected_attempt_id", "expected_version", "reason"}
PROVIDER_SPEC_FIELDS = {"session_id", "session_version", "request_sha256", "continuation_format", "release_source_digest"}


def _generic_recovery_allowed(runtime, connection, execution_id):
    run = runtime._row(connection, "executions", execution_id)
    spec_row = connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
    require(spec_row is not None and len(spec_row[0]) <= 1024 * 1024, "Bounded exact execution specification required")
    spec = json.loads(spec_row[0])
    require(type(spec) is dict, "Exact execution specification required")
    owned = (run["resource"] == "investigator" or spec.get("kind") == "investigator_provider"
             or bool(PROVIDER_SPEC_FIELDS & spec.keys())
             or connection.execute("SELECT 1 FROM meta WHERE key IN (?,?)", (EXECUTION_PREFIX + execution_id, ACTIVE + execution_id)).fetchone()
             or connection.execute("SELECT 1 FROM attempts a JOIN meta m ON m.key=? || a.id WHERE a.execution_id=? LIMIT 1",
                                   (BINDING, execution_id)).fetchone()
             or (run["investigator_id"] is not None and connection.execute("SELECT 1 FROM meta WHERE key=?", (SESSION + run["investigator_id"],)).fetchone()))
    require(not owned, "Provider/recovery-owned executions require the qualified coordinator recovery route")


def _public_submission_allowed(payload):
    spec = payload["spec"]
    require(type(spec) is dict, "Public experiment specification must be an object")
    require(payload["resource"] != "investigator" and spec.get("kind") != "investigator_provider"
            and not (PROVIDER_SPEC_FIELDS & spec.keys())
            and payload["investigator_id"] is None and payload["tool_call_id"] is None,
            "Provider/session/tool ownership is reserved to the private coordinator, not public proposals")


class _OwnershipRuntime(Runtime):
    """A service-local adapter; no mutation of a shared Runtime instance."""
    def __init__(self, runtime):
        super().__init__(runtime.root)

    def _guard(self, connection, kind, payload):
        if kind == "recovery.authorized":
            _generic_recovery_allowed(self, connection, payload["execution_id"])
        elif kind == "execution.submitted":
            _public_submission_allowed(payload)

    def _mutate(self, kind, payload, action, **kwargs):
        if kind not in {"recovery.authorized", "execution.submitted"}:
            return super()._mutate(kind, payload, action, **kwargs)
        # Preflight also refuses unsafe historical generic-command replay. The
        # SAME writer guard below is authoritative for every new effect/dedup.
        with self._read() as connection:
            self._guard(connection, kind, payload)
        def guarded(connection):
            self._guard(connection, kind, payload)
            return action(connection)
        return super()._mutate(kind, payload, guarded, **kwargs)


def _service_release(runtime, connection, pins):
    _identifier(pins["service_release_id"])
    _identifier(pins["recovery_release_id"])
    require_digest(pins["service_release_sha256"])
    require_digest(pins["recovery_release_sha256"])
    release = ProviderExecutor._meta(connection, SERVICE_RELEASE + pins["service_release_id"])
    require(release is not None and digest(release) == pins["service_release_sha256"], "Exact privately installed service release required")
    expected = dict(schema_version=1, service_release_id=pins["service_release_id"],
        source_sha256=RecoveryCommandService.source_fingerprints(), recovery_release_id=pins["recovery_release_id"],
        recovery_release_sha256=pins["recovery_release_sha256"], public_command=PREPARE,
        authority_installation_exposed=False, dispatch_exposed=False)
    require(release == expected, "Service source, entrypoint or recovery release changed")
    RecoveryProviderExecutor(runtime)._release(connection, pins["recovery_release_id"], pins["recovery_release_sha256"])
    return release


class _ServiceRebindRuntime(Runtime):
    """Exact per-call service identity checked inside the actual rebind writer."""
    def __init__(self, runtime, request):
        super().__init__(runtime.root)
        self.request = json.loads(canonical_json(request))

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "provider.recovery_prepared", "Service rebind cannot perform another mutation")
        pins = {key: self.request[key] for key in PIN_FIELDS}
        expected = {key: self.request[key] for key in PREPARE_FIELDS - PIN_FIELDS}
        require(payload == expected, "Exact service recovery payload required")
        def guarded(connection):
            _service_release(self, connection, pins)
            binding = RecoveryProviderExecutor(self)._binding(connection, payload["execution_id"], payload["rejected_attempt_id"])
            require(binding["recovery_release_id"] == pins["recovery_release_id"]
                    and binding["recovery_release_sha256"] == pins["recovery_release_sha256"], "Recovery attempt belongs to another released consumer")
            result = action(connection)
            require(result.get("dispatch_authorized") is False, "Service rebind cannot grant dispatch")
            return {**result, "service_release_id": pins["service_release_id"], "service_release_sha256": pins["service_release_sha256"]}
        # Release pins participate in replay identity, not just a pre-read check.
        return super()._mutate(kind, {**payload, "service_binding": pins}, guarded, **kwargs)


class RecoveryCommandService(CommandService):
    """Default public command facade; qualified retry rebind is explicit only."""
    def __init__(self, runtime):
        self._coordinator = runtime
        super().__init__(_OwnershipRuntime(runtime))

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return {**RecoveryProviderExecutor.source_fingerprints(), **{
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("cli.py", "service.py", "recovery_service.py")}}

    def install_release(self, service_release_id, *, source_sha256, recovery_release_id,
                        recovery_release_sha256, expected_head, command_id):
        """Trusted offline qualification only; deliberately not an HTTP command.

        This records reviewed exact code/recovery identities, never rejection or
        billing authority, transport permission, a pending binding or a grant.
        """
        _cas(expected_head, command_id)
        _identifier(service_release_id); _identifier(recovery_release_id)
        require_digest(recovery_release_sha256)
        require(type(source_sha256) is dict and source_sha256 == self.source_fingerprints(), "Exact reviewed service source map required")
        payload = dict(schema_version=1, service_release_id=service_release_id,
            source_sha256=json.loads(canonical_json(source_sha256)), recovery_release_id=recovery_release_id,
            recovery_release_sha256=recovery_release_sha256, public_command=PREPARE,
            authority_installation_exposed=False, dispatch_exposed=False)
        def action(connection):
            require(source_sha256 == self.source_fingerprints(), "Service source changed before qualification")
            RecoveryProviderExecutor(self._coordinator)._release(connection, recovery_release_id, recovery_release_sha256)
            _insert(connection, SERVICE_RELEASE + service_release_id, payload)
            return {"service_release_id": service_release_id, "service_release_sha256": digest(payload), "dispatch_authorized": False}
        return self._coordinator._mutate("provider.recovery_service_release_installed", payload, action,
            expected_head=expected_head, command_id=command_id)

    def execute(self, command):
        require(type(command) is dict and set(command) == {"command_id", "expected_head", "type", "payload"},
                "Command requires exact id, expected head, type and payload")
        require(type(command["command_id"]) is str and 0 < len(command["command_id"]) <= 200
                and bool(command["command_id"].strip()), "Bounded explicit command identity required")
        require_digest(command["expected_head"])
        require(type(command["payload"]) is dict, "Command payload must be an object")
        if command["type"] != PREPARE:
            return super().execute(command)
        payload = command["payload"]
        require(set(payload) == PREPARE_FIELDS, "Exact qualified provider recovery fields required")
        for field in ("execution_id", "rejected_attempt_id"):
            require(type(payload[field]) is str and 0 < len(payload[field]) <= 200 and bool(payload[field].strip()), "Bounded exact execution and attempt identities required")
        require(type(payload["expected_version"]) is int and payload["expected_version"] > 0, "Explicit current session version required")
        require(type(payload["reason"]) is str and 0 < len(payload["reason"]) <= 2000 and bool(payload["reason"].strip()), "Bounded explicit recovery reason required")
        pins = {key: payload[key] for key in PIN_FIELDS}
        with self._coordinator._read() as connection:
            _service_release(self._coordinator, connection, pins)
        scoped = _ServiceRebindRuntime(self._coordinator, payload)
        return RecoveryProviderExecutor(scoped).prepare_recovery(payload["execution_id"], payload["rejected_attempt_id"],
            reason=payload["reason"], expected_version=payload["expected_version"],
            expected_head=command["expected_head"], command_id=command["command_id"])
