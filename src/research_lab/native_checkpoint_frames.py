"""Verify and carry one fixed native sandbox phase for a Rust-owned permit."""

import asyncio
from threading import Lock
import time

from . import rust_modal_sandbox_rpc_v1 as ipc
from .contracts import digest, require, require_digest
from .modal_rpc import _id
from .native_checkpoint_sandbox import bootstrap_original, create_original, reference
from .rust_modal_sidecar_v1 import _close_client

PHASE_METHODS = {"create": "SandboxCreate", "bootstrap": "SandboxStdinWrite",
                 "task": "SandboxGetTaskId", "status": "SandboxWait"}

def verify_consumption(consumption, phase, ticket, wire, packet=None):
    """Join the authenticated coordinator receipt to its original command."""
    require(isinstance(consumption, dict) and set(consumption) == {"command", "receipt"},
            "Original Rust command and receipt required")
    command, receipt = consumption["command"], consumption["receipt"]
    require(isinstance(command, dict) and set(command) == {
                "schema_version", "command_id", "expected_head", "preconditions", "type", "payload"}
            and command["schema_version"] == 2
            and isinstance(receipt, dict) and set(receipt) == {
                "command_id", "request_hash", "sequence", "head", "outcome"}
            and type(receipt["sequence"]) is int and receipt["sequence"] > 0
            and command["command_id"] == receipt["command_id"] and digest(command) == receipt["request_hash"],
            "Rust consumption receipt does not bind the original command")
    require_digest(receipt["head"])
    attempt = ticket["attempt_id"]
    if phase == "bootstrap":
        require(packet is not None and command["type"] == "remote_sandbox.bootstrap_consume"
                and command["payload"] == {"attempt_id": attempt, "prepared_sha256": ipc.sha(wire),
                                           "payload_sha256": ipc.sha(packet)}
                and receipt["outcome"] == {"attempt_id": attempt, "phase": "bootstrap",
                                           "consumed": True, "resend_permitted": False},
                "Exact consumed bootstrap effect required")
    else:
        worker = ticket["worker_id"]
        require(command["type"] == "attempt.consume_start"
                and command["payload"] == {"attempt_id": attempt, "worker_id": worker}
                and receipt["outcome"] == {"attempt_id": attempt, "worker_id": worker, "status": "start_consumed",
                                           "dispatch_authorized": False, "external_outcome": "unresolved"},
                "Exact original create consumption required")
    return receipt


def validate_frame(raw, *, spec, ticket, deployment, consumption, create=None, task=None):
    """Decode the existing IPC envelope with the exact native worker profile.

    The installed caller must obtain the consumption receipt and phase rows
    from the Rust authority. This verifier does not issue a permit or an RPC.
    """
    frame, wire = ipc.request(raw)
    phase = frame["phase"]
    require(phase in PHASE_METHODS
            and all(frame[key] == ticket[key] for key in ("authority_generation", "attempt_id", "worker_id")),
            "Native frame does not match the original consumption")
    create_wire = create_original(spec, ticket, deployment)
    original = ticket["consumption_command_id"]
    if phase != "bootstrap":
        require(frame["consumption_command_id"] == original, "Original create consumption required")
    if phase == "create":
        require(create is None and task is None and wire == create_wire, "Native create bytes or phase differ")
        receipt = verify_consumption(consumption, phase, ticket, wire)
    else:
        require(create is not None and create["attempt_id"] == ticket["attempt_id"]
                and create["phase"] == "create" and create["state"] == "created" and create["on_time"] is True
                and create["prepared"] == reference(create_wire) and create["consumption_command_id"] == original,
                "Original accepted native create required")
        sandbox = _id(create["sandbox_id"], "sb")
        if phase == "bootstrap":
            require(task is not None, "Original native task required")
            packet, expected = bootstrap_original(spec, ticket, deployment, create=create, task=task)
            receipt = verify_consumption(consumption, phase, ticket, wire, packet)
            require(receipt["command_id"] != original and receipt["sequence"] > create["consumption_sequence"],
                    "Separate original bootstrap consumption required")
        else:
            receipt = verify_consumption(consumption, phase, ticket, wire)
            require(receipt["sequence"] == create["consumption_sequence"], "Native create sequence differs")
            expected = ipc.prepare_read(phase, sandbox)
        require(wire == expected, "Native sandbox protobuf differs from the selected phase")
    require(frame["consumption_command_id"] == receipt["command_id"]
            and frame["consumption_sequence"] == receipt["sequence"], "Native frame receipt position differs")
    return frame, wire


def check_client_selection(config, factory, deadline):
    config.validate()
    ipc.need(type(deadline) is int and 0 < deadline - time.monotonic_ns() <= ipc.MAX_LEASE_NS, "expired")
    ipc.need(config.source_sha256 == ipc.source_hashes(), "source_mismatch")
    ipc.need(config.expected_workspace_id is not None
             and ipc.client_reference(factory.token_id) == config.expected_client_reference_sha256,
             "workspace_mismatch")


async def check_workspace(config, factory, client, api, deadline, original):
    token_info = await ipc._one(client, api, "TokenInfoGet", api.TokenInfoGetRequest(), deadline, original)
    identity = token_info.WhichOneof("identity")
    owner = (token_info.user_identity.user_id if identity == "user_identity" else
             token_info.service_user_identity.service_user_id if identity == "service_user_identity" else None)
    ipc.need(token_info.token_id == factory.token_id
             and token_info.workspace_id == config.expected_workspace_id
             and token_info.workspace_name == config.expected_workspace_name
             and ipc.identifier(owner)
             and (not token_info.HasField("expires_at") or token_info.expires_at.seconds == 0
                  or token_info.expires_at.seconds > time.time()), "workspace_mismatch")


def check_deployment(config, deployment):
    require(config.expected_workspace_id == deployment["workspace_id"]
            and config.app_id == deployment["app_id"] and config.image_id == deployment["image_id"]
            and config.image_manifest_sha256 == deployment["image_manifest_sha256"], "Selected native deployment differs")


class NativePhaseExchange:
    """A private adapter capability constructed from one original Rust permit.

    Rust owns durable consumption. This instance refuses a second invocation
    within the process and never resolves an uncertain effect by resending.
    """

    def __init__(self, config, factory, frame_raw, *, spec, ticket, deployment, consumption, create=None, task=None):
        check_deployment(config, deployment)
        self._frame, self._wire = validate_frame(frame_raw, spec=spec, ticket=ticket, deployment=deployment,
                                                 consumption=consumption, create=create, task=task)
        self._config, self._factory = config, factory
        self._frame_digest = ipc.sha(frame_raw)
        self._deployment_digest = ticket["deployment_sha256"]
        self._used = False
        self._lock = Lock()

    async def invoke(self):
        with self._lock:
            require(not self._used, "Native phase already used")
            self._used = True
        frame = self._frame
        deadline = frame["deadline_monotonic_ns"]
        phase = frame["phase"]
        method = PHASE_METHODS[phase]
        check_client_selection(self._config, self._factory, deadline)
        client, account, original = None, {}, {}
        state, sandbox, task, status, exit_code = ("unknown", None, None, None, None)
        reason = "rpc_unknown"
        try:
            async with asyncio.timeout_at(deadline / 1e9):
                client, api = await self._factory.open()
                request = getattr(api, method + "Request").FromString(self._wire)
                await check_workspace(self._config, self._factory, client, api, deadline, account)
                response = await ipc._one(client, api, method, request, deadline, original)
                state, sandbox, task, status, exit_code = ipc._projection(phase, response, request, api)
                reason = state
        except ipc.SandboxRefusal as failure:
            if str(failure) in ipc.REASONS:
                reason = str(failure)
        except (Exception, asyncio.CancelledError):
            pass
        finally:
            if client is not None and not await _close_client(client):
                state, reason = "unknown", "cleanup_unknown"
        if time.monotonic_ns() >= deadline:
            state, reason = "unknown", "expired"
        if state == "unknown":
            sandbox, task, status, exit_code = None, None, None, None
        return {
            "schema": "native-checkpoint-phase-original/1", "phase": phase,
            "frame_sha256": self._frame_digest, "deployment_sha256": self._deployment_digest,
            "state": state, "reason": reason, "sandbox_id": sandbox, "task_id": task,
            "provider_status": status, "exit_code": exit_code, "account": account, "operation": original,
        }
