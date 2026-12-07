"""Private, single-attempt Modal create receiver for the enrolled CPU calibration.

The Linux service supplies the held release, peer manager, SDK factory and open
private journal directory. The inherited socket handler obtains SO_PEERCRED and
verifies the actual coordinator through the service manager before reading a frame.
Only Rust's fresh committed StartPermit may send that frame. A receipt, a journal
entry or reopening this adapter never grants a new authority to invoke it.
"""

import asyncio
from dataclasses import dataclass
import os
import stat
import time

from . import catechism_calibration_contract as contract
from . import rust_modal_sandbox_rpc_v1 as rpc
from . import rust_modal_sidecar_v1 as custody
from .native_checkpoint_frames import check_client_selection, check_workspace, verify_consumption
from .rust_modal_sandbox_sidecar_v2 import ExchangeServer

FRAME = "catechism-calibration-sidecar-request/1"
SOURCE = "catechism-calibration-create-sender-selection/2"
REPLACEMENT_SOURCE = "catechism-calibration-create-sender-selection/3"
RESULT = "catechism-calibration-create-original/1"
LOOKUP = "catechism-calibration-create-lookup/1"
LOOKUP_RESULT = "catechism-calibration-create-lookup-result/1"
TICKET_FIELDS = (
    "authority_generation",
    "execution_id",
    "attempt_id",
    "worker_id",
    "consumption_command_id",
    "calibration_ticket_sha256",
    "specification_sha256",
    "instrument_sha256",
    "request_sha256",
)


@dataclass(frozen=True)
class Selection:
    release: bytes
    ticket_bytes: bytes
    wire: bytes
    expected_workspace_id: str
    expected_workspace_name: str
    expected_client_reference_sha256: str
    rpc_sources: tuple
    policy_id: str
    policy_intent_sha256: str
    policy_version: int
    journal_device: int
    journal_inode: int

    @property
    def source_sha256(self):
        return dict(self.rpc_sources)

    def validate(self):
        rpc.need(self.source_sha256 == rpc.source_hashes(), "source_mismatch")


def select(release, release_sha256, *, specification, instrument, request):
    """Select only private startup originals. Wire frames cannot alter this selection."""
    rpc.need(rpc.sha(release) == release_sha256)
    d = rpc.decode(release, 32768)
    replacement = d.get("schema") == REPLACEMENT_SOURCE
    rpc.need(
        rpc.record(d) == release
        and set(d)
        == ({
            "schema",
            "ticket",
            "expected_workspace_id",
            "expected_workspace_name",
            "expected_client_reference_sha256",
            "rpc_sources",
            "policy_id",
            "policy_intent_sha256",
            "policy_version",
            "journal_device",
            "journal_inode",
        } | ({"replacement"} if replacement else set()))
    )
    t = d["ticket"]
    rpc.need(
        d["schema"] in (SOURCE, REPLACEMENT_SOURCE)
        and type(t) is dict
        and set(t) == set(TICKET_FIELDS)
        and all(rpc.identifier(t[k]) for k in TICKET_FIELDS[:5])
        and all(rpc.digest(t[k]) for k in TICKET_FIELDS[5:])
        and t["consumption_command_id"] == "calibration-" + t["calibration_ticket_sha256"] + "-start"
        and rpc.identifier(d["expected_workspace_id"], "ac")
        and rpc.identifier(d["expected_workspace_name"])
        and rpc.digest(d["expected_client_reference_sha256"])
        and rpc.identifier(d["policy_id"])
        and rpc.digest(d["policy_intent_sha256"])
        and d["rpc_sources"] == rpc.source_hashes()
        and all(type(d[k]) is int and d[k] > 0 for k in ("policy_version", "journal_device", "journal_inode"))
    )
    request_doc = rpc.decode(request)
    contract.require_enrolled_worker(request_doc)
    if replacement:
        contract.verify_sender_replacement(d["replacement"], t, request_doc)
    else:
        rpc.need(request_doc["execution_id"] == t["execution_id"] and request_doc["attempt_id"] == t["attempt_id"])
    wire = contract.provider_bytes(
        specification, instrument, request, expected_hashes=tuple(t[k] for k in TICKET_FIELDS[-3:])
    )
    return Selection(
        release,
        rpc.record(t),
        wire,
        d["expected_workspace_id"],
        d["expected_workspace_name"],
        d["expected_client_reference_sha256"],
        tuple(sorted(d["rpc_sources"].items())),
        d["policy_id"],
        d["policy_intent_sha256"],
        d["policy_version"],
        d["journal_device"],
        d["journal_inode"],
    )


def _consumption(selected, original, ticket):
    command, receipt = original["command"], original["receipt"]
    outcome = dict(receipt["outcome"])
    rpc.need(
        outcome.pop("calibration_ticket_sha256", None) == ticket["calibration_ticket_sha256"]
        and command["command_id"] == ticket["consumption_command_id"]
        and command.get("expected_head") is None
        and outcome.get("dispatch_authorized") is False
    )
    marker = outcome.get("operating_policy_use")
    rpc.need(type(marker) is dict and rpc.digest(marker.get("policy_sha256")))
    expected = {
        "schema_version": 1,
        "policy_id": selected.policy_id,
        "policy_sha256": marker["policy_sha256"],
        "policy_current_version": selected.policy_version,
        **{k: ticket[k] for k in ("execution_id", "attempt_id", "worker_id", "consumption_command_id")},
    }
    rpc.need(rpc.record(outcome.pop("operating_policy_use", None)) == rpc.record(expected))
    # The base verifier expects the unextended outcome. Both removed members
    # were checked exactly above; it hashes the entire original command.
    verify_consumption(
        original | {"receipt": receipt | {"outcome": outcome}}, "create", ticket, selected.wire
    )
    return receipt


def policy_intent_sha256(policy):
    fields = dict(policy)
    for key in ("activation_sha256", "host_enrollment_sha256"):
        rpc.need(rpc.digest(fields.pop(key, None)))
    return rpc.sha(rpc.record({"schema":"catechism-calibration-policy-intent/1","policy_before_enrollment":fields}))


def _validate_frame(selected, raw):
    outer = rpc.decode(raw, 65536)
    rpc.need(
        rpc.record(outer) == raw
        and set(outer) == {"schema", "frame_base64", "ticket", "consumption", "create", "task", "policy_document"}
        and outer["schema"] == FRAME
        and outer["create"] is None
        and outer["task"] is None
        and rpc.record(outer["ticket"]) == selected.ticket_bytes
    )
    inner = rpc.unbase64(outer["frame_base64"], 32768)
    frame, wire = rpc.request(inner)
    ticket = outer["ticket"]
    rpc.need(
        rpc.record(frame) == inner
        and wire == selected.wire
        and frame["phase"] == "create"
        and all(
            frame[k] == ticket[k]
            for k in ("authority_generation", "attempt_id", "worker_id", "consumption_command_id")
        )
    )
    receipt = _consumption(selected, outer["consumption"], ticket)
    policy=outer["policy_document"]
    rpc.need(type(policy) is dict and policy.get("generation") == ticket["authority_generation"]
             and policy.get("policy_id") == selected.policy_id and rpc.digest(policy.get("activation_sha256"))
             and rpc.sha(rpc.record(policy)) == receipt["outcome"]["operating_policy_use"]["policy_sha256"]
             and policy_intent_sha256(policy) == selected.policy_intent_sha256)
    rpc.need(frame["consumption_sequence"] == receipt["sequence"])
    return frame, receipt


def _retain(fd, name, original):
    """Exclusive publication. Even an interrupted partial file consumes this name."""
    data = rpc.record(original)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=fd), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.fsync(fd)


class CalibrationCreateReceiver(ExchangeServer):
    """Use the standard held socket/manager lifecycle; implements a single create."""

    def __init__(self, prepared, selected, factory, manager, own, journal_dir_fd, cancelled=None):
        super().__init__(prepared, selected, factory, manager, own, cancelled)
        info = os.fstat(journal_dir_fd)
        rpc.need(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700
            and (info.st_dev, info.st_ino) == (selected.journal_device, selected.journal_inode)
        )
        self.journal_fd = os.dup(journal_dir_fd)

    async def close(self):
        try:
            await super().close()
        finally:
            if self.journal_fd is not None:
                os.close(self.journal_fd)
                self.journal_fd = None

    def lookup(self, raw):
        """Read the exact original for this one consumption from private local custody."""
        self.check()
        rpc.need(self.daemon is not None and self.peer is not None and self.peer[0] == self.daemon.main_pid)
        query = rpc.decode(raw, 65536)
        rpc.need(rpc.record(query) == raw
                 and set(query) == {"schema", "ticket", "consumption", "deadline_monotonic_ns"}
                 and query["schema"] == LOOKUP
                 and rpc.record(query["ticket"]) == self.rpc.ticket_bytes)
        deadline = query["deadline_monotonic_ns"]
        rpc.need(type(deadline) is int and 0 < deadline - time.monotonic_ns() <= 30_000_000_000)
        ticket = query["ticket"]
        receipt = _consumption(self.rpc, query["consumption"], ticket)
        reply = dict(schema=LOOKUP_RESULT, query_sha256=rpc.sha(raw), original=None, original_sha256=None)
        try:
            fd = os.open(ticket["attempt_id"] + ".result",
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=self.journal_fd)
        except FileNotFoundError:
            self.check()
            return reply
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            rpc.need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                     and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                     and 0 < info.st_size <= rpc.MAX_FRAME)
            data = f.read(info.st_size + 1)
            end = os.fstat(f.fileno())
            rpc.need(len(data) == info.st_size == end.st_size and info.st_ctime_ns == end.st_ctime_ns)
        original = rpc.decode(data)
        rpc.need(rpc.record(original) == data and original["schema"] == RESULT
                 and original["state"] in {"created", "unknown"}
                 and all(original[k] == ticket[k] for k in
                         ("authority_generation", "attempt_id", "execution_id", "calibration_ticket_sha256",
                          "consumption_command_id"))
                 and original["consumption_sequence"] == receipt["sequence"]
                 and original["consumption_head"] == receipt["head"]
                 and original["consumption_request_hash"] == receipt["request_hash"]
                 and original["policy_sha256"] == receipt["outcome"]["operating_policy_use"]["policy_sha256"]
                 and original["policy_intent_sha256"] == self.rpc.policy_intent_sha256
                 and original["selection_sha256"] == ticket["request_sha256"]
                 and original["sender_selection_sha256"] == rpc.sha(self.rpc.release)
                 and original["create_request_sha256"] == rpc.sha(self.rpc.wire)
                 and time.monotonic_ns() < deadline)
        self.check()
        reply.update(original=original, original_sha256=rpc.sha(data))
        return reply

    async def exchange(self, raw):
        self.check()
        rpc.need(self.daemon is not None and self.peer is not None and self.peer[0] == self.daemon.main_pid)
        frame, receipt = _validate_frame(self.rpc, raw)
        deadline = frame["deadline_monotonic_ns"]
        check_client_selection(self.rpc, self.factory, deadline)
        # No opaque token is returned here. Every process using this enrolled
        # directory competes for the same name, even with a fresh frame nonce.
        # Retain the exact provider request before opening any client.
        ticket = rpc.decode(self.rpc.ticket_bytes)
        binding = {
            "authority_generation": frame["authority_generation"],
            "attempt_id": frame["attempt_id"],
            "execution_id": ticket["execution_id"],
            "consumption_command_id": receipt["command_id"],
            "consumption_sequence": receipt["sequence"],
            "policy_sha256":receipt["outcome"]["operating_policy_use"]["policy_sha256"],
            "policy_intent_sha256":self.rpc.policy_intent_sha256,
            "consumption_request_hash": receipt["request_hash"],
            "consumption_head": receipt["head"],
            "sender_selection_sha256": rpc.sha(self.rpc.release),
            "calibration_ticket_sha256": ticket["calibration_ticket_sha256"],
            "selection_sha256": ticket["request_sha256"],
            "create_request_sha256": rpc.sha(self.rpc.wire),
            "frame_sha256": rpc.sha(raw),
        }
        prefix = frame["attempt_id"]
        try:
            _retain(
                self.journal_fd,
                prefix + ".intent",
                {
                    "schema": FRAME,
                    **binding,
                    "frame": rpc.raw_object(raw),
                    "request": rpc.raw_object(self.rpc.wire),
                },
            )
        except FileExistsError:
            return {"schema": RESULT, **binding, "state": "prior_intent", "reason": "reconciliation_required"}
        account, operation, client = {}, {}, None
        state, reason, sandbox, create_intended = "unknown", "rpc_unknown", None, False
        verified_workspace = None
        try:
            async with asyncio.timeout_at(deadline / 1e9):
                client, api = await self.factory.open()
                await check_workspace(self.rpc, self.factory, client, api, deadline, account)
                verified_workspace = self.rpc.expected_workspace_id
                self.check()
                message = api.SandboxCreateRequest.FromString(self.rpc.wire)
                rpc.need(message.SerializeToString(deterministic=True) == self.rpc.wire)
                _retain(
                    self.journal_fd,
                    prefix + ".create-intent",
                    {**binding, "account": account},
                )
                create_intended = True
                self.check()
                response = await rpc._one(client, api, "SandboxCreate", message, deadline, operation)
                state, sandbox, _, _, _ = rpc._projection("create", response, message, api)
                reason = state
        except rpc.SandboxRefusal as error:
            reason = str(error) if str(error) in rpc.REASONS else "request_refused"
        except (Exception, asyncio.CancelledError):
            pass
        finally:
            if client is not None and not await custody._close_client(client):
                state, reason = "unknown", "cleanup_unknown"
        if time.monotonic_ns() >= deadline:
            state, reason = "unknown", "expired"
        # The complete provider and account replies are private. The peer may
        # reconcile a verified returned sandbox even when cleanup was uncertain.
        result = {
            "schema": RESULT,
            **binding,
            "state": state,
            "reason": reason,
            "create_intent_recorded": create_intended,
            "sandbox_id": sandbox,
            "expected_workspace_id": self.rpc.expected_workspace_id,
            "verified_workspace_id": verified_workspace,
            "account": account,
            "operation": operation,
        }
        _retain(self.journal_fd, prefix + ".result", result)
        return result
