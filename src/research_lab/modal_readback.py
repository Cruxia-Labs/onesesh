"""One private read joined to original send custody, not effect acceptance.

Call/input identifiers come only from the retained accepted protobuf ACK. The
exact intent, committed protobuf and private ACK are verified before and after
one unlocked RPC. This does not create ProviderObservation facts, install a
deployment, verify a worker return, persist task history or settle any cost.
The journal/SQLite privileged ingress remains trusted: its receipt event does
not separately commit the ACK digest, and this reader cannot authenticate a
database administrator's consistently rewritten history.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
import json
import re

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .modal_rpc import MAX_ACK_BYTES, MAX_REQUEST_BYTES, ModalRpc, OutputReceipt, _sdk
from .modal_send_journal import RECEIPT, SEND
from .remote_acceptance import RemoteAcceptance
from .remote_worker_io import _read_bytes
from .runtime import Runtime

_RPC_PREPARE = ModalRpc.prepare_send
_RPC_READ = ModalRpc.read_once
_INTENT = RemoteAcceptance._intent


@dataclass(frozen=True, slots=True)
class BoundReadback:
    """Private transport observation with retained custody, no effect authority."""

    submission_id: str
    intent_sha256: str
    dispatch_request_sha256: str
    request_sha256: str
    ack_sha256: str
    send_event_hash: str
    receipt_event_hash: str
    dispatch_response: bytes = field(repr=False)
    transport_receipt: OutputReceipt = field(repr=False)
    dispatch_authorized: bool = False
    effect_accepted: bool = False
    reservation_released: bool = False


class ReadbackBindingChanged(ContractError):
    """Current join failed after a read; retain bytes without claiming ownership."""

    def __init__(self, receipt):
        super().__init__("Modal readback binding changed; retain private response for reconciliation")
        self.transport_receipt = receipt


@dataclass(frozen=True, slots=True)
class _Binding:
    submission_id: str
    intent_sha256: str
    dispatch_request_sha256: str
    request_sha256: str
    ack_sha256: str
    send_event_hash: str
    receipt_event_hash: str
    record_sha256: str
    call_id: str
    input_id: str
    raw_ack: bytes = field(repr=False)


def _fields(value, names):
    require(type(value) is dict and set(value) == names, "Exact retained Modal custody required")


def _event(connection, kind, submission_id, *, unique):
    rows = connection.execute(
        "SELECT * FROM events WHERE kind=? AND json_extract(payload,'$.submission_id')=? ORDER BY seq LIMIT ?",
        (kind, submission_id, 2 if unique else 1),
    ).fetchall()
    require(len(rows) == 1, "Original Modal custody event is missing or ambiguous")
    row = rows[0]
    require(type(row["payload"]) is str and len(row["payload"]) <= 16384,
            "Bounded Modal custody event required")
    payload = json.loads(row["payload"])
    material = {key: row[key] for key in ("seq", "id", "kind", "previous_hash", "created_at")}
    require(digest({**material, "payload": payload}) == row["hash"], "Modal custody event integrity changed")
    return row, payload


class ModalReadback:
    """Read only an original committed submission; no caller-supplied call IDs."""

    __slots__ = ("_runtime", "_acceptance", "_rpc")

    def __setattr__(self, name, value):
        raise ContractError("Modal readback bindings are immutable")

    def __init__(self, runtime, acceptance, rpc):
        require(type(self) is ModalReadback and type(runtime) is Runtime
                and type(acceptance) is RemoteAcceptance and acceptance.runtime is runtime
                and type(rpc) is ModalRpc, "Exact same-runtime Modal readback required")
        object.__setattr__(self, "_runtime", runtime)
        object.__setattr__(self, "_acceptance", acceptance)
        object.__setattr__(self, "_rpc", rpc)
        self._bindings()

    def _bindings(self):
        require(type(self._runtime) is Runtime and type(self._acceptance) is RemoteAcceptance
                and self._acceptance.runtime is self._runtime and type(self._rpc) is ModalRpc
                and RemoteAcceptance._intent is _INTENT
                and ModalRpc.prepare_send is _RPC_PREPARE and ModalRpc.read_once is _RPC_READ
                and not ({"prepare_send", "read_once"} & vars(self._rpc).keys()),
                "Modal readback collaborator changed")

    def _private(self, connection, sha, maximum):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["purpose"] == row["visibility"] == "private_continuation"
                and row["media_type"] == "application/octet-stream"
                and type(row["size_bytes"]) is int and 0 < row["size_bytes"] <= maximum,
                "Exact private Modal wire artifact required")
        return _read_bytes(self._runtime.artifacts, sha, row["size_bytes"])

    def _load(self, submission_id):
        self._bindings()
        with self._runtime._read() as connection:
            intent, _ = self._acceptance._intent(connection, submission_id)
            require(intent["observer_pins"]["provider"] == "modal", "Modal intent required")
            commit = self._runtime._meta(connection, SEND + submission_id)
            receipt = self._runtime._meta(connection, RECEIPT + submission_id)
            _fields(commit, {"schema_version", "submission_id", "intent_sha256", "function_id", "request_sha256",
                             "request_artifact_sha256", "nonce", "execution_id", "attempt_id"})
            _fields(receipt, {"submission_id", "nonce", "request_sha256", "state", "reason", "response_artifact_sha256"})
            require(type(commit["schema_version"]) is int and commit["schema_version"] == 1
                    and commit["submission_id"] == receipt["submission_id"] == submission_id
                    and commit["intent_sha256"] == digest(intent)
                    and commit["execution_id"] == intent["request"]["binding"]["execution_id"]
                    and commit["attempt_id"] == intent["request"]["binding"]["attempt_id"]
                    and type(commit["nonce"]) is str and re.fullmatch(r"[0-9a-f]{32}", commit["nonce"])
                    and receipt["nonce"] == commit["nonce"]
                    and receipt["request_sha256"] == commit["request_sha256"] == commit["request_artifact_sha256"]
                    and receipt["state"] == "accepted" and receipt["reason"] == "single_input_acknowledged",
                    "An original accepted Modal send receipt is required")
            deployment = intent["observer_pins"]["deployment_identity"]
            require(commit["function_id"] == deployment["function_id"], "Original Modal function changed")
            payload = canonical_json(dict(submission_id=submission_id, request=intent["request"],
                                          release=intent["release"], deployment_identity=deployment))
            require(hashlib.sha256(payload).hexdigest() == intent["dispatch_request_sha256"],
                    "Original dispatch projection changed")
            raw_request = self._private(connection, commit["request_artifact_sha256"], MAX_REQUEST_BYTES)
            require(raw_request == self._rpc.prepare_send(commit["function_id"], payload),
                    "Stored protobuf is not the original canonical request")
            raw_ack = self._private(connection, receipt["response_artifact_sha256"], MAX_ACK_BYTES)
            api = _sdk()
            try:
                ack = api.FunctionMapResponse.FromString(raw_ack)
            except Exception:
                raise ContractError("Retained Modal ACK is not a protobuf response") from None
            require(ack.SerializeToString() == raw_ack and len(ack.pipelined_inputs) == 1,
                    "Retained Modal ACK is not a single original input")
            item = ack.pipelined_inputs[0]
            require(re.fullmatch(r"fc-[A-Za-z0-9_-]{1,120}", ack.function_call_id) is not None
                    and re.fullmatch(r"in-[A-Za-z0-9_-]{1,120}", item.input_id) is not None
                    and item.idx == 0 and ack.retry_policy.retries == 0
                    and not ack.sync_client_retries_enabled, "Retained Modal ACK binding is unqualified")
            send_event, send_payload = _event(connection, "modal.send.committed", submission_id, unique=True)
            require(canonical_json(send_payload) == canonical_json(dict(
                submission_id=submission_id, function_id=commit["function_id"],
                request_sha256=commit["request_sha256"], result=commit)), "Original send event does not match custody")
            receipt_event, receipt_payload = _event(connection, "modal.send.receipt_recorded", submission_id, unique=False)
            expected_result = dict(submission_id=submission_id, state="accepted", dispatch_authorized=False,
                                   effect_accepted=False, reservation_released=False)
            require(receipt_event["seq"] > send_event["seq"]
                    and canonical_json(receipt_payload) == canonical_json(dict(
                        submission_id=submission_id, request_sha256=commit["request_sha256"],
                        state="accepted", result=expected_result)), "Original ACK event does not match custody")
            return _Binding(submission_id, digest(intent), intent["dispatch_request_sha256"],
                commit["request_sha256"], receipt["response_artifact_sha256"], send_event["hash"],
                receipt_event["hash"], digest(dict(commit=commit, receipt=receipt)),
                ack.function_call_id, item.input_id, raw_ack)

    async def read_submission_once(self, submission_id: str, *, timeout_seconds: float) -> BoundReadback:
        """Read once outside the coordinator lock; do not persist or interpret it.

        No task ID exists in a send ACK. This initial reader checks the current
        output task via ModalRpc, but does not claim comparison against task
        history. A future retained-observation layer must perform that check.
        """
        before = self._load(submission_id)
        try:
            observed = await self._rpc.read_once(before.call_id, before.input_id, timeout_seconds)
        except asyncio.CancelledError:
            # ModalRpc preserves its unknown private receipt on cancellation.
            raise
        try:
            self._bindings()
            require(type(observed) is OutputReceipt and observed.call_id == before.call_id
                    and observed.input_id == before.input_id, "Output receipt ownership changed")
            after = self._load(submission_id)
            require(after == before, "Original Modal custody changed during the read")
        except Exception:
            raise ReadbackBindingChanged(observed) from None
        return BoundReadback(
            submission_id=before.submission_id, intent_sha256=before.intent_sha256,
            dispatch_request_sha256=before.dispatch_request_sha256, request_sha256=before.request_sha256,
            ack_sha256=before.ack_sha256, send_event_hash=before.send_event_hash,
            receipt_event_hash=before.receipt_event_hash, dispatch_response=before.raw_ack,
            transport_receipt=observed,
        )
