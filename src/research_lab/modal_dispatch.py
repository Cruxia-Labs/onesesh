"""Closed send composition, not a qualified deployed Modal worker protocol.

The sole argument is the canonical preimage of the existing acceptance intent's
dispatch_request_sha256: {submission_id, request, release, deployment_identity}.
No caller can choose another function or payload. No Modal worker(bytes) adapter
currently consumes this projection: scoped credential delivery, remote endpoint,
worker image qualification, ACK/readback joining and effect acceptance are still
separate gates. Do not launch a real job merely because these local tests pass.

Original ownership is committed before the only transport await. A consumed
commit, including one without an ACK or retained receipt, never authorizes a
repeat. The private raw ACK remains custody, not scientific or billing truth.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
import math

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .modal_rpc import MAX_TIMEOUT_SECONDS, ModalRpc, ModalRpcCancelled, SendReceipt
from .modal_send_journal import ModalSendJournal
from .remote_acceptance import RemoteAcceptance
from .runtime import Runtime

_RPC_PREPARE = ModalRpc.prepare_send
_RPC_SEND = ModalRpc.send_prepared
_JOURNAL_COMMIT = ModalSendJournal.commit_once
_JOURNAL_RECORD = ModalSendJournal.record_receipt
_INTENT = RemoteAcceptance._intent


@dataclass(frozen=True, slots=True)
class DispatchResult:
    """Operational custody result; its receipt can contain private JWT bytes."""

    submission_id: str
    function_id: str
    intent_sha256: str
    dispatch_request_sha256: str
    request_sha256: str
    send_commit_head: str
    receipt_retained: bool
    reason: str
    transport_receipt: SendReceipt = field(repr=False)
    dispatch_authorized: bool = False
    effect_accepted: bool = False
    reservation_released: bool = False


class ModalDispatcher:
    """Coordinator-only composition over exact runtime, acceptance and RPC.

    This closes the existing journal/transport gap for one original invocation;
    it does not install a release, authenticate the supplied client, approve a
    deployment or make the retained envelope an executable worker contract.
    """

    __slots__ = ("_runtime", "_acceptance", "_rpc")

    def __setattr__(self, name, value):
        raise ContractError("Modal dispatcher bindings are immutable")

    def __init__(self, runtime, acceptance, rpc):
        require(type(self) is ModalDispatcher and type(runtime) is Runtime
                and type(acceptance) is RemoteAcceptance and acceptance.runtime is runtime
                and type(rpc) is ModalRpc, "Exact same-runtime Modal composition required")
        object.__setattr__(self, "_runtime", runtime)
        object.__setattr__(self, "_acceptance", acceptance)
        object.__setattr__(self, "_rpc", rpc)
        self._bindings()

    def _bindings(self):
        require(type(self._runtime) is Runtime and type(self._acceptance) is RemoteAcceptance
                and self._acceptance.runtime is self._runtime and type(self._rpc) is ModalRpc
                and ModalRpc.prepare_send is _RPC_PREPARE and ModalRpc.send_prepared is _RPC_SEND
                and not ({"prepare_send", "send_prepared"} & vars(self._rpc).keys())
                and ModalSendJournal.commit_once is _JOURNAL_COMMIT
                and ModalSendJournal.record_receipt is _JOURNAL_RECORD
                and RemoteAcceptance._intent is _INTENT,
                "Modal composition collaborator changed")

    def _result(self, intent, committed, receipt, retained):
        return DispatchResult(
            submission_id=intent["submission_id"], function_id=committed["function_id"],
            intent_sha256=committed["intent_sha256"],
            dispatch_request_sha256=intent["dispatch_request_sha256"],
            request_sha256=committed["request_sha256"], send_commit_head=committed["head"],
            receipt_retained=retained,
            reason="receipt_retained" if retained else "receipt_retention_failed",
            transport_receipt=receipt,
        )

    def _retain(self, journal, submission_id, committed, receipt):
        self._bindings()
        require(type(receipt) is SendReceipt
                and receipt.request_sha256 == committed["request_sha256"],
                "Transport receipt does not bind the committed protobuf")
        response = journal.record_receipt(
            submission_id, nonce=committed["nonce"], request_sha256=receipt.request_sha256,
            state=receipt.state, raw_response=receipt.raw_response or b"", reason=receipt.reason,
        )
        require(response["submission_id"] == submission_id and response["state"] == receipt.state
                and all(response[key] is False for key in
                        ("dispatch_authorized", "effect_accepted", "reservation_released")),
                "Unexpected transport custody response")

    async def send_submission_once(self, submission_id: str, *, expected_head: str,
                                   timeout_seconds: float) -> DispatchResult:
        """Commit once, await once, preserve uncertainty; never replay a send.

        Precommit errors propagate and send nothing. A failed commit response
        may still leave a committed row: inspect it, do not infer unsent. Once
        committed, transport/setup failures become unknown receipts. Receipt
        storage failure returns receipt_retained=False and never resends. An
        original cancellation is always re-raised, even if retaining it fails.
        """
        self._bindings()
        require_digest(expected_head)
        require(type(timeout_seconds) in (float, int) and math.isfinite(timeout_seconds)
                and 0 < timeout_seconds <= MAX_TIMEOUT_SECONDS, "Bounded RPC timeout required")
        # All expensive intent/input/source reads finish before the send writer.
        # The journal repeats current guards under its writer and expected head.
        with self._runtime._read() as connection:
            intent, _ = self._acceptance._intent(connection, submission_id)
            require(intent["observer_pins"]["provider"] == "modal", "Modal intent required")
            deployment = intent["observer_pins"]["deployment_identity"]
            function_id = deployment["function_id"]
            payload = canonical_json(dict(submission_id=submission_id, request=intent["request"],
                                          release=intent["release"], deployment_identity=deployment))
            require(hashlib.sha256(payload).hexdigest() == intent["dispatch_request_sha256"],
                    "Original dispatch projection changed")
        prepared = self._rpc.prepare_send(function_id, payload)
        protobuf_sha = hashlib.sha256(prepared).hexdigest()
        self._bindings()
        journal = ModalSendJournal(self._runtime, self._acceptance)
        committed = journal.commit_once(submission_id, function_id=function_id,
                                        prepared_request=prepared, expected_head=expected_head)
        require(committed["submission_id"] == submission_id
                and committed["function_id"] == function_id
                and committed["intent_sha256"] == digest(intent)
                and committed["request_sha256"] == committed["request_artifact_sha256"] == protobuf_sha,
                "Returned commitment is not the original prepared request; reconcile")
        try:
            self._bindings()
            receipt = await self._rpc.send_prepared(prepared, timeout_seconds)
        except asyncio.CancelledError as cancelled:
            # Do not replace a cancellation with a storage exception. Preserve
            # the exact transport cancellation object and private receipt.
            receipt = (cancelled.receipt if type(cancelled) is ModalRpcCancelled else
                       SendReceipt("unknown", protobuf_sha, "dispatch_cancelled_after_commit"))
            retained = False
            try:
                self._retain(journal, submission_id, committed, receipt)
                retained = True
            except BaseException:
                # Here preserving the original cancellation takes precedence.
                # The durable SEND record and reservation remain untouched.
                pass
            cancelled.dispatch_result = self._result(intent, committed, receipt, retained)
            raise
        except Exception:
            receipt = SendReceipt("unknown", protobuf_sha, "transport_stopped_after_commit")
        retained = False
        try:
            self._retain(journal, submission_id, committed, receipt)
            retained = True
        except Exception:
            # Disk loss/receipt conflict cannot turn a sent request into unsent.
            # Return the actual private receipt so a supervisor can retain it.
            pass
        return self._result(intent, committed, receipt, retained)
