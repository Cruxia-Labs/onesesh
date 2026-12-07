"""Private durable send custody; no network, recovery resend or new authority.

The reviewed dispatcher must call commit_once before its sole SDK invocation.
Only the successful original call may proceed. A reopened journal or any missing
ACK is evidence for reconciliation, never permission to send. This component
requires existing acceptance/admission/hold authority, but does not independently
qualify a deployment or implement a complete dispatcher.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from .contracts import canonical_json, digest, require, require_digest
from .remote_acceptance import RemoteAcceptance
from .remote_admission import RemoteAdmission
from .runtime import Runtime

SEND = "modal.send.commit.v1:"
RECEIPT = "modal.send.receipt.v1:"
MAX_PRIVATE = 2 * 1024 * 1024


class ModalSendJournal:
    def __init__(self, runtime, acceptance):
        require(type(runtime) is Runtime and type(acceptance) is RemoteAcceptance
                and acceptance.runtime is runtime, "Exact same-runtime acceptance required")
        self.runtime, self.acceptance = runtime, acceptance

    def _private(self, connection, blob):
        require(type(blob) is bytes and 0 < len(blob) <= MAX_PRIVATE, "Bounded private wire bytes required")
        sha = self.runtime.artifacts.put(blob)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        if row is not None:
            require(row['purpose'] == row['visibility'] == 'private_continuation'
                    and row['media_type'] == 'application/octet-stream' and row['size_bytes'] == len(blob),
                    "Wire artifact role conflict")
        connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                           (sha, len(blob), 'application/octet-stream', 'private_continuation', 'private_continuation'))
        return sha

    def commit_once(self, submission_id, *, function_id, prepared_request, expected_head):
        """Commit ownership of exactly one future RPC; never replayable send grant.

        The caller supplies already prepared/validated protobuf from the fixed
        transport. The complete bytes, not just an inferred scientific request,
        are privately retained. Crashing after this returns leaves unknown work.
        """
        require_digest(expected_head)
        require(type(prepared_request) is bytes and 0 < len(prepared_request) <= MAX_PRIVATE,
                "Bounded exact prepared RPC required")
        request_sha = hashlib.sha256(prepared_request).hexdigest()
        nonce = secrets.token_hex(16)
        def action(connection):
            intent, binding = self.acceptance._intent(connection, submission_id)
            require(self.runtime._meta(connection, SEND + submission_id) is None,
                    "Send already committed; reconcile without resending")
            require(intent['observer_pins']['provider'] == 'modal'
                    and intent['observer_pins']['deployment_identity']['function_id'] == function_id,
                    "Exact enrolled Modal function required")
            require(binding['grant'] is None, "Worker admission was already consumed")
            RemoteAdmission(self.runtime)._current(connection, intent['request'], expires_at=binding['expires_at'])
            require(connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=?",
                                       (intent['request']['binding']['attempt_id'],)).fetchone() is None,
                    "Existing outcome prevents new send")
            value = dict(schema_version=1, submission_id=submission_id, intent_sha256=digest(intent),
                         function_id=function_id, request_sha256=request_sha,
                         request_artifact_sha256=self._private(connection, prepared_request), nonce=nonce,
                         execution_id=intent['request']['binding']['execution_id'],
                         attempt_id=intent['request']['binding']['attempt_id'])
            connection.execute("INSERT INTO meta VALUES(?,?)", (SEND + submission_id, canonical_json(value).decode()))
            return value
        # Deliberately no command_id: a stored response cannot regrant a send.
        return self.runtime._mutate('modal.send.committed', dict(submission_id=submission_id,
            function_id=function_id, request_sha256=request_sha), action, expected_head=expected_head)

    def record_receipt(self, submission_id, *, nonce, request_sha256, state, raw_response, reason):
        """Retain transport observation, not accepted effect or settled science.

        This private privileged ingress is not callable by workers/investigators.
        Caller must be the same reviewed dispatcher that performed the RPC.
        Missing/oversized response may be empty only for an unknown outcome.
        """
        require_digest(request_sha256)
        require(state in {'accepted', 'unknown'} and type(reason) is str and len(reason) <= 100
                and reason.isascii() and type(raw_response) is bytes
                and len(raw_response) <= MAX_PRIVATE and (raw_response or state == 'unknown'),
                "Bounded transport receipt required")
        def action(connection):
            commit = self.runtime._meta(connection, SEND + submission_id)
            require(commit is not None and commit['nonce'] == nonce
                    and commit['request_sha256'] == request_sha256, "Receipt has no original send commitment")
            value = dict(submission_id=submission_id, nonce=nonce, request_sha256=request_sha256,
                         state=state, reason=reason,
                         response_artifact_sha256=self._private(connection, raw_response) if raw_response else None)
            previous = self.runtime._meta(connection, RECEIPT + submission_id)
            require(previous is None or previous == value, "Conflicting receipt needs explicit reconciliation")
            if previous is None:
                connection.execute("INSERT INTO meta VALUES(?,?)", (RECEIPT + submission_id, canonical_json(value).decode()))
            return {"submission_id": submission_id, "state": state, "dispatch_authorized": False,
                    "effect_accepted": False, "reservation_released": False}
        return self.runtime._mutate('modal.send.receipt_recorded', dict(submission_id=submission_id,
            request_sha256=request_sha256, state=state), action)

    def status(self, submission_id):
        """Inert private read. No ACK means uncertain, not unsent or retryable."""
        with self.runtime._read() as connection:
            commit = self.runtime._meta(connection, SEND + submission_id)
            receipt = self.runtime._meta(connection, RECEIPT + submission_id)
            return {"committed": commit is not None, "transport_state": receipt['state'] if receipt else None,
                    "outcome_unknown": commit is not None and (receipt is None or receipt['state'] == 'unknown'),
                    "dispatch_authorized": False, "reservation_released": False}
