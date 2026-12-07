"""Expiring, once-only provider start at the original coordinator boundary.

This is not authority supplied by a caller or a resumable send token. Only a
genuine current finite-v3 claim, revalidated in the original running-outcome
transaction, can mint the process-local permit. Its loss remains an obligation.
Clock-only checks after commit never re-enter provider history. A later pause
does not cancel an already consumed start; expiry still prevents a late send.
"""
from __future__ import annotations

import math
from threading import Lock
import time

from .contracts import canonical_json, digest, require
from .runtime import Runtime

SCHEMA = "provider-expiring-start/v1"
START = "provider.start.v1:"
_MINT = object()


def policy_fields(transport_timeout_seconds):
    require(type(transport_timeout_seconds) is int and 1 <= transport_timeout_seconds <= 7200,
            "Explicit bounded transport timeout required")
    return dict(start_boundary=SCHEMA, transport_timeout_seconds=transport_timeout_seconds)


def require_policy(policy):
    """New policy only: timeout_seconds is the start lease, not transport time."""
    original = {"schema_version", "policy_id", "route", "source_sha256", "reservation_nano_usd",
                "max_request_bytes", "max_output_tokens", "timeout_seconds", "mode",
                "qualification_evidence", "transport_self_qualified"}
    require(type(policy) is dict and set(policy) == original | {"start_boundary", "transport_timeout_seconds"}
            and type(policy["schema_version"]) is int and policy["schema_version"] == 2
            and policy["start_boundary"] == SCHEMA,
            "Explicit v2 expiring-start policy required; no legacy dispatch fallback")
    require(type(policy["timeout_seconds"]) is int and 1 <= policy["timeout_seconds"] <= 7200,
            "Bounded start lease required")
    policy_fields(policy["transport_timeout_seconds"])
    require("provider_start_boundary_v1.py" in policy["source_sha256"],
            "Start boundary must belong to the genuine provider source closure")


class _Permit:
    """In-process capability; never serialized, reconstructed, or used twice."""
    __slots__ = ("_lock", "_deadline", "_wall", "_mono", "_endpoint", "_body", "_timeout",
                 "_credential_checked", "_entered", "_closed")

    def __init__(self, mint, *, deadline, anchor, endpoint, body, timeout):
        require(mint is _MINT, "Only a committed native start can mint a permit")
        require(type(deadline) in (int, float) and math.isfinite(deadline), "Finite original start deadline required")
        self._lock = Lock()
        self._deadline = deadline
        require(type(anchor) is tuple and len(anchor) == 2
                and all(type(v) in (int, float) and math.isfinite(v) for v in anchor),
                "Original in-transaction clock anchor required")
        self._wall, self._mono = anchor
        self._endpoint, self._body, self._timeout = endpoint, body, timeout
        self._credential_checked = self._entered = self._closed = False

    def _fresh(self):
        wall, mono = time.time(), time.monotonic()
        # A backward wall jump does not extend the original permit. A forward
        # jump or a long post-commit/credential delay also fails closed.
        require(not self._closed and not self._entered
                and math.isfinite(wall) and math.isfinite(mono)
                and self._wall <= wall < self._deadline and mono >= self._mono
                and mono - self._mono < self._deadline - self._wall,
                "Provider start permit expired, consumed, or clock regressed")

    def before_credentials(self):
        with self._lock:
            self._fresh()
            require(not self._credential_checked, "Credential boundary is single-use")
            self._credential_checked = True

    def transport(self, callback):
        require(callable(callback), "Trusted original transport required")

        def send(endpoint, headers, body, timeout):
            with self._lock:
                require(self._credential_checked, "Credential boundary was not consumed")
                require(endpoint == self._endpoint and body == self._body and type(body) is bytes
                        and type(timeout) is int and timeout == self._timeout,
                        "Transport differs from the committed request or timeout")
                # This check is deliberately the last local gate, after JSON/
                # header preparation and credential acquisition. Mark entered
                # before the trusted callback: exceptions/ack loss cannot retry.
                self._fresh()
                self._entered = True
            return callback(endpoint, headers, body, timeout)

        return send

    def close(self):
        with self._lock:
            self._closed = True
            self._body = None


class _StartRuntime(Runtime):
    """Reuse the exact Runtime.record_outcome action, under its original writer."""
    def __init__(self, executor, binding, policy):
        super().__init__(executor.runtime.root)
        self._coordinator = executor.runtime
        self._executor, self._binding, self._policy_value = executor, binding, policy
        self._committed = None
        self._anchor = None

    def _mutate(self, kind, payload, action, **kwargs):
        binding, policy, runtime = self._binding, self._policy_value, self._coordinator
        expected_receipt = {"kind": "provider_dispatch", "request_sha256": binding["request_sha256"],
                            "policy_sha256": binding["policy_sha256"]}
        require(kind == "attempt.outcome_recorded" and payload == dict(
            attempt_id=binding["attempt_id"], status="running", receipt=expected_receipt,
            artifacts=[], actual_cost_nano_usd=None)
            and kwargs.get("command_id") == "provider-running:" + binding["attempt_id"],
            "Start consumer may only guard the original exact running outcome")
        candidate = None

        def guarded(connection):
            nonlocal candidate
            from . import finite_stage_claim_v3 as claims
            from . import finite_stage_preparation_v3 as finite
            from .provider_execution import EXECUTION_PREFIX

            require(type(runtime) is Runtime and finite.POLICY == "finite.stage.root.v5",
                    "Genuine current finite-v3 coordinator required")
            require(runtime._meta(connection, EXECUTION_PREFIX + binding["execution_id"]) == binding,
                    "Original provider binding changed before start")
            actual = self._executor._policy(connection, binding["policy_id"], binding["policy_sha256"])
            require_policy(actual)
            require(actual == policy, "Exact installed start policy required")
            self._executor._committed_grant(connection, binding)
            require(runtime._meta(connection, START + binding["attempt_id"]) is None,
                    "Provider start has already been consumed")
            # Authentic native proof includes owner input, accepted mode/plan,
            # current scope, original finite root, budget, capacity and expiry.
            # Do not call executor._bound again: its claim producer writes
            # once-only provenance; require_fresh is the native read consumer.
            proof = claims.require_fresh(runtime, connection, binding["execution_id"])
            require(proof["fresh_send_checks_passed"] is True and proof["dispatch_authorized"] is False,
                    "Genuine fresh finite claim required")
            authority = runtime._meta(connection, "authority")
            require(type(authority) is dict and authority.get("released") is True
                    and runtime._meta(connection, "paused") is False
                    and runtime._budget(connection)["available_nano_usd"] >= 0,
                    "Current released authority and unpaused budget required")
            attempt = runtime._row(connection, "attempts", binding["attempt_id"])
            require(attempt["execution_id"] == binding["execution_id"] and attempt["ordinal"] == 1,
                    "Exact first provider attempt required")
            deadline = attempt["lease_expires_at"]
            checked_at = time.time()
            require(type(deadline) in (int, float) and math.isfinite(deadline)
                    and math.isfinite(checked_at) and checked_at < deadline,
                    "Original start lease expired during fresh validation")
            self._anchor = (checked_at, time.monotonic())
            result = action(connection)
            require(result["duplicate"] is False and result["anomaly"] is False
                    and result["accepted"] is False and result["status"] == "running",
                    "Only a new nonterminal running outcome consumes start")
            candidate = dict(schema=SCHEMA, execution_id=binding["execution_id"], attempt_id=binding["attempt_id"],
                request_sha256=binding["request_sha256"], policy_sha256=binding["policy_sha256"],
                claim_command_id="provider-dispatch:" + binding["attempt_id"],
                checked_at=checked_at, lease_expires_at=deadline,
                finite_claim_sha256=digest(proof), authority_sha256=digest(authority),
                outcome_id=result["outcome_id"])
            connection.execute("INSERT INTO meta VALUES(?,?)",
                (START + binding["attempt_id"], canonical_json(candidate).decode()))
            return {**result, "provider_start_sha256": digest(candidate)}

        result = runtime._mutate(kind, payload, guarded, **kwargs)
        # A replay returned before guarded(), or any exception after commit,
        # cannot mint another in-process capability from the durable record.
        require(candidate is not None, "A replayed start receipt cannot authorize sending")
        self._committed = candidate
        return result


def consume_start(executor, binding, policy, body):
    """Commit current authorization, then return a nonrecoverable start permit."""
    require_policy(policy)
    require(type(body) is bytes and digest_bytes(body) == binding["request_sha256"],
            "Start request must be the original retained private request")
    guarded = _StartRuntime(executor, binding, policy)
    guarded.record_outcome(binding["attempt_id"], "running",
        receipt={"kind": "provider_dispatch", "request_sha256": binding["request_sha256"],
                 "policy_sha256": binding["policy_sha256"]},
        command_id="provider-running:" + binding["attempt_id"])
    require(guarded._committed is not None, "Native running outcome did not commit")
    return _Permit(_MINT, deadline=guarded._committed["lease_expires_at"], anchor=guarded._anchor,
                   endpoint=policy["route"]["endpoint"], body=body,
                   timeout=policy["transport_timeout_seconds"])


def digest_bytes(body):
    # Byte identity, not JSON normalization or a second request preparation.
    import hashlib
    return hashlib.sha256(body).hexdigest()
