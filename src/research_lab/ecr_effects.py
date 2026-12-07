"""Exact ECR control phases in the existing Runtime; no Docker or IAM writes.

Authority is an explicitly trusted director declaration, not IAM evaluation.
One claim covers STS, repository preflight and at most one selected effect/read.
Hard loss or missing custody never permits resend, renewal or settlement.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import re
import time

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map
from . import ecr_control as control

BINDING = "ecr.control.execution.v1:"
RESULT = "ecr.control.result.v1:"
WORKER = "ecr-control-v1"
_SUBMIT, _CLAIM = Runtime.submit, Runtime.claim
_RUN = control.EcrControlTransport.run
FIELDS = {"schema_version", "operation", "operation_id", "target", "image_digest", "credential_phase",
          "source_sha256", "permission_sha256", "reservation_nano_usd", "expires_at"}


class EcrEffectError(ContractError):
    def __init__(self, status=None):
        super().__init__("ECR control refused or uncertain; retain the obligation without replay")
        self.operation_status = status


def _identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value), "Bounded ECR identity required")


def _same(left, right):
    return canonical_json(left) == canonical_json(right)


class _Submission(Runtime):
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root)
        self.connection, self.payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "execution.submitted" and _same(payload, self.payload), "Fixed ECR submission required")
        return action(self.connection)


class _Claim(Runtime):
    def __init__(self, owner, binding):
        super().__init__(owner.runtime.root)
        self.owner, self.binding = owner, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Fixed ECR claim required")
        def guarded(connection):
            b, run, attempt = self.owner._bound(connection, self.binding["execution_id"])
            require(_same(b, self.binding), "ECR binding changed")
            self.owner._eligible(connection, b, run, attempt, "queued")
            if b["declaration"]["operation"] == "issue_token":
                for row in connection.execute("SELECT id FROM executions WHERE status IN ('dispatching','running','uncertain') OR needs_reconciliation=1"):
                    prior = self._meta(connection, BINDING + row["id"])
                    require(prior is None or prior["declaration"]["operation"] != "issue_token"
                            or prior["declaration"]["target"]["principal_arn"] != b["declaration"]["target"]["principal_arn"],
                            "Unresolved credential issuance blocks new issuance")
            return {**action(connection), "ecr_binding": b}
        return super()._mutate(kind, {**payload, "ecr_binding": self.binding}, guarded, **kwargs)


class EcrEffects:
    __slots__ = ("runtime",)

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    def __setattr__(self, key, value):
        raise AttributeError("ECR Runtime binding is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("ECR adapter cannot be subclassed")

    @staticmethod
    def source_fingerprints():
        names = ("artifacts.py", "contracts.py", "runtime.py", "source_phase.py", "ecr_control.py", "ecr_effects.py")
        return source_map(Path(__file__).resolve().parents[2], tuple("src/research_lab/" + n for n in names))

    def _closed(self):
        require(Runtime.submit is _SUBMIT and Runtime.claim is _CLAIM and control.EcrControlTransport.run is _RUN,
                "ECR implementation changed")

    def _private(self, connection, sha, maximum=control.MAX_TOTAL, media_type=None):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["purpose"] == row["visibility"] == "private_continuation"
                and 0 <= row["size_bytes"] <= maximum and (media_type is None or row["media_type"] == media_type), "Bounded private ECR artifact required")
        with self.runtime.artifacts.capture_reads(max_bytes=max(1, maximum), max_artifacts=1):
            blob = self.runtime.artifacts.read(sha)
        require(len(blob) == row["size_bytes"], "Private ECR artifact size changed")
        return blob

    def _json(self, connection, sha, maximum=65536):
        blob = self._private(connection, sha, maximum, "application/json")
        value = json.loads(blob)
        require(canonical_json(value) == blob, "Canonical private ECR record required")
        return value

    def _configuration(self, connection, d):
        require(type(d) is dict and set(d) == FIELDS and type(d["schema_version"]) is int and d["schema_version"] == 1,
                "Exact ECR declaration required")
        control.validate_target(d["target"])
        require(d["operation"] in control.OPERATIONS, "Fixed ECR operation required")
        if d["operation"] == "create_repository":
            require(d["operation_id"] is None, "Repository create identity is fixed")
        else:
            _identifier(d["operation_id"])
        require((d["credential_phase"] in ("push", "pull")) if d["operation"] == "issue_token" else d["credential_phase"] is None,
                "Explicit credential policy phase required")
        require((type(d["image_digest"]) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", d["image_digest"]))
                if d["operation"] == "read_image" else d["image_digest"] is None, "Exact image read digest required")
        require(type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15
                and type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800, "Bounded ECR hold/deadline required")
        require(_same(d["source_sha256"], self.source_fingerprints()), "Reviewed ECR sources changed")
        p = self._json(connection, d["permission_sha256"])
        require(type(p) is dict and set(p) == {"schema_version", "kind", "declaration_sha256", "evidence_sha256"}, "Exact ECR permission required")
        require(_same({k: v for k, v in p.items() if k != "evidence_sha256"}, dict(schema_version=1,
            kind="trusted_root_ecr_control_permission_v1", declaration_sha256=digest({k: v for k, v in d.items() if k != "permission_sha256"}))),
            "Bound ECR authority required")
        self._private(connection, p["evidence_sha256"], 1024 * 1024)

    @staticmethod
    def _spec(d):
        # A source/permission/credential-phase/hold change cannot disguise a
        # repeated create or a repeated explicit issuance/read identity.
        return dict(schema_version=1, kind="ecr_control_v1", operation=d["operation"], operation_id=d["operation_id"],
                    target=d["target"], image_digest=d["image_digest"])

    def prepare(self, declaration, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _identifier(command_id)
        d = json.loads(canonical_json(declaration))
        def action(connection):
            self._configuration(connection, d)
            require(0 < d["expires_at"] - time.time() <= 3600 and self.runtime._meta(connection, "paused") is False, "Fresh active ECR permission required")
            payload = dict(spec=self._spec(d), resource="cpu", reservation_nano_usd=d["reservation_nano_usd"],
                           replication=False, investigator_id=None, tool_call_id=None)
            job = _SUBMIT(_Submission(self.runtime, connection, payload), **payload)
            if not job["deduplicated"]:
                b = dict(schema_version=1, execution_id=job["execution_id"], attempt_id=job["attempt_id"], spec_id=job["spec_id"],
                         declaration=d, declaration_sha256=digest(d))
                connection.execute("INSERT INTO meta VALUES(?,?)", (BINDING + job["execution_id"], canonical_json(b).decode()))
            return {**job, "dispatch_authorized": False}
        return self.runtime._mutate("ecr.control.prepared", {"declaration_sha256": digest(d)}, action,
                                    expected_head=expected_head, command_id=command_id)

    def _bound(self, connection, execution_id):
        _identifier(execution_id)
        b = self.runtime._meta(connection, BINDING + execution_id)
        require(type(b) is dict and set(b) == {"schema_version", "execution_id", "attempt_id", "spec_id", "declaration", "declaration_sha256"}
                and b["schema_version"] == 1 and b["execution_id"] == execution_id and digest(b["declaration"]) == b["declaration_sha256"], "Exact retained ECR binding required")
        run = self.runtime._row(connection, "executions", execution_id)
        attempts = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 2", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["id"] == b["attempt_id"], "ECR recovery attempts unsupported")
        attempt = attempts[0]
        require(run["spec_id"] == b["spec_id"] and run["resource"] == "cpu" and run["investigator_id"] is None
            and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"], "Original ECR obligation changed")
        spec = connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(spec is not None and _same(json.loads(spec[0]), self._spec(b["declaration"])), "Original ECR work changed")
        return b, run, attempt

    def _eligible(self, connection, b, run, attempt, state):
        self._configuration(connection, b["declaration"])
        require(self.runtime._meta(connection, "authority") is not None
                and self.runtime._budget(connection)["available_nano_usd"] >= 0,
                "Current released authority must cover all retained obligations")
        require(time.time() < b["declaration"]["expires_at"] and self.runtime._meta(connection, "paused") is False
                and run["status"] == attempt["status"] == state and not run["needs_reconciliation"] and not attempt["settled"]
                and run["settled_spend_nano_usd"] is None and run["accepted_result_id"] is None
                and run["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"]
                and connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchone() is None,
                "Fresh original ECR claim/hold required")
        if state == "dispatching":
            require(attempt["worker_id"] == WORKER, "Exact ECR claimant required")

    def _retain(self, b, transport, projection, usable):
        refs, rows = [], []
        for receipt in transport.receipts:
            require(type(receipt) is control.EcrReceipt, "Fixed ECR receipt required")
            request = self.runtime.register_artifact(receipt.request_bytes, purpose="private_continuation")["artifact"]
            response = None if receipt.response_bytes is None else self.runtime.register_artifact(receipt.response_bytes,
                purpose="private_continuation", media_type="application/json")["artifact"]
            refs.extend([request] + ([response] if response else []))
            rows.append(dict(method=receipt.method, request=request, response=response, attempted=receipt.attempted, acknowledged=receipt.acknowledged))
        password = None
        if transport._password is not None:
            password = self.runtime.register_artifact(transport._password, purpose="private_continuation")["artifact"]
            refs.append(password)
        body = dict(schema_version=1, kind="ecr_control_private_custody_v1", binding=b, receipts=rows,
                    projection=projection, password=password, authority_usable_after_call=usable,
                    credential_authorized=False, image_qualified=False, billing_closed=False)
        ref = self.runtime.register_artifact(canonical_json(body), purpose="private_continuation", media_type="application/json")["artifact"]
        def publish(connection):
            current, run, attempt = self._bound(connection, b["execution_id"])
            require(_same(current, b), "ECR binding changed before custody")
            for item in refs:
                self._private(connection, item["sha256"], control.MAX_TOTAL, item["media_type"])
            self._json(connection, ref["sha256"])
            pointer = {"manifest_sha256": ref["sha256"], "receipt_count": len(rows)}
            require(self.runtime._meta(connection, RESULT + b["attempt_id"]) is None, "ECR custody already published")
            connection.execute("INSERT INTO meta VALUES(?,?)", (RESULT + b["attempt_id"], canonical_json(pointer).decode()))
            return pointer
        self.runtime._mutate("ecr.control.custody_retained", {"attempt_id": b["attempt_id"], "manifest_sha256": ref["sha256"]},
            publish, command_id="ecr-custody:" + b["attempt_id"])
        return ref

    def dispatch_once(self, execution_id, *, transport, expected_head):
        self._closed(); require_digest(expected_head)
        require(type(transport) is control.EcrControlTransport and not transport._used and not transport.receipts, "Fresh exact ECR transport required")
        transport._check()
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
        if run["status"] != "queued":
            return self.status(execution_id)
        grant = _CLAIM(_Claim(self, b), execution_id, WORKER, lease_seconds=180, expected_head=expected_head,
                       command_id="ecr-claim:" + execution_id)
        if not grant["dispatch_authorized"]:
            return self.status(execution_id)
        error, projection, ref, retained, outcome, usable = None, None, None, False, False, False
        process_control_error = None
        try:
            with self.runtime._read() as connection:
                current, run, attempt = self._bound(connection, execution_id)
                require(_same(current, b), "ECR claim binding changed")
                self._eligible(connection, b, run, attempt, "dispatching")
            d = b["declaration"]
            def before_call():
                with self.runtime._read() as connection:
                    current, run, attempt = self._bound(connection, execution_id)
                    require(_same(current, b), "ECR request binding changed")
                    self._eligible(connection, b, run, attempt, "dispatching")
            projection = _RUN(transport, d["operation"], d["target"], d["image_digest"], before_call=before_call)
            with self.runtime._read() as connection:
                current, run, attempt = self._bound(connection, execution_id)
                require(_same(current, b), "ECR claim changed during provider wait")
                self._eligible(connection, b, run, attempt, "dispatching")
            usable = True
        except BaseException as exc:
            error = exc
            if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                process_control_error = exc
        finally:
            try:
                ref = self._retain(b, transport, projection, usable)
                retained = True
            except BaseException as exc:
                if process_control_error is None and isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    process_control_error = exc
            disposition = "completed" if error is None and retained else "uncertain"
            try:
                self.runtime.record_outcome(b["attempt_id"], disposition, receipt=dict(kind="ecr_control",
                    api_profile_completed=error is None, private_custody_retained=retained, credential_authorized=False,
                    image_qualified=False, billing_closed=False, reservation_released=False), artifacts=[ref] if ref else [],
                    actual_cost_nano_usd=None, command_id="ecr-outcome:" + b["attempt_id"])
                outcome = True
            except BaseException as exc:
                if process_control_error is None and isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    process_control_error = exc
        if process_control_error is not None:
            process_control_error.ecr_retention_failed = not (retained and outcome)
            raise process_control_error
        if error is not None or not (retained and outcome):
            raise EcrEffectError(dict(execution_id=execution_id, private_custody_retained=retained,
                outcome_retained=outcome, dispatch_authorized=False, retry_authorized=False)) from None
        return self.status(execution_id)

    def status(self, execution_id):
        """Inert local facts; no claim about present token permission or expiry."""
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
            return dict(execution_id=execution_id, attempt_id=b["attempt_id"], operation=b["declaration"]["operation"],
                status=run["status"], private_custody=self.runtime._meta(connection, RESULT + b["attempt_id"]),
                reservation_nano_usd=run["reservation_nano_usd"], needs_reconciliation=bool(run["needs_reconciliation"]),
                dispatch_authorized=False, retry_authorized=False, credential_authorized=False, image_qualified=False,
                billing_closed=False, read_only=True)

    def private_result(self, execution_id):
        """Trusted operator-only references; never decode or return the password.

        This validates retained bytes, not current IAM or authority to use them.
        """
        with self.runtime._read() as connection:
            b, _, _ = self._bound(connection, execution_id)
            pointer = self.runtime._meta(connection, RESULT + b["attempt_id"])
            require(type(pointer) is dict and set(pointer) == {"manifest_sha256", "receipt_count"}, "Retained ECR custody required")
            body = self._json(connection, pointer["manifest_sha256"])
            require(_same(body["binding"], b) and len(body["receipts"]) == pointer["receipt_count"], "Exact ECR custody binding required")
            refs = [item for r in body["receipts"] for item in (r["request"], r["response"]) if item is not None]
            if body["password"] is not None: refs.append(body["password"])
            for ref in refs:
                blob = self._private(connection, ref["sha256"], control.MAX_TOTAL, ref["media_type"])
                require(len(blob) == ref["size_bytes"], "Retained ECR reference changed")
            return body
