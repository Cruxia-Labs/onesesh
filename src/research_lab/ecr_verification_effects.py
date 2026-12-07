"""One separately admitted ECR read verifying an exact retained Docker candidate.

This deliberately implements a small custom admission transition, NOT
Runtime.claim or extra experiment capacity. Original CPU identity/holds and ECR
claim/custody formats stay intact. Permission is explicit private root evidence.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time

from . import docker_registry_transfer_effects_v2 as docker
from . import ecr_control as control
from . import ecr_effects as ecr
from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map

ADMISSION = "ecr.verification.admission.v1:"
PROFILE = "ecr_read_image_verification_v1"
PERMISSION_FIELDS = {"schema_version", "kind", "execution_id", "attempt_id", "binding_sha256",
    "declaration_sha256", "candidate_execution_id", "candidate_attempt_id", "candidate_binding_sha256",
    "candidate_manifest_sha256", "source_sha256", "expires_at", "evidence_sha256"}
_RUN = control.EcrControlTransport.run
_OUTCOME = Runtime.record_outcome


class EcrVerificationEffects:
    __slots__ = ("runtime",)

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact verification Runtime required")
        object.__setattr__(self, "runtime", runtime)

    def __setattr__(self, key, value):
        raise AttributeError("Verification Runtime binding is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Verification adapter cannot be subclassed")

    @staticmethod
    def source_fingerprints():
        return docker.DockerTransferEffectsV2.source_fingerprints() | source_map(Path(__file__).resolve().parents[2],
            ("src/research_lab/ecr_verification_effects.py",))

    def _closed(self):
        ecr.EcrEffects(self.runtime)._closed()
        docker.DockerTransferEffectsV2(self.runtime)._closed()
        require(control.EcrControlTransport.run is _RUN and Runtime.record_outcome is _OUTCOME,
                "Verification implementation changed")

    def _permission(self, connection, b, sha):
        require_digest(sha)
        reader = ecr.EcrEffects(self.runtime)
        p = reader._json(connection, sha)
        require(type(p) is dict and set(p) == PERMISSION_FIELDS and type(p["schema_version"]) is int
                and p["schema_version"] == 1 and p["kind"] == "trusted_root_ecr_read_verification_admission_v1"
                and p["execution_id"] == b["execution_id"] and p["attempt_id"] == b["attempt_id"]
                and p["binding_sha256"] == digest(b) and p["declaration_sha256"] == b["declaration_sha256"]
                and p["source_sha256"] == self.source_fingerprints()
                and type(p["expires_at"]) is int and 0 < p["expires_at"] < 4102444800,
                "Exact private verification admission permission required")
        for key in ("candidate_execution_id", "candidate_attempt_id"):
            ecr._identifier(p[key])
        for key in ("candidate_binding_sha256", "candidate_manifest_sha256", "evidence_sha256"):
            require_digest(p[key])
        reader._private(connection, p["evidence_sha256"], 1024 * 1024)
        return p

    def _candidate(self, connection, b, p):
        """Historical push authority is provenance, never permission to push again."""
        owner = docker.DockerTransferEffectsV2(self.runtime)
        cb, run, attempt = owner._bound(connection, p["candidate_execution_id"])
        require(cb["attempt_id"] == p["candidate_attempt_id"] and digest(cb) == p["candidate_binding_sha256"]
                and run["status"] == attempt["status"] == "uncertain" and attempt["worker_id"] == docker.WORKER
                and not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
                and run["accepted_result_id"] is None
                and run["reservation_nano_usd"] == run["original_reservation_nano_usd"] + cb["declaration"]["reservation_nano_usd"],
                "Exact unresolved complete Docker candidate required")
        _, target = owner._configuration(connection, cb["declaration"], fresh_token=False)
        require(b["declaration"]["target"] == target
                and b["declaration"]["image_digest"] == cb["declaration"]["manifest_digest"],
                "Verification must read this candidate's exact target and child")
        claim_seq = owner._claim_proof(connection, cb, 2)
        ref, custody_seq = owner._custody(connection, cb, p["candidate_manifest_sha256"], 2)
        outcome_id, outcome_seq = owner._outcome_proof(connection, cb, "docker-v2-outcome:" + cb["attempt_id"],
            "attempt.outcome_recorded", "uncertain", docker.candidate_receipt(True, True), ref)
        rows = connection.execute("SELECT id FROM outcomes WHERE attempt_id=?", (cb["attempt_id"],)).fetchall()
        require([r["id"] for r in rows] == [outcome_id] and claim_seq < custody_seq < outcome_seq,
                "Original completed candidate closure required")
        return custody_seq

    def _eligible(self, connection, b, run, attempt, p, state):
        self._closed()
        reader = ecr.EcrEffects(self.runtime)
        reader._eligible(connection, b, run, attempt, state)
        require(b["declaration"]["operation"] == "read_image" and b["declaration"]["credential_phase"] is None
                and time.time() < p["expires_at"], "Current read-only verification authority required")
        return self._candidate(connection, b, p)

    def _lane_free(self, connection, *, own_attempt=None):
        # Meta is append-only. Unknown, active, queued-after-corruption and late
        # reconciliation states never free a lane, regardless of lease expiry.
        records = {}
        for row in connection.execute("SELECT key,value FROM meta WHERE key LIKE ?", (ADMISSION + "%",)):
            record = json.loads(row["value"])
            aid = record.get("attempt_id")
            require(row["key"] == ADMISSION + str(aid), "Verification admission record changed")
            records[aid] = record
        claimed = set()
        for row in connection.execute("SELECT id,response FROM commands WHERE id LIKE 'ecr-claim:%'"):
            reply = json.loads(row["response"])
            if "verification_admission" not in reply and "admission_policy" not in reply and "generic_runtime_claim" not in reply:
                continue
            record = reply.get("verification_admission")
            require(type(record) is dict and record == records.get(reply.get("attempt_id"))
                    and row["id"] == "ecr-claim:" + record["execution_id"], "Claimed verification lane lost its admission record")
            b, _, _ = ecr.EcrEffects(self.runtime)._bound(connection, record["execution_id"])
            p = self._permission(connection, b, record["permission_sha256"])
            self._admission(connection, b, p, record["permission_sha256"])
            aid = record["attempt_id"]
            claimed.add(aid)
            if aid == own_attempt:
                continue
            attempt = self.runtime._row(connection, "attempts", aid)
            run = self.runtime._row(connection, "executions", attempt["execution_id"])
            require(attempt["status"] in {"completed", "failed", "refused", "cancelled_unsent"}
                    and run["status"] in {"completed", "failed", "refused", "cancelled_unsent"}
                    and not run["needs_reconciliation"], "One unresolved verification admission already owns the lane")
        require(claimed == set(records), "Verification admission lost its original claim")

    @staticmethod
    def _record(b, p, sha):
        return dict(schema_version=1, profile=PROFILE, generic_runtime_claim=False,
            execution_id=b["execution_id"], attempt_id=b["attempt_id"], binding_sha256=digest(b), permission_sha256=sha,
            candidate_execution_id=p["candidate_execution_id"], candidate_attempt_id=p["candidate_attempt_id"],
            candidate_manifest_sha256=p["candidate_manifest_sha256"])

    @staticmethod
    def _claim_payload(b):
        # Deliberately byte-compatible with the frozen ECR/Docker provenance
        # reader. The custom policy is explicit in the atomic result/event/meta.
        return dict(execution_id=b["execution_id"], worker_id=ecr.WORKER, lease_seconds=180, ecr_binding=b)

    def _admission(self, connection, b, p, sha):
        expected = self._record(b, p, sha)
        require(self.runtime._meta(connection, ADMISSION + b["attempt_id"]) == expected, "Original explicit admission record required")
        command, reply, seq = docker.DockerTransferEffectsV2(self.runtime)._command(connection, "ecr-claim:" + b["execution_id"])
        require(command["request_hash"] == digest(dict(kind="attempt.claimed", payload=self._claim_payload(b)))
                and reply.get("verification_admission") == expected and reply.get("ecr_binding") == b
                and reply.get("execution_id") == b["execution_id"] and reply.get("attempt_id") == b["attempt_id"]
                and reply.get("spec_id") == b["spec_id"] and reply.get("dispatch_authorized") is True
                and reply.get("admission_policy") == PROFILE and reply.get("generic_runtime_claim") is False,
                "Original custom-admission claim provenance required")
        return seq

    def _claim(self, b, sha, *, expected_head):
        def action(connection):
            reader = ecr.EcrEffects(self.runtime)
            current, run, attempt = reader._bound(connection, b["execution_id"])
            require(current == b, "Original queued read binding changed")
            p = self._permission(connection, b, sha)
            self._eligible(connection, b, run, attempt, p, "queued")
            require(0 < p["expires_at"] - time.time() <= 3600 and attempt["ordinal"] == 1
                    and attempt["worker_id"] is None and attempt["lease_expires_at"] is None
                    and self.runtime._meta(connection, ecr.RESULT + attempt["id"]) is None
                    and self.runtime._meta(connection, ADMISSION + attempt["id"]) is None,
                    "Original unclaimed verification attempt required")
            self._lane_free(connection)
            # This is the explicit narrow admission transition. Runtime.claim
            # is intentionally not called: its CPU-capacity action would deny it.
            expiry = time.time() + 180
            connection.execute("UPDATE attempts SET status='dispatching',worker_id=?,lease_expires_at=? WHERE id=?",
                               (ecr.WORKER, expiry, attempt["id"]))
            connection.execute("UPDATE executions SET status='dispatching' WHERE id=?", (run["id"],))
            record = self._record(b, p, sha)
            connection.execute("INSERT INTO meta VALUES(?,?)", (ADMISSION + attempt["id"], canonical_json(record).decode()))
            return dict(execution_id=run["id"], attempt_id=attempt["id"], spec_id=run["spec_id"], status="dispatching",
                lease_expires_at=expiry, spec=reader._spec(b["declaration"]), dispatch_authorized=True, command_replayed=False,
                ecr_binding=b, verification_admission=record, admission_policy=PROFILE, generic_runtime_claim=False)
        return self.runtime._mutate("attempt.claimed", self._claim_payload(b), action,
                                    expected_head=expected_head, command_id="ecr-claim:" + b["execution_id"])

    def dispatch_existing_read(self, execution_id, admission_permission_sha256, *, transport, expected_head):
        self._closed(); ecr._identifier(execution_id); require_digest(expected_head); require_digest(admission_permission_sha256)
        require(type(transport) is control.EcrControlTransport and not transport._used and not transport.receipts, "Fresh exact ECR transport required")
        transport._check()
        reader = ecr.EcrEffects(self.runtime)
        with self.runtime._read() as connection:
            b, run, _ = reader._bound(connection, execution_id)
            p = self._permission(connection, b, admission_permission_sha256)
            require(b["declaration"]["operation"] == "read_image", "Only dependent read_image can use verification admission")
            if run["status"] != "queued":
                self._admission(connection, b, p, admission_permission_sha256)
                return self.status(execution_id)
        grant = self._claim(b, admission_permission_sha256, expected_head=expected_head)
        # Validate our record even on replay; the compatible payload does not
        # let a different permission or an ordinary prior claim grant this lane.
        with self.runtime._read() as connection:
            self._admission(connection, b, p, admission_permission_sha256)
        if not grant["dispatch_authorized"]:
            return self.status(execution_id)
        error, projection, ref, retained, outcome, usable = None, None, None, False, False, False
        process_control_error = None
        try:
            def gate():
                with self.runtime._read() as connection:
                    current, run, attempt = reader._bound(connection, execution_id)
                    require(current == b, "Verification request binding changed")
                    current_p = self._permission(connection, b, admission_permission_sha256)
                    require(current_p == p, "Verification permission changed")
                    seq = self._admission(connection, b, p, admission_permission_sha256)
                    custody_seq = self._eligible(connection, b, run, attempt, p, "dispatching")
                    require(seq > custody_seq, "Verification must follow candidate custody")
                    self._lane_free(connection, own_attempt=b["attempt_id"])
            gate()
            d = b["declaration"]
            projection = _RUN(transport, "read_image", d["target"], d["image_digest"], before_call=gate)
            gate(); usable = True
        except BaseException as exc:
            error = exc
            if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)): process_control_error = exc
        finally:
            try:
                ref = reader._retain(b, transport, projection, usable); retained = True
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
            raise ecr.EcrEffectError(dict(execution_id=execution_id, private_custody_retained=retained,
                outcome_retained=outcome, dispatch_authorized=False, retry_authorized=False)) from None
        return self.status(execution_id)

    def status(self, execution_id):
        reader = ecr.EcrEffects(self.runtime)
        with self.runtime._read() as connection:
            b, _, _ = reader._bound(connection, execution_id)
            record = self.runtime._meta(connection, ADMISSION + b["attempt_id"])
            require(type(record) is dict, "Original verification admission required")
            p = self._permission(connection, b, record["permission_sha256"])
            self._admission(connection, b, p, record["permission_sha256"])
        return {**reader.status(execution_id), "admission_policy": PROFILE, "generic_runtime_claim": False}
