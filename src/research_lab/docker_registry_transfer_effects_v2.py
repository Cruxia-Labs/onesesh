"""One explicit v1 pre-push-failure recovery, in the same Runtime execution.

No generic retry, credential renewal, new work identity, or settlement. Only
canonical private original records and an explicit v2 permission authorize the
second attempt. Operator mapping/daemon facts are trusted, not IAM attestations.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import time

from . import docker_registry_transfer as base
from . import docker_registry_transfer_v2 as core
from . import docker_registry_transfer_effects as prior
from . import ecr_effects as ecr
from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map

BINDING = "docker.registry.transfer.v2:"
RESULT = "docker.registry.custody.v2:"
ACCEPTED = "docker.registry.publication.v2:"
WORKER = "docker-registry-transfer-v2"
FIELDS = prior.FIELDS | {"original_execution_id", "original_attempt_id", "original_manifest_sha256",
                        "reconciliation_command_id", "reconciliation_outcome_id"}
_RECOVER, _CLAIM, _OUTCOME = Runtime.authorize_recovery, Runtime.claim, Runtime.record_outcome
_RUN = core.DockerRegistryTransferV2.run
_id = prior._id


def reconciliation_receipt(manifest_sha256):
    return dict(kind="root_verified_pre_push_failure_v1",
        cause="destination_inspect_returns_verified_platform_child_not_source_index",
        original_manifest_sha256=manifest_sha256, completed_local_stages=4, push_invoked=False,
        local_tag_retained=True, private_auth_cleanup_complete=True, provider_effects_from_this_transfer=False,
        source_and_child_unchanged=True, billing_closed=False, recovery_authorized=False)


def candidate_receipt(complete, retained):
    return dict(kind="docker_transfer_candidate", process_profile_completed=complete, custody_retained=retained,
                publication_accepted=False, readback_required=True, reservation_released=False)


class _Recovery(Runtime):
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root)
        self.connection, self.payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "recovery.authorized" and payload == self.payload, "Exact recovery action required")
        return action(self.connection)


class _Claim(Runtime):
    def __init__(self, owner, binding):
        super().__init__(owner.runtime.root)
        self.owner, self.binding = owner, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Exact recovery claim required")
        def guarded(connection):
            b, run, attempt = self.owner._bound(connection, self.binding["execution_id"])
            require(b == self.binding, "Recovery binding changed")
            self.owner._eligible(connection, b, run, attempt, "queued")
            self.owner._daemon_free(connection, b)
            return {**action(connection), "transfer_binding": b}
        return super()._mutate(kind, {**payload, "transfer_binding": self.binding}, guarded, **kwargs)


class _Accept(Runtime):
    def __init__(self, owner, binding, read_id, ref):
        super().__init__(owner.runtime.root)
        self.owner, self.binding, self.read_id, self.ref = owner, binding, read_id, ref

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.outcome_recorded" and payload["status"] == "completed", "Exact recovery acceptance required")
        def guarded(connection):
            read_manifest = self.owner._accept_gate(connection, self.binding, self.read_id, self.ref)
            require(payload["receipt"]["read_manifest_sha256"] == read_manifest, "Readback changed before acceptance")
            result = action(connection)
            require(result["accepted"] is True, "Recovery publication was not accepted")
            value = dict(outcome_id=result["outcome_id"], read_execution_id=self.read_id, read_manifest_sha256=read_manifest)
            connection.execute("INSERT INTO meta VALUES(?,?)", (ACCEPTED + self.binding["attempt_id"], canonical_json(value).decode()))
            return result
        return super()._mutate(kind, payload, guarded, **kwargs)


class DockerTransferEffectsV2:
    __slots__ = ("runtime",)
    # Reuse the frozen canonical private/ECR readers, not their one-attempt gates.
    _private = prior.DockerTransferEffects._private
    _json = prior.DockerTransferEffects._json
    _ref = prior.DockerTransferEffects._ref
    _command = prior.DockerTransferEffects._command
    _ecr = prior.DockerTransferEffects._ecr
    _token = prior.DockerTransferEffects._token

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    def __setattr__(self, key, value):
        raise AttributeError("Recovery Runtime binding is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Recovery adapter cannot be subclassed")

    @staticmethod
    def source_fingerprints():
        return prior.DockerTransferEffects.source_fingerprints() | source_map(Path(__file__).resolve().parents[2], (
            "src/research_lab/docker_registry_transfer_v2.py", "src/research_lab/docker_registry_transfer_effects_v2.py"))

    def _closed(self):
        prior.DockerTransferEffects(self.runtime)._closed()
        require(Runtime.authorize_recovery is _RECOVER and Runtime.claim is _CLAIM
                and Runtime.record_outcome is _OUTCOME and core.DockerRegistryTransferV2.run is _RUN,
                "Recovery implementation changed")

    def _outcome_proof(self, connection, b, command_id, kind, status, receipt, ref):
        command, reply, seq = self._command(connection, command_id)
        payload = dict(attempt_id=b["attempt_id"], status=status, receipt=receipt, artifacts=[ref], actual_cost_nano_usd=None)
        row = connection.execute("SELECT * FROM outcomes WHERE id=?", (reply.get("outcome_id"),)).fetchone()
        require(row is not None and row["attempt_id"] == b["attempt_id"] and row["status"] == status
                and row["accepted"] == row["anomaly"] == 0 and row["actual_cost_nano_usd"] is None
                and row["fingerprint"] == digest(payload) and json.loads(row["receipt"]) == receipt
                and json.loads(row["artifacts"]) == [ref["sha256"]]
                and command["request_hash"] == digest(dict(kind=kind, payload=payload))
                and reply.get("execution_id") == b["execution_id"] and reply.get("status") == status
                and reply.get("accepted") is False and reply.get("anomaly") is False,
                "Original outcome and command closure required")
        return row["id"], seq

    def _claim_proof(self, connection, b, version):
        worker = prior.WORKER if version == 1 else WORKER
        key = "docker-claim:" + b["execution_id"] if version == 1 else "docker-v2-claim:" + b["attempt_id"]
        command, reply, seq = self._command(connection, key)
        require(command["request_hash"] == digest(dict(kind="attempt.claimed", payload=dict(
            execution_id=b["execution_id"], worker_id=worker, lease_seconds=base.MAX_SECONDS + 30, transfer_binding=b)))
            and reply.get("execution_id") == b["execution_id"] and reply.get("attempt_id") == b["attempt_id"]
            and reply.get("dispatch_authorized") is True and reply.get("transfer_binding") == b,
            "Original committed transfer claim required")
        return seq

    def _custody(self, connection, b, manifest_sha, version):
        d = b["declaration"]
        ref = self._ref(connection, manifest_sha)
        pointer = dict(manifest_sha256=manifest_sha, candidate=version == 2)
        require(self.runtime._meta(connection, (prior.RESULT if version == 1 else RESULT) + b["attempt_id"]) == pointer,
                "Exact original custody pointer required")
        body = self._json(connection, manifest_sha)
        expected_result = None if version == 1 else core.projection(d["source_image_id"], d["manifest_digest"])
        require(type(body) is dict and set(body) == {"schema_version", "kind", "binding", "receipts", "result",
                "cleanup_complete", "workspace", "daemon_stopped"}
                and body["schema_version"] == version and body["kind"] == "docker_transfer_private_custody_v" + str(version)
                and body["binding"] == b and body["cleanup_complete"] is True and body["daemon_stopped"] is False
                and body["result"] == expected_result, "Original exact custody body required")
        workspace = Path(body["workspace"])
        require(workspace.parent == self.runtime.root and workspace.name.startswith("docker-transfer-"), "Original private workspace required")
        prefix = [d["profile"]["docker_path"], "--config", str(workspace), "--host", d["profile"]["daemon_endpoint"]]
        commands = core.process_args(d["source_image_id"], d["manifest_digest"])[:4 if version == 1 else 5]
        rows, total = body["receipts"], 0
        require(type(rows) is list and len(rows) == len(commands), "Exact completed stage count required")
        for row, (stage, args) in zip(rows, commands):
            require(type(row) is dict and set(row) == {"stage", "request", "result"} and row["stage"] == stage,
                    "Original fixed stage sequence required")
            result = row["result"]
            require(type(result) is dict and set(result) == {"returncode", "failure", "stdout", "stderr"}
                    and type(result["returncode"]) is int and result["returncode"] == 0 and result["failure"] is None,
                    "Completed nontruncated process required")
            for artifact in (row["request"], result["stdout"], result["stderr"]):
                require(type(artifact) is dict and artifact == self._ref(connection, artifact["sha256"]), "Original process reference required")
            require(self._json(connection, row["request"]["sha256"]) == {"argv": prefix + args}, "Exact original process argv required")
            stdout = self._private(connection, result["stdout"]["sha256"], base.MAX_OUTPUT, "application/octet-stream")
            stderr = self._private(connection, result["stderr"]["sha256"], base.MAX_OUTPUT, "application/octet-stream")
            total += len(stdout) + len(stderr)
            require(version != 1 or stderr == b"", "Original no-push profile has unexpected diagnostics")
            core.verify_output(stage, stdout, d["profile"], d["source_image_id"], d["manifest_digest"])
        require(total <= d["max_output_bytes"], "Original output bound exceeded")
        key = ("docker-custody:" if version == 1 else "docker-v2-custody:") + b["attempt_id"]
        command, reply, seq = self._command(connection, key)
        kind = "docker.transfer.custody_retained" if version == 1 else "docker.transfer.v2.custody_retained"
        require(command["request_hash"] == digest(dict(kind=kind, payload=dict(attempt_id=b["attempt_id"], manifest_sha256=manifest_sha)))
                and {k: v for k, v in reply.items() if k != "head"} == pointer, "Original custody command required")
        return ref, seq

    def _original(self, connection, d):
        b = self.runtime._meta(connection, prior.BINDING + d["original_execution_id"])
        require(type(b) is dict and set(b) == {"schema_version", "execution_id", "attempt_id", "spec_id", "declaration"}
                and b["schema_version"] == 1 and b["execution_id"] == d["original_execution_id"]
                and b["attempt_id"] == d["original_attempt_id"], "Exact original v1 binding required")
        old = b["declaration"]
        prior.DockerTransferEffects(self.runtime)._configuration(connection, old, fresh_token=False)
        for key in ("source_image_id", "manifest_digest", "profile", "token_execution_id", "token_manifest_sha256"):
            require(d[key] == old[key], "Recovery cannot replace image, daemon or token identity")
        run = self.runtime._row(connection, "executions", b["execution_id"])
        attempt = self.runtime._row(connection, "attempts", b["attempt_id"])
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        require(run["spec_id"] == b["spec_id"] and spec == prior.DockerTransferEffects._spec(old)
                and run["resource"] == "cpu" and run["investigator_id"] is None
                and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == old["reservation_nano_usd"]
                and not run["needs_reconciliation"] and run["settled_spend_nano_usd"] is None
                and attempt["execution_id"] == b["execution_id"] and attempt["ordinal"] == 1
                and attempt["status"] == "failed" and attempt["worker_id"] == prior.WORKER and not attempt["settled"],
                "Original failed unsettled publication required")
        claim_seq = self._claim_proof(connection, b, 1)
        ref, custody_seq = self._custody(connection, b, d["original_manifest_sha256"], 1)
        original_id, outcome_seq = self._outcome_proof(connection, b, "docker-outcome:" + b["attempt_id"],
            "attempt.outcome_recorded", "uncertain", candidate_receipt(False, True), ref)
        reconcile_id, reconcile_seq = self._outcome_proof(connection, b, d["reconciliation_command_id"],
            "attempt.reconciled", "failed", reconciliation_receipt(ref["sha256"]), ref)
        outcomes = connection.execute("SELECT id FROM outcomes WHERE attempt_id=?", (b["attempt_id"],)).fetchall()
        require({row["id"] for row in outcomes} == {original_id, reconcile_id}
                and reconcile_id == d["reconciliation_outcome_id"] and claim_seq < custody_seq < outcome_seq < reconcile_seq,
                "Exact no-push reconciliation closure required")
        return b, run, reconcile_seq

    def _configuration(self, connection, d, *, fresh_token=True):
        require(type(d) is dict and set(d) == FIELDS and type(d["schema_version"]) is int and d["schema_version"] == 2,
                "Exact recovery declaration required")
        for key in ("original_execution_id", "original_attempt_id", "reconciliation_command_id", "reconciliation_outcome_id"):
            _id(d[key])
        for key in ("qualification_sha256", "permission_sha256", "original_manifest_sha256"):
            require_digest(d[key])
        base.image_digest(d["source_image_id"]); base.image_digest(d["manifest_digest"]); base.validate_profile(d["profile"])
        require(d["source_image_id"] != d["manifest_digest"] and d["source_sha256"] == self.source_fingerprints(), "Exact reviewed recovery sources required")
        require(type(d["timeout_seconds"]) is int and 1 <= d["timeout_seconds"] <= base.MAX_SECONDS
                and type(d["max_output_bytes"]) is int and 1024 <= d["max_output_bytes"] <= base.MAX_OUTPUT
                and type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15
                and type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800, "Bounded recovery authority required")
        old, run, _ = self._original(connection, d)
        require(d["reservation_nano_usd"] >= run["original_reservation_nano_usd"], "Full new attempt reservation required")
        expected = dict(schema_version=2, kind="trusted_root_docker_recovery_permission_v2",
                        declaration_sha256=digest({k: v for k, v in d.items() if k != "permission_sha256"}))
        permission = self._json(connection, d["permission_sha256"])
        require(type(permission) is dict and set(permission) == set(expected) | {"evidence_sha256"}
                and {k: v for k, v in permission.items() if k != "evidence_sha256"} == expected, "Exact recovery permission required")
        self._private(connection, permission["evidence_sha256"], 1024 * 1024)
        expected = dict(schema_version=2, kind="trusted_root_docker_profile_v2", profile_sha256=digest(d["profile"]),
            source_image_id=d["source_image_id"], manifest_digest=d["manifest_digest"], inspection_contract=core.INSPECTION_CONTRACT,
            prior_qualification_sha256=old["declaration"]["qualification_sha256"], original_manifest_sha256=d["original_manifest_sha256"],
            exclusive_daemon_and_tag_ownership=True, source_platform_child_verified=True, prior_dispatcher_stopped=True)
        qualification = self._json(connection, d["qualification_sha256"])
        require(type(qualification) is dict and set(qualification) == set(expected) | {"evidence_sha256"}
                and {k: v for k, v in qualification.items() if k != "evidence_sha256"} == expected, "Exact corrected profile qualification required")
        self._private(connection, qualification["evidence_sha256"], 1024 * 1024)
        return self._token(connection, d, fresh_token)

    def prepare_recovery(self, execution_id, declaration, *, expected_head, command_id):
        self._closed(); _id(execution_id); _id(command_id); require_digest(expected_head)
        d = json.loads(canonical_json(declaration))
        def action(connection):
            self._configuration(connection, d)
            require(d["original_execution_id"] == execution_id and self.runtime._meta(connection, BINDING + execution_id) is None,
                    "One deliberate recovery of the original execution required")
            old, run, _ = self._original(connection, d)
            require(connection.execute("SELECT COUNT(*) FROM attempts WHERE execution_id=?", (execution_id,)).fetchone()[0] == 1
                    and run["status"] == "failed" and run["accepted_result_id"] is None
                    and run["reservation_nano_usd"] == run["original_reservation_nano_usd"]
                    and self.runtime._meta(connection, "paused") is False
                    and d["timeout_seconds"] + 10 < d["expires_at"] - time.time() <= 3600, "Fresh first recovery required")
            self._daemon_free(connection, dict(execution_id=execution_id, declaration=d))
            payload = dict(execution_id=execution_id, reason="Explicit qualified index-to-child pre-push recovery v2",
                           additional_reservation_nano_usd=d["reservation_nano_usd"])
            job = _RECOVER(_Recovery(self.runtime, connection, payload), **payload)
            b = dict(schema_version=2, execution_id=execution_id, attempt_id=job["attempt_id"], spec_id=old["spec_id"],
                     original_attempt_id=old["attempt_id"], declaration=d, prepare_command_id=command_id)
            connection.execute("INSERT INTO meta VALUES(?,?)", (BINDING + execution_id, canonical_json(b).decode()))
            return {**job, "spec_id": old["spec_id"], "dispatch_authorized": False}
        return self.runtime._mutate("docker.transfer.recovery_prepared", dict(execution_id=execution_id, declaration_sha256=digest(d)),
                                    action, expected_head=expected_head, command_id=command_id)

    def _bound(self, connection, execution_id):
        _id(execution_id)
        b = self.runtime._meta(connection, BINDING + execution_id)
        require(type(b) is dict and set(b) == {"schema_version", "execution_id", "attempt_id", "spec_id", "original_attempt_id",
                "declaration", "prepare_command_id"} and b["schema_version"] == 2 and b["execution_id"] == execution_id,
                "Original recovery binding required")
        run = self.runtime._row(connection, "executions", execution_id)
        rows = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (execution_id,)).fetchall()
        require(len(rows) == 2 and rows[0]["id"] == b["original_attempt_id"] == b["declaration"]["original_attempt_id"]
                and rows[1]["id"] == b["attempt_id"] and rows[1]["ordinal"] == 2
                and run["spec_id"] == b["spec_id"] and b["declaration"]["original_execution_id"] == execution_id
                and rows[1]["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"], "Exact second attempt required")
        command, reply, _ = self._command(connection, b["prepare_command_id"])
        require(command["request_hash"] == digest(dict(kind="docker.transfer.recovery_prepared", payload=dict(
                    execution_id=execution_id, declaration_sha256=digest(b["declaration"]))))
                and {k: v for k, v in reply.items() if k != "head"} == dict(execution_id=execution_id,
                    attempt_id=b["attempt_id"], status="queued", added_reservation_nano_usd=b["declaration"]["reservation_nano_usd"],
                    spec_id=b["spec_id"], dispatch_authorized=False), "Original atomic recovery command required")
        return b, run, rows[1]

    def _daemon_free(self, connection, b):
        for row in connection.execute("SELECT id FROM executions WHERE status IN ('dispatching','running','uncertain') OR needs_reconciliation=1"):
            if row["id"] == b["execution_id"]:
                continue
            for prefix in (prior.BINDING, BINDING):
                old = self.runtime._meta(connection, prefix + row["id"])
                require(old is None or old["declaration"]["profile"]["daemon_endpoint"] != b["declaration"]["profile"]["daemon_endpoint"],
                        "Unresolved transfer owns this Docker daemon")

    def _hold(self, connection, b, run, attempt):
        require(self.runtime._meta(connection, "authority") is not None and self.runtime._budget(connection)["available_nano_usd"] >= 0
                and self.runtime._meta(connection, "paused") is False and time.time() < b["declaration"]["expires_at"]
                and not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
                and run["accepted_result_id"] is None
                and run["reservation_nano_usd"] == run["original_reservation_nano_usd"] + b["declaration"]["reservation_nano_usd"],
                "Current authority and both unsettled holds required")

    def _eligible(self, connection, b, run, attempt, state):
        self._closed(); self._configuration(connection, b["declaration"]); self._hold(connection, b, run, attempt)
        require(run["status"] == attempt["status"] == state
                and (state == "queued" or attempt["worker_id"] == WORKER)
                and connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchone() is None,
                "Original fresh recovery claim required")
        self._daemon_free(connection, b)

    def _retain(self, b, transport, result):
        rows = []
        for receipt in transport.receipts:
            row = dict(stage=receipt.stage, request=self.runtime.register_artifact(receipt.request,
                purpose="private_continuation", media_type="application/json")["artifact"], result=None)
            if receipt.result is not None:
                p = receipt.result
                row["result"] = dict(returncode=p.returncode, failure=p.failure,
                    stdout=self.runtime.register_artifact(p.stdout, purpose="private_continuation")["artifact"],
                    stderr=self.runtime.register_artifact(p.stderr, purpose="private_continuation")["artifact"])
            rows.append(row)
        body = dict(schema_version=2, kind="docker_transfer_private_custody_v2", binding=b, receipts=rows, result=result,
                    cleanup_complete=transport._cleanup_complete, workspace=transport._workspace, daemon_stopped=False)
        ref = self.runtime.register_artifact(canonical_json(body), purpose="private_continuation", media_type="application/json")["artifact"]
        def action(connection):
            current, _, _ = self._bound(connection, b["execution_id"])
            require(current == b and self.runtime._meta(connection, RESULT + b["attempt_id"]) is None, "Original unpublished recovery custody required")
            self._json(connection, ref["sha256"])
            pointer = dict(manifest_sha256=ref["sha256"], candidate=result is not None and transport._cleanup_complete)
            connection.execute("INSERT INTO meta VALUES(?,?)", (RESULT + b["attempt_id"], canonical_json(pointer).decode()))
            return pointer
        self.runtime._mutate("docker.transfer.v2.custody_retained", dict(attempt_id=b["attempt_id"], manifest_sha256=ref["sha256"]),
                             action, command_id="docker-v2-custody:" + b["attempt_id"])
        return ref

    def dispatch_once(self, execution_id, *, transport, expected_head):
        self._closed(); require_digest(expected_head)
        require(type(transport) is core.DockerRegistryTransferV2 and not transport._used and not transport.receipts, "Fresh exact v2 capability required")
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
        if run["status"] != "queued":
            return self.status(execution_id)
        require(transport.profile == b["declaration"]["profile"], "Exact declared Docker profile required")
        grant = _CLAIM(_Claim(self, b), execution_id, WORKER, lease_seconds=base.MAX_SECONDS + 30,
                       expected_head=expected_head, command_id="docker-v2-claim:" + b["attempt_id"])
        if not grant["dispatch_authorized"]:
            return self.status(execution_id)
        result, ref, error, control_error, retained, outcome = None, None, None, None, False, False
        try:
            def gate():
                with self.runtime._read() as connection:
                    current, run, attempt = self._bound(connection, execution_id)
                    require(current == b, "Recovery claim changed")
                    self._eligible(connection, b, run, attempt, "dispatching")
            gate()
            with self.runtime._read() as connection:
                password, _ = self._configuration(connection, b["declaration"])
            d = b["declaration"]
            result = _RUN(transport, d["source_image_id"], d["manifest_digest"], password, workspace_parent=self.runtime.root,
                          timeout_seconds=d["timeout_seconds"], max_output_bytes=d["max_output_bytes"], before_process=gate)
            gate()
        except BaseException as exc:
            error = exc
            if isinstance(exc, base.PROCESS_CONTROL): control_error = exc
        finally:
            try:
                ref = self._retain(b, transport, result if error is None else None); retained = True
            except BaseException as exc:
                if control_error is None and isinstance(exc, base.PROCESS_CONTROL): control_error = exc
            try:
                self.runtime.record_outcome(b["attempt_id"], "uncertain", receipt=candidate_receipt(error is None and result is not None, retained),
                    artifacts=[ref] if ref else [], actual_cost_nano_usd=None, command_id="docker-v2-outcome:" + b["attempt_id"])
                outcome = True
            except BaseException as exc:
                if control_error is None and isinstance(exc, base.PROCESS_CONTROL): control_error = exc
        if control_error is not None:
            control_error.docker_retention_failed = not (retained and outcome)
            raise control_error
        if error is not None or not (retained and outcome):
            raise base.TransferError() from None
        return self.status(execution_id)

    def _accept_gate(self, connection, b, read_id, ref):
        current, run, attempt = self._bound(connection, b["execution_id"])
        require(current == b, "Original recovery candidate required")
        _, target = self._configuration(connection, b["declaration"], fresh_token=False)
        self._hold(connection, b, run, attempt)
        require(run["status"] == attempt["status"] == "uncertain" and attempt["worker_id"] == WORKER, "Unresolved recovery candidate required")
        claim_seq = self._claim_proof(connection, b, 2)
        original_ref, custody_seq = self._custody(connection, b, ref["sha256"], 2)
        require(ref == original_ref, "Original candidate reference required")
        outcome_id, outcome_seq = self._outcome_proof(connection, b, "docker-v2-outcome:" + attempt["id"],
            "attempt.outcome_recorded", "uncertain", candidate_receipt(True, True), ref)
        rows = connection.execute("SELECT id FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchall()
        require([row["id"] for row in rows] == [outcome_id] and claim_seq < custody_seq < outcome_seq, "Original candidate outcome required")
        reader = ecr.EcrEffects(self.runtime)
        rb, _, _ = reader._bound(connection, read_id)
        pointer = self.runtime._meta(connection, ecr.RESULT + rb["attempt_id"])
        require(type(pointer) is dict, "Original ECR readback custody required")
        d = b["declaration"]
        rd, _, (request, response), read_seq = self._ecr(connection, read_id, pointer["manifest_sha256"], "read_image")
        require(rd["target"] == target and rd["image_digest"] == d["manifest_digest"] and read_seq > custody_seq,
                "Fresh post-recovery exact ECR readback required")
        require(request == dict(registryId=base.ACCOUNT, repositoryName=ecr.control.REPOSITORY,
            imageIds=[{"imageDigest": d["manifest_digest"]}], acceptedMediaTypes=["application/vnd.oci.image.manifest.v1+json"]), "Exact original readback request required")
        images = response.get("images")
        require(not response.get("failures") and type(images) is list and len(images) == 1, "Single original readback required")
        image = images[0]
        require(image.get("registryId") == base.ACCOUNT and image.get("repositoryName") == ecr.control.REPOSITORY
                and image.get("imageId", {}).get("imageDigest") == d["manifest_digest"]
                and image.get("imageManifestMediaType") == "application/vnd.oci.image.manifest.v1+json"
                and type(image.get("imageManifest")) is str and "sha256:" + hashlib.sha256(image["imageManifest"].encode()).hexdigest() == d["manifest_digest"],
                "Exact registry child manifest bytes required")
        return pointer["manifest_sha256"]

    def accept_readback(self, execution_id, read_execution_id, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _id(command_id); _id(read_execution_id)
        with self.runtime._read() as connection:
            b, _, attempt = self._bound(connection, execution_id)
            pointer = self.runtime._meta(connection, RESULT + attempt["id"])
            require(type(pointer) is dict, "Original recovery custody required")
            ref = self._ref(connection, pointer["manifest_sha256"])
            read_manifest = self._accept_gate(connection, b, read_execution_id, ref)
        return _OUTCOME(_Accept(self, b, read_execution_id, ref), b["attempt_id"], "completed",
            receipt=dict(kind="docker_publication_readback_v2", read_execution_id=read_execution_id, read_manifest_sha256=read_manifest,
                manifest_digest=b["declaration"]["manifest_digest"], publication_accepted=True, image_qualified=False, billing_closed=False),
            artifacts=[ref], actual_cost_nano_usd=None, expected_head=expected_head, command_id=command_id)

    def status(self, execution_id):
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
            accepted = self.runtime._meta(connection, ACCEPTED + b["attempt_id"])
            return dict(execution_id=execution_id, attempt_id=b["attempt_id"], original_attempt_id=b["original_attempt_id"], status=run["status"],
                private_custody=self.runtime._meta(connection, RESULT + b["attempt_id"]), reservation_nano_usd=run["reservation_nano_usd"],
                needs_reconciliation=bool(run["needs_reconciliation"]), publication_accepted=type(accepted) is dict
                    and accepted.get("outcome_id") == run["accepted_result_id"] and run["status"] == "completed" and not run["needs_reconciliation"],
                image_qualified=False, billing_closed=False, retry_authorized=False, dispatch_authorized=False, read_only=True)
