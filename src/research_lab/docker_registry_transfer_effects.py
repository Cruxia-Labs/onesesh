"""One Docker transfer in the existing Runtime; acceptance needs exact ECR readback.

Private root profile/permission attestations are trusted facts, not IAM or daemon
ownership evaluators. No cloud command, token issuance or second ledger exists.
"""
from __future__ import annotations

import base64
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import time

from . import docker_registry_transfer as core
from . import ecr_effects as ecr
from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map

BINDING = "docker.registry.transfer.v1:"
RESULT = "docker.registry.custody.v1:"
ACCEPTED = "docker.registry.publication.v1:"
WORKER = "docker-registry-transfer-v1"
FIELDS = {"schema_version", "source_image_id", "manifest_digest", "profile", "qualification_sha256",
          "token_execution_id", "token_manifest_sha256", "permission_sha256", "source_sha256",
          "reservation_nano_usd", "expires_at", "timeout_seconds", "max_output_bytes"}
_SUBMIT, _CLAIM, _OUTCOME = Runtime.submit, Runtime.claim, Runtime.record_outcome
_RUN = core.DockerRegistryTransfer.run


def _id(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value), "Bounded transfer identity required")


class _Submission(Runtime):
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root)
        self.connection, self.payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "execution.submitted" and payload == self.payload, "Exact transfer submission required")
        return action(self.connection)


class _Claim(Runtime):
    def __init__(self, owner, binding):
        super().__init__(owner.runtime.root)
        self.owner, self.binding = owner, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Exact transfer claim required")
        def guarded(connection):
            b, run, attempt = self.owner._bound(connection, self.binding["execution_id"])
            require(b == self.binding, "Transfer binding changed")
            self.owner._eligible(connection, b, run, attempt, "queued")
            for row in connection.execute("SELECT id FROM executions WHERE status IN ('dispatching','running','uncertain') OR needs_reconciliation=1"):
                old = self._meta(connection, BINDING + row["id"])
                require(old is None or old["declaration"]["profile"]["daemon_endpoint"] != b["declaration"]["profile"]["daemon_endpoint"],
                        "Unresolved transfer owns this Docker daemon")
            return {**action(connection), "transfer_binding": b}
        return super()._mutate(kind, {**payload, "transfer_binding": self.binding}, guarded, **kwargs)


class _Accept(Runtime):
    def __init__(self, owner, binding, read_id, manifest_ref):
        super().__init__(owner.runtime.root)
        self.owner, self.binding, self.read_id, self.manifest_ref = owner, binding, read_id, manifest_ref

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.outcome_recorded" and payload["status"] == "completed", "Exact publication outcome required")
        def guarded(connection):
            read_manifest = self.owner._accept_gate(connection, self.binding, self.read_id, self.manifest_ref)
            require(payload["receipt"]["read_manifest_sha256"] == read_manifest, "Original readback changed before acceptance")
            result = action(connection)
            require(result["accepted"] is True, "Publication outcome was not accepted")
            value = dict(outcome_id=result["outcome_id"], read_execution_id=self.read_id, read_manifest_sha256=read_manifest)
            connection.execute("INSERT INTO meta VALUES(?,?)", (ACCEPTED + self.binding["attempt_id"], canonical_json(value).decode()))
            return result
        return super()._mutate(kind, payload, guarded, **kwargs)


class DockerTransferEffects:
    __slots__ = ("runtime",)

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    def __setattr__(self, key, value):
        raise AttributeError("Transfer Runtime binding is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Transfer adapter cannot be subclassed")

    @staticmethod
    def source_fingerprints():
        names = ("contracts.py", "artifacts.py", "source_phase.py", "runtime.py", "ecr_control.py", "ecr_effects.py",
                 "docker_registry_transfer.py", "docker_registry_transfer_effects.py")
        return source_map(Path(__file__).resolve().parents[2], tuple("src/research_lab/" + n for n in names))

    def _closed(self):
        require(Runtime.submit is _SUBMIT and Runtime.claim is _CLAIM and Runtime.record_outcome is _OUTCOME
                and core.DockerRegistryTransfer.run is _RUN, "Transfer implementation changed")

    def _private(self, connection, sha, maximum=core.MAX_OUTPUT + 65536, media_type=None):
        return ecr.EcrEffects(self.runtime)._private(connection, sha, maximum, media_type)

    def _json(self, connection, sha, maximum=65536):
        blob = self._private(connection, sha, maximum, "application/json")
        value = json.loads(blob)
        require(canonical_json(value) == blob, "Canonical private transfer record required")
        return value

    def _ref(self, connection, sha):
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["purpose"] == row["visibility"] == "private_continuation", "Private custody role required")
        return {k: row[k] for k in ("sha256", "size_bytes", "media_type", "visibility")} | {"schema_version": 1}

    def _command(self, connection, command_id):
        row = connection.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone()
        require(row is not None, "Original committed command required")
        response = json.loads(row["response"])
        event = connection.execute("SELECT seq FROM events WHERE hash=?", (response.get("head"),)).fetchone()
        require(event is not None, "Original command event required")
        return row, response, event[0]

    def _ecr(self, connection, execution_id, manifest_sha, operation):
        """Validate original stored permission, claim, accepted outcome and raw CAS.

        Caller provides identities only. No response/projection dictionary from
        the caller is accepted as proof; the exact retained bytes are rehashed.
        """
        reader = ecr.EcrEffects(self.runtime)
        b, run, attempt = reader._bound(connection, execution_id)
        d = b["declaration"]
        reader._configuration(connection, d)
        require(d["operation"] == operation and d["target"]["account_id"] == core.ACCOUNT
                and run["status"] == attempt["status"] == "completed" and not run["needs_reconciliation"]
                and attempt["worker_id"] == ecr.WORKER and run["accepted_result_id"] is not None,
                "Completed exact ECR provenance required")
        claim, _, claim_seq = self._command(connection, "ecr-claim:" + execution_id)
        require(claim["request_hash"] == digest({"kind": "attempt.claimed", "payload": dict(execution_id=execution_id,
            worker_id=ecr.WORKER, lease_seconds=180, ecr_binding=b)}), "Original ECR claim changed")
        pointer = self.runtime._meta(connection, ecr.RESULT + attempt["id"])
        require(type(pointer) is dict and pointer == {"manifest_sha256": manifest_sha, "receipt_count": 2}, "Original ECR custody pointer required")
        body = self._json(connection, manifest_sha)
        require(set(body) == {"schema_version", "kind", "binding", "receipts", "projection", "password", "authority_usable_after_call",
                             "credential_authorized", "image_qualified", "billing_closed"}
                and body["schema_version"] == 1 and body["kind"] == "ecr_control_private_custody_v1" and body["binding"] == b
                and body["authority_usable_after_call"] is True and body["credential_authorized"] is False
                and body["image_qualified"] is False and body["billing_closed"] is False, "Exact ECR custody binding required")
        ref = self._ref(connection, manifest_sha)
        receipt = dict(kind="ecr_control", api_profile_completed=True, private_custody_retained=True, credential_authorized=False,
                       image_qualified=False, billing_closed=False, reservation_released=False)
        payload = dict(attempt_id=attempt["id"], status="completed", receipt=receipt, artifacts=[ref], actual_cost_nano_usd=None)
        outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (run["accepted_result_id"],)).fetchone()
        require(outcome is not None and outcome["attempt_id"] == attempt["id"] and outcome["status"] == "completed"
                and outcome["accepted"] == 1 and outcome["anomaly"] == 0 and outcome["fingerprint"] == digest(payload)
                and json.loads(outcome["receipt"]) == receipt and json.loads(outcome["artifacts"]) == [manifest_sha],
                "Accepted ECR outcome/custody changed")
        command, reply, _ = self._command(connection, "ecr-outcome:" + attempt["id"])
        require(command["request_hash"] == digest({"kind": "attempt.outcome_recorded", "payload": payload})
                and reply.get("outcome_id") == outcome["id"], "Original ECR outcome command required")
        rows = body["receipts"]
        require(type(rows) is list and len(rows) == 2, "Original bounded ECR receipt pair required")
        values = []
        for row, method in zip(rows, ("GetCallerIdentity", "GetAuthorizationToken" if operation == "issue_token" else "BatchGetImage")):
            require(type(row) is dict and set(row) == {"method", "request", "response", "attempted", "acknowledged"}
                    and row["method"] == method and row["attempted"] is True and row["acknowledged"] is True,
                    "Acknowledged original ECR calls required")
            for key in ("request", "response"):
                require(type(row[key]) is dict and row[key] == self._ref(connection, row[key]["sha256"]), "Exact original ECR reference required")
            request = json.loads(self._private(connection, row["request"]["sha256"], 65536, "application/octet-stream"))
            response = self._json(connection, row["response"]["sha256"], ecr.control.MAX_RESPONSE)
            ecr.control._ack(response)
            values.append((request, response))
        require(values[0][0] == {} and values[0][1].get("Account") == core.ACCOUNT
                and values[0][1].get("Arn") == d["target"]["principal_arn"], "Original STS receipt differs")
        return d, body, values[1], claim_seq

    def _token(self, connection, d, fresh):
        prior, body, (request, response), _ = self._ecr(connection, d["token_execution_id"], d["token_manifest_sha256"], "issue_token")
        require(prior["credential_phase"] == "push" and request == {}, "Original push issuance required")
        values = response.get("authorizationData")
        require(type(values) is list and len(values) == 1, "Original single token required")
        value = values[0]
        require(value.get("proxyEndpoint") == "https://" + core.REGISTRY, "Exact push credential endpoint required")
        expiry = datetime.fromisoformat(value["expiresAt"]["sdk_datetime_utc"])
        require(expiry.utcoffset() is not None, "Original aware token expiry required")
        require(type(body["password"]) is dict and body["password"] == self._ref(connection, body["password"]["sha256"]), "Original password reference required")
        password = self._private(connection, body["password"]["sha256"], 16384, "application/octet-stream")
        require(base64.b64decode(value["authorizationToken"], validate=True) == b"AWS:" + password,
                "Original token/password closure differs")
        projection = dict(registry_id=core.ACCOUNT, declared_repository=ecr.control.REPOSITORY,
            proxy_endpoint="https://" + core.REGISTRY, expires_at=expiry.isoformat(), repository_scope_provider_verified=False)
        require(body["projection"] == projection and (not fresh or expiry.timestamp() > time.time() + d["timeout_seconds"] + 10),
                "Fresh exact push credential custody required")
        return password, prior["target"]

    def _configuration(self, connection, d, *, fresh_token=True):
        require(type(d) is dict and set(d) == FIELDS and type(d["schema_version"]) is int and d["schema_version"] == 1,
                "Exact transfer declaration required")
        core.image_digest(d["source_image_id"]); core.image_digest(d["manifest_digest"]); core.validate_profile(d["profile"])
        require(d["source_sha256"] == self.source_fingerprints(), "Reviewed transfer sources changed")
        require(type(d["timeout_seconds"]) is int and 1 <= d["timeout_seconds"] <= core.MAX_SECONDS
                and type(d["max_output_bytes"]) is int and 1024 <= d["max_output_bytes"] <= core.MAX_OUTPUT
                and type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15
                and type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800, "Bounded transfer authority required")
        permission = self._json(connection, d["permission_sha256"])
        require(type(permission) is dict and set(permission) == {"schema_version", "kind", "declaration_sha256", "evidence_sha256"}
                and {k: v for k, v in permission.items() if k != "evidence_sha256"} == dict(schema_version=1,
                    kind="trusted_root_docker_transfer_permission_v1", declaration_sha256=digest({k: v for k, v in d.items() if k != "permission_sha256"})),
                "Original canonical transfer permission required")
        self._private(connection, permission["evidence_sha256"], 1024 * 1024)
        qualification = self._json(connection, d["qualification_sha256"])
        expected = dict(schema_version=1, kind="trusted_root_docker_profile_v1", profile_sha256=digest(d["profile"]),
            source_image_id=d["source_image_id"], manifest_digest=d["manifest_digest"], inspection_contract="docker29-id-os-architecture-v1",
            exclusive_daemon_and_tag_ownership=True, source_platform_child_verified=True)
        require(type(qualification) is dict and set(qualification) == set(expected) | {"evidence_sha256"}
                and {k: v for k, v in qualification.items() if k != "evidence_sha256"} == expected,
                "Exact private Docker qualification required")
        self._private(connection, qualification["evidence_sha256"], 1024 * 1024)
        return self._token(connection, d, fresh_token)

    @staticmethod
    def _spec(d):
        return dict(schema_version=1, kind="docker_registry_transfer_v1", source_image_id=d["source_image_id"],
                    manifest_digest=d["manifest_digest"], destination=core.destination(d["manifest_digest"]))

    def prepare(self, declaration, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _id(command_id)
        d = json.loads(canonical_json(declaration))
        def action(connection):
            self._configuration(connection, d)
            require(d["timeout_seconds"] + 10 < d["expires_at"] - time.time() <= 3600
                    and self.runtime._meta(connection, "paused") is False, "Fresh transfer authority required")
            payload = dict(spec=self._spec(d), resource="cpu", reservation_nano_usd=d["reservation_nano_usd"],
                           replication=False, investigator_id=None, tool_call_id=None)
            job = _SUBMIT(_Submission(self.runtime, connection, payload), **payload)
            if not job["deduplicated"]:
                binding = dict(schema_version=1, execution_id=job["execution_id"], attempt_id=job["attempt_id"], spec_id=job["spec_id"], declaration=d)
                connection.execute("INSERT INTO meta VALUES(?,?)", (BINDING + job["execution_id"], canonical_json(binding).decode()))
            return {**job, "dispatch_authorized": False}
        return self.runtime._mutate("docker.transfer.prepared", {"declaration_sha256": digest(d)}, action, expected_head=expected_head, command_id=command_id)

    def _bound(self, connection, execution_id):
        _id(execution_id)
        b = self.runtime._meta(connection, BINDING + execution_id)
        require(type(b) is dict and set(b) == {"schema_version", "execution_id", "attempt_id", "spec_id", "declaration"}
                and b["schema_version"] == 1 and b["execution_id"] == execution_id, "Original transfer binding required")
        run = self.runtime._row(connection, "executions", execution_id)
        attempts = connection.execute("SELECT * FROM attempts WHERE execution_id=?", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["id"] == b["attempt_id"], "Transfer recovery attempt unsupported")
        attempt = attempts[0]
        spec = connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(run["spec_id"] == b["spec_id"] and run["resource"] == "cpu" and run["investigator_id"] is None
                and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"]
                and json.loads(spec[0]) == self._spec(b["declaration"]), "Original transfer obligation changed")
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
                "Original fresh transfer claim/hold required")
        require(state == "queued" or attempt["worker_id"] == WORKER, "Original transfer worker required")

    def _retain(self, b, transport, result):
        rows = []
        for receipt in transport.receipts:
            request = self.runtime.register_artifact(receipt.request, purpose="private_continuation", media_type="application/json")["artifact"]
            row = dict(stage=receipt.stage, request=request, result=None)
            if receipt.result is not None:
                p = receipt.result
                row["result"] = dict(returncode=p.returncode, failure=p.failure,
                    stdout=self.runtime.register_artifact(p.stdout, purpose="private_continuation")["artifact"],
                    stderr=self.runtime.register_artifact(p.stderr, purpose="private_continuation")["artifact"])
            rows.append(row)
        body = dict(schema_version=1, kind="docker_transfer_private_custody_v1", binding=b, receipts=rows, result=result,
                    cleanup_complete=transport._cleanup_complete, workspace=transport._workspace, daemon_stopped=False)
        ref = self.runtime.register_artifact(canonical_json(body), purpose="private_continuation", media_type="application/json")["artifact"]
        def action(connection):
            current, _, _ = self._bound(connection, b["execution_id"])
            require(current == b and self.runtime._meta(connection, RESULT + b["attempt_id"]) is None, "Original unpublished transfer custody required")
            self._json(connection, ref["sha256"])
            pointer = dict(manifest_sha256=ref["sha256"], candidate=result is not None and transport._cleanup_complete)
            connection.execute("INSERT INTO meta VALUES(?,?)", (RESULT + b["attempt_id"], canonical_json(pointer).decode()))
            return pointer
        self.runtime._mutate("docker.transfer.custody_retained", {"attempt_id": b["attempt_id"], "manifest_sha256": ref["sha256"]},
                             action, command_id="docker-custody:" + b["attempt_id"])
        return ref

    def dispatch_once(self, execution_id, *, transport, expected_head):
        self._closed(); require_digest(expected_head)
        require(type(transport) is core.DockerRegistryTransfer and not transport._used and not transport.receipts, "Fresh exact Docker capability required")
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
        if run["status"] != "queued":
            return self.status(execution_id)
        require(transport.profile == b["declaration"]["profile"], "Exact declared Docker profile required")
        grant = _CLAIM(_Claim(self, b), execution_id, WORKER, lease_seconds=core.MAX_SECONDS + 30,
                       expected_head=expected_head, command_id="docker-claim:" + execution_id)
        if not grant["dispatch_authorized"]:
            return self.status(execution_id)
        result, ref, error, control_error, retained, outcome = None, None, None, None, False, False
        try:
            def gate():
                with self.runtime._read() as connection:
                    current, run, attempt = self._bound(connection, execution_id)
                    require(current == b, "Transfer claim changed")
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
            if isinstance(exc, core.PROCESS_CONTROL): control_error = exc
        finally:
            try:
                ref = self._retain(b, transport, result if error is None else None); retained = True
            except BaseException as exc:
                if control_error is None and isinstance(exc, core.PROCESS_CONTROL): control_error = exc
            try:
                self.runtime.record_outcome(b["attempt_id"], "uncertain", receipt=dict(kind="docker_transfer_candidate",
                    process_profile_completed=error is None and result is not None, custody_retained=retained,
                    publication_accepted=False, readback_required=True, reservation_released=False),
                    artifacts=[ref] if ref else [], actual_cost_nano_usd=None, command_id="docker-outcome:" + b["attempt_id"])
                outcome = True
            except BaseException as exc:
                if control_error is None and isinstance(exc, core.PROCESS_CONTROL): control_error = exc
        if control_error is not None:
            control_error.docker_retention_failed = not (retained and outcome)
            raise control_error
        if error is not None or not (retained and outcome):
            raise core.TransferError() from None
        return self.status(execution_id)

    def status(self, execution_id):
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
            accepted = self.runtime._meta(connection, ACCEPTED + b["attempt_id"])
            return dict(execution_id=execution_id, status=run["status"], private_custody=self.runtime._meta(connection, RESULT + b["attempt_id"]),
                reservation_nano_usd=run["reservation_nano_usd"], needs_reconciliation=bool(run["needs_reconciliation"]),
                publication_accepted=type(accepted) is dict and accepted.get("outcome_id") == run["accepted_result_id"]
                    and run["status"] == "completed" and not run["needs_reconciliation"],
                image_qualified=False, billing_closed=False, retry_authorized=False, dispatch_authorized=False, read_only=True)

    def _accept_gate(self, connection, b, read_id, ref):
        current, run, attempt = self._bound(connection, b["execution_id"])
        require(current == b, "Original transfer binding changed")
        d = b["declaration"]
        claim, _, _ = self._command(connection, "docker-claim:" + b["execution_id"])
        require(claim["request_hash"] == digest({"kind": "attempt.claimed", "payload": dict(execution_id=b["execution_id"],
            worker_id=WORKER, lease_seconds=core.MAX_SECONDS + 30, transfer_binding=b)}), "Original transfer claim changed")
        _, target = self._configuration(connection, d, fresh_token=False)
        require(time.time() < d["expires_at"] and self.runtime._meta(connection, "paused") is False
                and run["status"] == attempt["status"] == "uncertain" and attempt["worker_id"] == WORKER
                and not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
                and run["accepted_result_id"] is None and run["reservation_nano_usd"] == d["reservation_nano_usd"], "Original unresolved transfer required")
        pointer = self.runtime._meta(connection, RESULT + attempt["id"])
        require(pointer == {"manifest_sha256": ref["sha256"], "candidate": True} and ref == self._ref(connection, ref["sha256"]),
                "Complete original transfer candidate required")
        body = self._json(connection, ref["sha256"])
        require(body["binding"] == b and body["cleanup_complete"] is True and body["result"] is not None
                and body["result"]["source_image_id"] == d["source_image_id"] and body["result"]["expected_manifest_digest"] == d["manifest_digest"],
                "Original transfer candidate binding required")
        rows = body["receipts"]
        require([r["stage"] for r in rows] == ["version", "source_inspect", "tag", "destination_inspect", "push"], "Complete original process sequence required")
        total = 0
        workspace = Path(body["workspace"])
        require(workspace.parent == self.runtime.root and workspace.name.startswith("docker-transfer-"), "Original private Docker workspace required")
        prefix = [d["profile"]["docker_path"], "--config", str(workspace), "--host", d["profile"]["daemon_endpoint"]]
        commands = [["version", "--format", "{{json .}}"],
            ["image", "inspect", "--platform", core.PLATFORM, "--format", "{{json .}}", d["source_image_id"]],
            ["image", "tag", d["source_image_id"], core.destination(d["manifest_digest"])],
            ["image", "inspect", "--platform", core.PLATFORM, "--format", "{{json .}}", core.destination(d["manifest_digest"])],
            ["image", "push", "--platform", core.PLATFORM, core.destination(d["manifest_digest"])]]
        for row, args in zip(rows, commands):
            require(row["result"] is not None and row["result"]["returncode"] == 0 and row["result"]["failure"] is None,
                    "Original completed process receipts required")
            for artifact in (row["request"], row["result"]["stdout"], row["result"]["stderr"]):
                require(artifact == self._ref(connection, artifact["sha256"]), "Original process reference changed")
                raw = self._private(connection, artifact["sha256"])
                total += len(raw)
            require(self._json(connection, row["request"]["sha256"]) == {"argv": prefix + args}, "Original process request binding differs")
        require(total <= d["max_output_bytes"] + 65536, "Original process receipt bound exceeded")
        command, reply, custody_seq = self._command(connection, "docker-custody:" + attempt["id"])
        require(command["request_hash"] == digest({"kind": "docker.transfer.custody_retained", "payload": dict(
            attempt_id=attempt["id"], manifest_sha256=ref["sha256"])})
            and {k: v for k, v in reply.items() if k != "head"} == pointer, "Original transfer custody command differs")
        original_outcomes = connection.execute("SELECT * FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchall()
        require(len(original_outcomes) == 1 and original_outcomes[0]["status"] == "uncertain"
                and json.loads(original_outcomes[0]["artifacts"]) == [ref["sha256"]]
                and json.loads(original_outcomes[0]["receipt"]) == dict(kind="docker_transfer_candidate", process_profile_completed=True,
                    custody_retained=True, publication_accepted=False, readback_required=True, reservation_released=False), "Original candidate outcome required")
        payload = dict(attempt_id=attempt["id"], status="uncertain", receipt=json.loads(original_outcomes[0]["receipt"]),
                       artifacts=[ref], actual_cost_nano_usd=None)
        command, reply, _ = self._command(connection, "docker-outcome:" + attempt["id"])
        require(original_outcomes[0]["fingerprint"] == digest(payload)
                and command["request_hash"] == digest({"kind": "attempt.outcome_recorded", "payload": payload})
                and reply.get("outcome_id") == original_outcomes[0]["id"], "Original candidate outcome command differs")
        reader = ecr.EcrEffects(self.runtime)
        rb, _, _ = reader._bound(connection, read_id)
        rp = self.runtime._meta(connection, ecr.RESULT + rb["attempt_id"])
        require(type(rp) is dict, "Original ECR readback custody required")
        rd, rbbody, (request, response), claim_seq = self._ecr(connection, read_id, rp["manifest_sha256"], "read_image")
        require(rd["target"] == target and rd["image_digest"] == d["manifest_digest"] and claim_seq > custody_seq,
                "Fresh post-transfer exact ECR readback required")
        require(request == dict(registryId=core.ACCOUNT, repositoryName=ecr.control.REPOSITORY,
            imageIds=[{"imageDigest": d["manifest_digest"]}], acceptedMediaTypes=["application/vnd.oci.image.manifest.v1+json"]), "Original readback request differs")
        images = response.get("images")
        require(not response.get("failures") and type(images) is list and len(images) == 1, "Single original readback required")
        image = images[0]
        require(image.get("registryId") == core.ACCOUNT and image.get("repositoryName") == ecr.control.REPOSITORY
                and image.get("imageId", {}).get("imageDigest") == d["manifest_digest"]
                and image.get("imageManifestMediaType") == "application/vnd.oci.image.manifest.v1+json"
                and type(image.get("imageManifest")) is str and "sha256:" + hashlib.sha256(image["imageManifest"].encode()).hexdigest() == d["manifest_digest"],
                "Original exact registry manifest differs")
        return rp["manifest_sha256"]

    def accept_readback(self, execution_id, read_execution_id, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _id(command_id); _id(read_execution_id)
        with self.runtime._read() as connection:
            b, _, attempt = self._bound(connection, execution_id)
            pointer = self.runtime._meta(connection, RESULT + attempt["id"])
            require(type(pointer) is dict, "Original transfer custody required")
            ref = self._ref(connection, pointer["manifest_sha256"])
            read_manifest = self._accept_gate(connection, b, read_execution_id, ref)
        return _OUTCOME(_Accept(self, b, read_execution_id, ref), b["attempt_id"], "completed",
            receipt=dict(kind="docker_publication_readback", read_execution_id=read_execution_id, read_manifest_sha256=read_manifest,
                         manifest_digest=b["declaration"]["manifest_digest"], publication_accepted=True, image_qualified=False, billing_closed=False),
            artifacts=[ref], actual_cost_nano_usd=None, expected_head=expected_head, command_id=command_id)
