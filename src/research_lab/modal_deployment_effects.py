"""Closed phase-level deployment ownership using the existing Runtime.

No credential discovery, scientific admission, new ledger, readback, settlement
or restart/resend. One durable claim covers one bounded public-SDK deployment
phase, not one RPC. Hard loss after claim leaves the entire phase uncertain.
Private root declarations bind qualification evidence; they are not provider
attestation manufactured by this adapter. The client/account remains trusted.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path
import re
import time

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map
from . import modal_worker_deployment as helper
from .modal_deployment_transport import (DeploymentReceipt, ModalDeploymentTransport,
    MAX_CALLS, MAX_CAPTURE_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES)

RELEASE = "modal.deployment.release.v1:"
BINDING = "modal.deployment.execution.v1:"
IMAGE_BINDING = "modal.image.import.v1:"
RECEIPT = "modal.deployment.receipts.v1:"
WORKER = "modal-deployment-effects-v1"
_SUBMIT, _CLAIM = Runtime.submit, Runtime.claim
_DEPLOY = helper.deploy_fresh_worker
_CONFIG, _ENROLLMENT = helper._validate_config, helper._enrollment
_CHECK = ModalDeploymentTransport._check_client
MAX_PRIVATE = 1024 * 1024
CONFIG_KEYS = {"app_name", "environment_name", "qualified_modal_image_id", "cpu", "memory_mib", "timeout_seconds"}
DECLARATION_KEYS = {"phase", "account_scope_sha256", "config", "oci_image", "image_qualification_sha256",
    "permission_sha256", "source_sha256", "reservation_nano_usd", "expires_at",
    "enrollment_sha256", "token_sha256", "phase_a_qualification_sha256"}


class ModalDeploymentEffectError(ContractError):
    def __init__(self, status=None):
        super().__init__("Modal deployment phase refused or uncertain; inspect retained state without resending")
        self.phase_status = status


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _exact(value, keys):
    require(type(value) is dict and set(value) == set(keys), "Exact deployment descriptor required")


def _identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value),
            "Bounded deployment identity required")
    return value


class _SubmissionRuntime(Runtime):
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root)
        self._connection, self._payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "execution.submitted" and _same(payload, self._payload), "Only fixed deployment submission allowed")
        return action(self._connection)


class _ClaimRuntime(Runtime):
    def __init__(self, owner, binding):
        super().__init__(owner.runtime.root)
        self._owner, self._binding = owner, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Only deployment claim allowed")
        def guarded(connection):
            current, _, _ = self._owner._bound(connection, self._binding["execution_id"], state="queued")
            require(_same(current, self._binding), "Deployment binding changed")
            # The ordinary CPU capacity limit remains; additionally serialize
            # Unresolved late facts can leave a terminal status in Runtime.
            # They still fence this target without a second lock/ledger.
            for row in connection.execute("SELECT id FROM executions WHERE "
                    "status IN ('dispatching','running','uncertain') OR needs_reconciliation=1"):
                for namespace in (BINDING, IMAGE_BINDING):
                    other = self._meta(connection, namespace + row["id"])
                    require(other is None or other["target_sha256"] != current["target_sha256"],
                            "Target already has an unresolved cloud phase")
            return {**action(connection), "deployment_binding": current}
        return self._owner.runtime._mutate(kind, {**payload, "deployment_binding": self._binding}, guarded, **kwargs)


class ModalDeploymentEffects:
    __slots__ = ("runtime",)

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Deployment effects do not support subclasses")

    def __setattr__(self, name, value):
        raise AttributeError("Deployment runtime is immutable")

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    @staticmethod
    def source_fingerprints():
        from .modal_tiny_worker import SOURCES
        names = sorted(set(SOURCES) | {"artifacts.py", "runtime.py", "source_phase.py", "modal_rpc.py",
            "modal_wire.py", "modal_deployment_transport.py", "modal_worker_deployment.py", "modal_deployment_effects.py"})
        root = Path(__file__).resolve().parents[2]
        return source_map(root, tuple("src/research_lab/" + name for name in names))

    def _closed(self):
        require(Runtime.submit is _SUBMIT and Runtime.claim is _CLAIM
                and helper.deploy_fresh_worker is _DEPLOY and helper._validate_config is _CONFIG
                and helper._enrollment is _ENROLLMENT and ModalDeploymentTransport._check_client is _CHECK,
                "Deployment implementation binding changed")

    @staticmethod
    def _insert(connection, key, value):
        previous = Runtime._meta(connection, key)
        require(previous is None or _same(previous, value), "Immutable deployment record conflict")
        connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))

    def _private(self, connection, sha, maximum=MAX_PRIVATE):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["purpose"] == row["visibility"] == "private_continuation"
                and 0 <= row["size_bytes"] <= maximum, "Bounded private deployment artifact required")
        blob = self.runtime.artifacts.read(sha)
        require(len(blob) == row["size_bytes"], "Private deployment artifact changed")
        return blob

    def _json_private(self, connection, sha):
        blob = self._private(connection, sha)
        value = json.loads(blob)
        require(canonical_json(value) == blob, "Canonical private declaration required")
        return value

    def _configuration(self, connection, declaration):
        _exact(declaration, DECLARATION_KEYS)
        d = declaration
        require(d["phase"] in {"A", "B"}, "Exact deployment phase required")
        require_digest(d["account_scope_sha256"])
        _exact(d["config"], CONFIG_KEYS)
        require(type(d["oci_image"]) is str and len(d["oci_image"]) <= 512
                and re.fullmatch(r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}", d["oci_image"]), "Exact OCI identity required")
        require(type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15,
                "Positive bounded deployment reservation required")
        require(type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800, "Bounded integer expiry required")
        require(_same(d["source_sha256"], self.source_fingerprints()), "Deployment source release changed")
        # These are explicitly trusted director declarations with exact joins,
        # NOT a fabricated check against an API that has not been contacted.
        image = self._json_private(connection, d["image_qualification_sha256"])
        _exact(image, {"schema_version", "kind", "account_scope_sha256", "modal_image_id", "oci_image", "evidence_sha256"})
        require(_same({k: image[k] for k in image if k != "evidence_sha256"}, dict(schema_version=1,
            kind="trusted_root_modal_image_qualification_v1", account_scope_sha256=d["account_scope_sha256"],
            modal_image_id=d["config"]["qualified_modal_image_id"], oci_image=d["oci_image"])), "Image qualification binding changed")
        self._private(connection, image["evidence_sha256"])
        permission = self._json_private(connection, d["permission_sha256"])
        _exact(permission, {"schema_version", "kind", "declaration_sha256", "evidence_sha256"})
        permitted = {k: v for k, v in d.items() if k != "permission_sha256"}
        require(_same({k: permission[k] for k in permission if k != "evidence_sha256"}, dict(schema_version=1,
            kind="trusted_root_modal_deployment_permission_v1", declaration_sha256=digest(permitted))), "Exact owner permission binding required")
        self._private(connection, permission["evidence_sha256"])
        optional = [d[k] for k in ("enrollment_sha256", "token_sha256", "phase_a_qualification_sha256")]
        if d["phase"] == "A":
            require(optional == [None, None, None], "Phase A excludes enrollment")
            config = helper.WorkerDeploymentConfig(**d["config"])
        else:
            require(all(type(v) is str for v in optional), "Phase B requires all private bindings")
            self._private(connection, d["enrollment_sha256"], helper.MAX_ENROLLMENT_BYTES)
            token = self._private(connection, d["token_sha256"], 64).decode("ascii")
            config = helper.WorkerDeploymentConfig(**d["config"],
                enrollment_path=str(self.runtime.artifacts.path_for(d["enrollment_sha256"]).resolve()),
                expected_enrollment_sha256=d["enrollment_sha256"], token=token)
            from . import modal_tiny_worker as worker
            _, deployment = _ENROLLMENT(config, worker)
            require(deployment["account_scope_sha256"] == d["account_scope_sha256"]
                    and deployment["image"] == d["oci_image"], "Enrollment image/account mismatch")
            prior = self._json_private(connection, d["phase_a_qualification_sha256"])
            _exact(prior, {"schema_version", "kind", "account_scope_sha256", "environment_name", "app_name",
                           "app_id", "function_id", "modal_image_id", "evidence_sha256",
                           "execution_id", "attempt_id", "outcome_id", "manifest_sha256", "phase_a_release_sha256"})
            provenance = {"evidence_sha256", "execution_id", "attempt_id", "outcome_id", "manifest_sha256", "phase_a_release_sha256"}
            require(_same({k: prior[k] for k in prior if k not in provenance}, dict(schema_version=1,
                kind="trusted_root_modal_phase_a_qualification_v1", account_scope_sha256=d["account_scope_sha256"],
                environment_name=config.environment_name, app_name=config.app_name,
                app_id=deployment["deployment_id"], function_id=deployment["function_id"],
                modal_image_id=config.qualified_modal_image_id)), "Exact prior phase qualification required")
            self._private(connection, prior["evidence_sha256"])
            self._phase_a(connection, prior, d)
        require(_CONFIG(config) == (d["phase"] == "B"), "Phase/config mismatch")
        return config

    def _phase_a(self, connection, prior, declaration):
        """Join completed prior local custody; external readback stays trusted.

        Do not demand that the old release equal today's source map. Its exact
        retained identity is required instead; no repin or migration occurs.
        """
        binding = self.runtime._meta(connection, BINDING + _identifier(prior["execution_id"]))
        require(binding is not None and binding["attempt_id"] == prior["attempt_id"]
                and binding["release_sha256"] == prior["phase_a_release_sha256"], "Prior phase binding missing or changed")
        release = self.runtime._meta(connection, RELEASE + binding["release_id"])
        require(release is not None and digest(release) == binding["release_sha256"], "Prior exact release changed")
        d = release["declaration"]
        require(d["phase"] == "A" and d["account_scope_sha256"] == declaration["account_scope_sha256"]
                and d["oci_image"] == declaration["oci_image"] and _same(d["config"], declaration["config"]),
                "Prior phase target/profile differs")
        run = self.runtime._row(connection, "executions", prior["execution_id"])
        attempt = self.runtime._row(connection, "attempts", prior["attempt_id"])
        require(run["spec_id"] == binding["spec_id"] and run["status"] == attempt["status"] == "completed"
                and not run["needs_reconciliation"] and run["accepted_result_id"] == prior["outcome_id"]
                and attempt["execution_id"] == run["id"] and attempt["ordinal"] == 1 and attempt["worker_id"] == WORKER,
                "Prior phase must be separately qualified and nonambiguous")
        require(connection.execute("SELECT COUNT(*) FROM attempts WHERE execution_id=?", (run["id"],)).fetchone()[0] == 1,
                "Prior deployment recovery is unsupported")
        spec = connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(spec is not None and _same(json.loads(spec[0]), self._spec(d)), "Prior specification changed")
        outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (prior["outcome_id"],)).fetchone()
        require(outcome is not None and outcome["attempt_id"] == attempt["id"] and outcome["status"] == "completed"
                and outcome["accepted"] == 1 and outcome["anomaly"] == 0
                and prior["manifest_sha256"] in json.loads(outcome["artifacts"]), "Prior accepted outcome/custody join changed")
        pointer = self.runtime._meta(connection, RECEIPT + attempt["id"])
        require(pointer is not None and pointer["manifest_sha256"] == prior["manifest_sha256"]
                and pointer["snapshot_complete"] is True, "Prior complete private receipt manifest required")
        manifest = self._json_private(connection, prior["manifest_sha256"])
        self._prior_receipt_closure(connection, manifest, pointer)
        require(_same(manifest["binding"], binding) and manifest["snapshot_complete"] is True
                and manifest["result"] is not None and manifest["result"]["phase"] == "A"
                and manifest["result"]["app_id"] == prior["app_id"]
                and manifest["result"]["function_id"] == prior["function_id"]
                and manifest["result"]["modal_image_id"] == prior["modal_image_id"]
                and all(item["state"] == "response_received" for item in manifest["receipts"]),
                "Prior actual helper result does not match enrollment")

    def _prior_receipt_closure(self, connection, manifest, pointer):
        """Verify retained v1 custody, not today's historical release eligibility."""
        _exact(manifest, {"schema_version", "kind", "binding", "receipts", "snapshot_complete",
                          "result", "exact_pre_send_rpc_custody", "dispatch_authorized"})
        _exact(pointer, {"manifest_sha256", "receipt_count", "snapshot_complete"})
        receipts = manifest["receipts"]
        require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
                and manifest["kind"] == "modal_deployment_private_receipts_v1"
                and manifest["snapshot_complete"] is True
                and manifest["exact_pre_send_rpc_custody"] is False
                and manifest["dispatch_authorized"] is False
                and type(receipts) is list and 0 < len(receipts) <= MAX_CALLS
                and type(pointer["receipt_count"]) is int and pointer["receipt_count"] == len(receipts),
                "Exact complete prior receipt sequence required")
        require(type(manifest["result"]) is dict and
                _same(manifest["result"].get("receipt_ordinals"), list(range(len(receipts)))),
                "Prior helper receipt ordinals changed")
        size = 0
        # Bound actual bytes even if a corrupt file is larger than its row.
        # The per-row total counts duplicate references too, as capture did.
        with self.runtime.artifacts.capture_reads(max_bytes=MAX_CAPTURE_BYTES, max_artifacts=2 * MAX_CALLS):
            for index, item in enumerate(receipts):
                _exact(item, {"ordinal", "method", "state", "reason", "request_sha256", "response_size",
                              "elapsed_seconds", "request_artifact_sha256", "response_artifact_sha256"})
                require(type(item["ordinal"]) is int and item["ordinal"] == index
                        and type(item["method"]) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,127}", item["method"])
                        and item["state"] == "response_received" and item["reason"] == "bounded_response_received"
                        and type(item["response_size"]) is int and 0 <= item["response_size"] <= MAX_RESPONSE_BYTES
                        and type(item["elapsed_seconds"]) in {int, float}
                        and math.isfinite(item["elapsed_seconds"]) and item["elapsed_seconds"] >= 0,
                        "Prior transport receipt fields changed")
                require_digest(item["request_sha256"])
                require(item["request_sha256"] == item["request_artifact_sha256"],
                        "Prior request/artifact digest differs")
                for role, maximum in (("request", MAX_REQUEST_BYTES), ("response", MAX_RESPONSE_BYTES)):
                    sha = item[role + "_artifact_sha256"]
                    require_digest(sha)
                    row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
                    require(row is not None and row["purpose"] == row["visibility"] == "private_continuation"
                            and row["media_type"] == "application/octet-stream"
                            and type(row["size_bytes"]) is int and 0 <= row["size_bytes"] <= maximum,
                            "Prior private receipt artifact role or size changed")
                    size += row["size_bytes"]
                    require(size <= MAX_CAPTURE_BYTES, "Prior receipt aggregate bound exceeded")
                    if role == "response":
                        require(row["size_bytes"] == item["response_size"], "Prior response size changed")
                    self._private(connection, sha, maximum)

    def install_release(self, release_id, declaration, *, expected_head, command_id):
        self._closed(); _identifier(release_id); _identifier(command_id); require_digest(expected_head)
        require(type(declaration) is dict, "Exact declaration required")
        d = json.loads(canonical_json(declaration))
        def action(connection):
            self._configuration(connection, d)
            now = time.time()
            require(0 < d["expires_at"] - now <= 3600, "Release must expire within one hour")
            require(self.runtime._meta(connection, "authority") is not None, "Released Runtime authority required")
            require(self.runtime._meta(connection, RELEASE + release_id) is None, "Release identity already exists")
            value = dict(schema_version=1, release_id=release_id, declaration=d, installed_at=now)
            self._insert(connection, RELEASE + release_id, value)
            return {"release_id": release_id, "release_sha256": digest(value), "dispatch_authorized": False}
        return self.runtime._mutate("modal.deployment.release_installed", dict(release_id=release_id,
            declaration_sha256=digest(d)), action, expected_head=expected_head, command_id=command_id)

    def _release(self, connection, release_id, sha):
        self._closed(); require_digest(sha)
        release = self.runtime._meta(connection, RELEASE + release_id)
        require(release is not None and digest(release) == sha, "Exact installed deployment release required")
        d = release["declaration"]
        require(release["installed_at"] <= time.time() < d["expires_at"], "Deployment release expired")
        return release, self._configuration(connection, d)

    @staticmethod
    def _spec(d):
        # Names of permissions/releases, expiry and reservation cannot disguise
        # the same external work. References to changing evidence are not work.
        return dict(schema_version=1, kind="modal_worker_deployment_phase_v1", phase=d["phase"],
            account_scope_sha256=d["account_scope_sha256"], config=d["config"], oci_image=d["oci_image"],
            source_sha256=d["source_sha256"], enrollment_sha256=d["enrollment_sha256"], token_sha256=d["token_sha256"])

    def prepare(self, release_id, *, release_sha256, expected_head, command_id):
        self._closed(); _identifier(release_id); _identifier(command_id); require_digest(expected_head)
        def action(connection):
            release, _ = self._release(connection, release_id, release_sha256)
            d = release["declaration"]
            payload = dict(spec=self._spec(d), resource="cpu", reservation_nano_usd=d["reservation_nano_usd"],
                           replication=False, investigator_id=None, tool_call_id=None)
            job = _SUBMIT(_SubmissionRuntime(self.runtime, connection, payload), **payload)
            if job["deduplicated"]:
                # No rebinding, attempt creation, reserve increase or send grant.
                return {**job, "dispatch_authorized": False}
            target = digest(dict(account_scope_sha256=d["account_scope_sha256"],
                environment_name=d["config"]["environment_name"], app_name=d["config"]["app_name"]))
            binding = dict(schema_version=1, execution_id=job["execution_id"], attempt_id=job["attempt_id"],
                spec_id=job["spec_id"], release_id=release_id, release_sha256=release_sha256, target_sha256=target)
            self._insert(connection, BINDING + job["execution_id"], binding)
            self._bound(connection, job["execution_id"], state="queued")
            return {**job, "dispatch_authorized": False}
        return self.runtime._mutate("modal.deployment.prepared", dict(release_id=release_id,
            release_sha256=release_sha256), action, expected_head=expected_head, command_id=command_id)

    def _bound(self, connection, execution_id, *, state=None):
        binding = self.runtime._meta(connection, BINDING + execution_id)
        require(binding is not None and binding["execution_id"] == execution_id, "Prepared deployment binding required")
        release, config = self._release(connection, binding["release_id"], binding["release_sha256"])
        run = self.runtime._row(connection, "executions", execution_id)
        attempts = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 2", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["id"] == binding["attempt_id"], "Deployment recovery attempts unsupported")
        attempt, amount = attempts[0], release["declaration"]["reservation_nano_usd"]
        require(run["spec_id"] == binding["spec_id"] and run["resource"] == "cpu" and run["investigator_id"] is None
            and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == amount,
            "Exact deployment reservation required")
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        require(_same(spec, self._spec(release["declaration"])), "Deployment specification changed")
        d = release["declaration"]
        require(binding["target_sha256"] == digest(dict(account_scope_sha256=d["account_scope_sha256"],
            environment_name=d["config"]["environment_name"], app_name=d["config"]["app_name"])), "Deployment target binding changed")
        if state is not None:
            require(run["status"] == attempt["status"] == state and run["reservation_nano_usd"] == amount
                and run["settled_spend_nano_usd"] is None and not attempt["settled"] and not run["needs_reconciliation"]
                and run["accepted_result_id"] is None and connection.execute(
                    "SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchone() is None,
                "Original untouched deployment attempt/hold required")
            if state == "dispatching":
                require(attempt["worker_id"] == WORKER, "Exact deployment claimant required")
        return binding, release, config

    def _retain(self, binding, receipts, result):
        require(type(receipts) is tuple and len(receipts) <= MAX_CALLS, "Bounded receipt snapshot required")
        rows, refs, size = [], [], 0
        for index, receipt in enumerate(receipts):
            require(type(receipt) is DeploymentReceipt and receipt.ordinal == index
                and type(receipt.request_bytes) is bytes and len(receipt.request_bytes) <= MAX_REQUEST_BYTES
                and hashlib.sha256(receipt.request_bytes).hexdigest() == receipt.request_sha256
                and (receipt.response_bytes is None or type(receipt.response_bytes) is bytes
                     and len(receipt.response_bytes) <= MAX_RESPONSE_BYTES), "Exact bounded transport receipt required")
            row = {k: v for k, v in asdict(receipt).items() if k not in {"request_bytes", "response_bytes"}}
            for role, blob in (("request", receipt.request_bytes), ("response", receipt.response_bytes)):
                row[role + "_artifact_sha256"] = None
                if blob is not None:
                    size += len(blob)
                    require(size <= MAX_CAPTURE_BYTES, "Private phase capture bound exceeded")
                    ref = self.runtime.register_artifact(blob, purpose="private_continuation")["artifact"]
                    refs.append(ref); row[role + "_artifact_sha256"] = ref["sha256"]
            rows.append(row)
        body = dict(schema_version=1, kind="modal_deployment_private_receipts_v1", binding=binding,
            receipts=rows, snapshot_complete=all(r.reason != "in_flight" for r in receipts),
            result=asdict(result) if result is not None else None,
            exact_pre_send_rpc_custody=False, dispatch_authorized=False)
        blob = canonical_json(body)
        require(len(blob) <= MAX_PRIVATE, "Bounded private manifest required")
        ref = self.runtime.register_artifact(blob, purpose="private_continuation", media_type="application/json")["artifact"]
        def action(connection):
            require(_same(self.runtime._meta(connection, BINDING + binding["execution_id"]), binding), "Receipt binding changed")
            for item in refs + [ref]:
                self._private(connection, item["sha256"])
            pointer = dict(manifest_sha256=ref["sha256"], receipt_count=len(receipts),
                           snapshot_complete=body["snapshot_complete"])
            self._insert(connection, RECEIPT + binding["attempt_id"], pointer)
            return pointer
        self.runtime._mutate("modal.deployment.receipts_retained", dict(attempt_id=binding["attempt_id"],
            manifest_sha256=ref["sha256"]), action, command_id="modal-deploy-receipts:" + binding["attempt_id"])
        return ref

    async def dispatch(self, execution_id, *, release_sha256, transport, expected_head):
        self._closed(); require_digest(expected_head)
        require(type(transport) is ModalDeploymentTransport and not transport.receipts and not transport.unknown
                and transport._graph is None, "Exact fresh deployment transport required")
        transport._check_client()
        with self.runtime._read() as connection:
            binding, release, _ = self._bound(connection, execution_id)
            require(binding["release_sha256"] == release_sha256, "Exact released phase required")
        grant = _CLAIM(_ClaimRuntime(self, binding), execution_id, WORKER, lease_seconds=360,
            expected_head=expected_head, command_id="modal-deploy-claim:" + execution_id)
        if grant["dispatch_authorized"] is not True:
            return self.status(execution_id)
        result, error, ref, retention_failed, outcome_retained = None, None, None, False, False
        try:
            with self.runtime._read() as connection:
                current, current_release, config = self._bound(connection, execution_id, state="dispatching")
                require(_same(current, binding) and _same(current_release, release)
                        and self.runtime._meta(connection, "paused") is False, "Claimed deployment permission changed")
            result = await _DEPLOY(config, transport=transport)  # all Runtime locks released
            with self.runtime._read() as connection:
                self._bound(connection, execution_id, state="dispatching")
        except BaseException as exc:
            error = exc
        finally:
            try:
                ref = self._retain(binding, transport.receipts, result)
            except BaseException:
                retention_failed = True
            receipt = dict(kind="modal_deployment_phase", release_sha256=release_sha256,
                deployment_response_received=result is not None, pending_verification=True,
                private_receipts_retained=not retention_failed, resource_qualified=False,
                scientific_result_accepted=False, billing_closed=False, reservation_released=False,
                exact_pre_send_rpc_custody=False)
            disposition = "running" if error is None and not retention_failed and not transport.unknown else "uncertain"
            try:
                self.runtime.record_outcome(binding["attempt_id"], disposition, receipt=receipt,
                    artifacts=[ref] if ref is not None else [], actual_cost_nano_usd=None,
                    command_id="modal-deploy-outcome:" + binding["attempt_id"])
                outcome_retained = True
            except BaseException:
                pass  # the committed claim and hold survive failed persistence
        if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
            error.deployment_retention_failed = retention_failed or not outcome_retained
            raise error
        status = dict(execution_id=execution_id, attempt_id=binding["attempt_id"], status=disposition if outcome_retained else "uncertain",
            outcome_retained=outcome_retained, private_receipts_retained=not retention_failed,
            dispatch_authorized=False, retry_authorized=False, reservation_released=False,
            pending_verification=True, resource_qualified=False, scientific_result_accepted=False)
        if error is not None or retention_failed or not outcome_retained:
            raise ModalDeploymentEffectError(status) from None
        return status

    def status(self, execution_id):
        """Historical/current local facts even after expiry; no readiness claim."""
        _identifier(execution_id)
        with self.runtime._read() as connection:
            binding = self.runtime._meta(connection, BINDING + execution_id)
            require(binding is not None, "Unknown deployment execution")
            run = self.runtime._row(connection, "executions", execution_id)
            pointer = self.runtime._meta(connection, RECEIPT + binding["attempt_id"])
            return dict(execution_id=execution_id, attempt_id=binding["attempt_id"], status=run["status"],
                reservation_nano_usd=run["reservation_nano_usd"], needs_reconciliation=bool(run["needs_reconciliation"]),
                private_receipts=pointer, dispatch_authorized=False, retry_authorized=False,
                resource_qualified=False, billing_closed=False, scientific_result_accepted=False,
                read_only=True, head=self.runtime._head(connection))
