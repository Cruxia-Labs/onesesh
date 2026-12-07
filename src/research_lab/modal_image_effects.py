"""Phase-level image import custody in the existing coordinator Runtime.

No provider client discovery, new ledger, image qualification, settlement or
restart/resend. Read observations consume the original unresolved hold, not a
new execution. The raw import ACK, never a caller image ID, selects their target.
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
from . import modal_image_import as helper

BINDING = "modal.image.import.v1:"
RECEIPT = "modal.image.receipts.v1:"
OBS_INDEX = "modal.image.observations.v1:"
OBS_CLAIM = "modal.image.observation.claim.v1:"
OBS_RESULT = "modal.image.observation.result.v1:"
DEPLOYMENT_BINDING = "modal.deployment.execution.v1:"
WORKER = "modal-image-import-v1"
MAX_PRIVATE = 1024 * 1024
MAX_OBSERVATIONS = 16
CONFIG_KEYS = {"app_name", "environment_name", "registry_image", "expected_app_id", "create_if_missing"}
DECLARATION_KEYS = {"schema_version", "account_scope_sha256", "config", "password_sha256",
                    "permission_sha256", "source_sha256", "reservation_nano_usd", "expires_at"}
_SUBMIT, _CLAIM = Runtime.submit, Runtime.claim
_IMPORT, _OBSERVE = helper.import_registry_image, helper.observe_existing_image
_CHECK, _VALIDATE = helper.ModalImageImportTransport._check, helper._validate
_IMAGE_REQUEST = helper._image_request


class ModalImageEffectError(ContractError):
    def __init__(self, status=None):
        super().__init__("Image operation refused or uncertain; inspect retained facts without resending")
        self.operation_status = status


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _exact(value, keys):
    require(type(value) is dict and set(value) == set(keys), "Exact image operation descriptor required")


def _identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value),
            "Bounded image operation identity required")
    return value


def _target(d):
    return digest(dict(account_scope_sha256=d["account_scope_sha256"],
        environment_name=d["config"]["environment_name"], app_name=d["config"]["app_name"]))


class _SubmissionRuntime(Runtime):
    def __init__(self, runtime, connection, payload):
        super().__init__(runtime.root)
        self._connection, self._payload = connection, payload

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "execution.submitted" and _same(payload, self._payload), "Fixed image submission required")
        return action(self._connection)


class _ClaimRuntime(Runtime):
    def __init__(self, owner, binding):
        super().__init__(owner.runtime.root)
        self._owner, self._binding = owner, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Only image import claim allowed")
        def guarded(connection):
            current, run, attempt = self._owner._bound(connection, self._binding["execution_id"])
            require(_same(current, self._binding), "Image import binding changed")
            self._owner._eligible(connection, current, run, attempt, "queued")
            for row in connection.execute("SELECT id FROM executions WHERE "
                    "status IN ('dispatching','running','uncertain') OR needs_reconciliation=1"):
                for prefix in (BINDING, DEPLOYMENT_BINDING):
                    other = self._meta(connection, prefix + row["id"])
                    require(other is None or other["target_sha256"] != current["target_sha256"],
                            "Target has an unresolved import or deployment")
            return {**action(connection), "image_import_binding": current}
        return super()._mutate(kind, {**payload, "image_import_binding": self._binding}, guarded, **kwargs)


class ModalImageEffects:
    __slots__ = ("runtime",)

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Image effects do not support subclasses")

    def __setattr__(self, name, value):
        raise AttributeError("Image runtime is immutable")

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    @staticmethod
    def source_fingerprints():
        names = ("artifacts.py", "contracts.py", "runtime.py", "source_phase.py", "modal_rpc.py",
                 "modal_wire.py", "modal_image_import.py", "modal_image_effects.py")
        return source_map(Path(__file__).resolve().parents[2], tuple("src/research_lab/" + n for n in names))

    def _closed(self):
        require(Runtime.submit is _SUBMIT and Runtime.claim is _CLAIM and helper.import_registry_image is _IMPORT
                and helper.observe_existing_image is _OBSERVE and helper.ModalImageImportTransport._check is _CHECK
                and helper._validate is _VALIDATE and helper._image_request is _IMAGE_REQUEST,
                "Image implementation binding changed")

    @staticmethod
    def _insert(connection, key, value):
        previous = Runtime._meta(connection, key)
        require(previous is None or _same(previous, value), "Immutable image record conflict")
        connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))

    def _private(self, connection, sha, maximum=MAX_PRIVATE, *, media_type=None):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["purpose"] == row["visibility"] == "private_continuation"
                and 0 <= row["size_bytes"] <= maximum and (media_type is None or row["media_type"] == media_type),
                "Bounded private image artifact required")
        blob = self.runtime.artifacts.read(sha)
        require(len(blob) == row["size_bytes"], "Private image artifact size changed")
        return blob

    def _json(self, connection, sha):
        blob = self._private(connection, sha, media_type="application/json")
        value = json.loads(blob)
        require(canonical_json(value) == blob, "Canonical private image record required")
        return value

    def _configuration(self, connection, d):
        _exact(d, DECLARATION_KEYS); _exact(d["config"], CONFIG_KEYS)
        require(type(d["schema_version"]) is int and d["schema_version"] == 1, "Image schema version required")
        require_digest(d["account_scope_sha256"])
        require(type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15,
                "Positive bounded image reservation required")
        require(type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800, "Integer image expiry required")
        require(_same(d["source_sha256"], self.source_fingerprints()), "Image source release changed")
        password = self._private(connection, d["password_sha256"], 16384).decode("ascii")
        config = helper.ImageImportConfig(**d["config"], registry_password=password)
        _VALIDATE(config)
        permission = self._json(connection, d["permission_sha256"])
        _exact(permission, {"schema_version", "kind", "declaration_sha256", "evidence_sha256"})
        require(_same({k: v for k, v in permission.items() if k != "evidence_sha256"}, dict(schema_version=1,
            kind="trusted_root_modal_image_import_permission_v1",
            declaration_sha256=digest({k: v for k, v in d.items() if k != "permission_sha256"}))),
            "Exact import permission required")
        self._private(connection, permission["evidence_sha256"])
        return config

    @staticmethod
    def _spec(d):
        # Rotated credentials/permissions, hold and expiry cannot disguise a
        # repeat of this work. Deliberate replication is not implemented here.
        return dict(schema_version=1, kind="modal_registry_image_import_v1", account_scope_sha256=d["account_scope_sha256"],
                    config=d["config"], source_sha256=d["source_sha256"])

    def prepare_import(self, declaration, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _identifier(command_id)
        require(type(declaration) is dict, "Exact image declaration required")
        d = json.loads(canonical_json(declaration))
        def action(connection):
            self._configuration(connection, d)
            require(0 < d["expires_at"] - time.time() <= 3600, "Import permission must expire within one hour")
            require(self.runtime._meta(connection, "paused") is False, "Runtime paused")
            payload = dict(spec=self._spec(d), resource="cpu", reservation_nano_usd=d["reservation_nano_usd"],
                           replication=False, investigator_id=None, tool_call_id=None)
            job = _SUBMIT(_SubmissionRuntime(self.runtime, connection, payload), **payload)
            if not job["deduplicated"]:
                binding = dict(schema_version=1, execution_id=job["execution_id"], attempt_id=job["attempt_id"],
                    spec_id=job["spec_id"], declaration=d, declaration_sha256=digest(d), target_sha256=_target(d))
                self._insert(connection, BINDING + job["execution_id"], binding)
            return {**job, "dispatch_authorized": False}
        return self.runtime._mutate("modal.image.prepared", dict(declaration_sha256=digest(d)), action,
                                    expected_head=expected_head, command_id=command_id)

    def _bound(self, connection, execution_id):
        """Immutable historical joins; expiry/current source eligibility separate."""
        _identifier(execution_id)
        b = self.runtime._meta(connection, BINDING + execution_id)
        _exact(b, {"schema_version", "execution_id", "attempt_id", "spec_id", "declaration", "declaration_sha256", "target_sha256"})
        d = b["declaration"]
        _exact(d, DECLARATION_KEYS); _exact(d["config"], CONFIG_KEYS)
        require(b["schema_version"] == 1 and b["execution_id"] == execution_id and digest(d) == b["declaration_sha256"]
                and b["target_sha256"] == _target(d), "Retained import binding changed")
        run = self.runtime._row(connection, "executions", execution_id)
        attempts = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal LIMIT 2", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["id"] == b["attempt_id"], "Import recovery attempts unsupported")
        attempt = dict(attempts[0])
        require(run["spec_id"] == b["spec_id"] and run["resource"] == "cpu" and run["investigator_id"] is None
                and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == d["reservation_nano_usd"],
                "Original import obligation changed")
        row = connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(row is not None and _same(json.loads(row[0]), self._spec(d)), "Retained import specification changed")
        return b, run, attempt

    def _eligible(self, connection, b, run, attempt, state):
        config = self._configuration(connection, b["declaration"])
        require(time.time() < b["declaration"]["expires_at"] and run["status"] == attempt["status"] == state
                and not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
                and run["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"] and run["accepted_result_id"] is None
                and connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchone() is None,
                "Original untouched import permission/attempt required")
        require(self.runtime._meta(connection, "paused") is False, "Runtime paused")
        require(self.runtime._meta(connection, "authority") is not None
                and self.runtime._budget(connection)["available_nano_usd"] >= 0,
                "Current released authority must cover all retained obligations")
        if state == "dispatching":
            require(attempt["worker_id"] == WORKER, "Exact image claimant required")
        return config

    @staticmethod
    def _fresh(transport):
        require(type(transport) is helper.ModalImageImportTransport and not transport.receipts and not transport.unknown
                and transport._mode is None, "Exact fresh image transport required")
        transport._check()

    def _manifest(self, binding, receipts, observation, *, observation_claim=None):
        require(type(receipts) is tuple and len(receipts) <= 5, "Bounded image receipt sequence required")
        rows, size, count = [], 0, 0
        for i, r in enumerate(receipts):
            require(type(r) is helper.ImageImportReceipt and r.ordinal == i, "Exact image receipt required")
            row = {k: v for k, v in asdict(r).items() if k not in {"request_bytes", "responses"}}
            require(type(r.request_bytes) is bytes and len(r.request_bytes) <= helper.MAX_REQUEST
                    and hashlib.sha256(r.request_bytes).hexdigest() == r.request_sha256 and type(r.responses) is tuple,
                    "Bounded original request required")
            row["request"] = None; row["responses"] = []
            for blob, maximum, target in [(r.request_bytes, helper.MAX_REQUEST, "request")] + [
                    (v, helper.MAX_RESPONSE, "responses") for v in r.responses]:
                require(type(blob) is bytes and len(blob) <= maximum, "Bounded raw image bytes required")
                size += len(blob); count += target == "responses"
                require(size <= helper.MAX_CAPTURE and count <= helper.MAX_MESSAGES + len(helper.UNARY), "Image capture bound exceeded")
                ref = self.runtime.register_artifact(blob, purpose="private_continuation")["artifact"]
                if target == "request": row[target] = ref
                else: row[target].append(ref)
            rows.append(row)
        body = dict(schema_version=1, kind="modal_image_private_receipts_v1", binding=binding,
            observation_claim=observation_claim, receipts=rows,
            snapshot_complete=all(r.reason != "in_flight" for r in receipts),
            observation=asdict(observation) if observation is not None else None,
            exact_pre_send_rpc_custody=False, image_qualified=False, dispatch_authorized=False)
        blob = canonical_json(body)
        require(len(blob) <= MAX_PRIVATE, "Bounded image manifest required")
        return self.runtime.register_artifact(blob, purpose="private_continuation", media_type="application/json")["artifact"]

    def _closure(self, connection, manifest_sha256):
        body = self._json(connection, manifest_sha256)
        _exact(body, {"schema_version", "kind", "binding", "observation_claim", "receipts", "snapshot_complete",
                      "observation", "exact_pre_send_rpc_custody", "image_qualified", "dispatch_authorized"})
        require(type(body["schema_version"]) is int and body["schema_version"] == 1
                and body["kind"] == "modal_image_private_receipts_v1" and type(body["snapshot_complete"]) is bool
                and body["exact_pre_send_rpc_custody"] is False and body["image_qualified"] is False
                and body["dispatch_authorized"] is False and type(body["receipts"]) is list and len(body["receipts"]) <= 5,
                "Exact image receipt manifest required")
        receipts, size, count, names = [], 0, 0, set()
        with self.runtime.artifacts.capture_reads(max_bytes=helper.MAX_CAPTURE, max_artifacts=73):
            for index, row in enumerate(body["receipts"]):
                _exact(row, {"ordinal", "method", "request_sha256", "state", "reason", "stream_complete",
                             "elapsed_seconds", "wire_attempted", "request", "responses"})
                require(type(row["ordinal"]) is int and row["ordinal"] == index
                    and row["method"] in (*helper.UNARY, helper.STREAM) and row["method"] not in names
                    and row["state"] in {"received", "unknown"} and type(row["reason"]) is str and 0 < len(row["reason"]) <= 128
                    and type(row["stream_complete"]) is bool and type(row["wire_attempted"]) is bool
                    and type(row["elapsed_seconds"]) in (int, float) and math.isfinite(row["elapsed_seconds"])
                    and row["elapsed_seconds"] >= 0 and type(row["responses"]) is list and len(row["responses"]) <= helper.MAX_MESSAGES,
                    "Exact typed image receipt required")
                names.add(row["method"])
                blobs = []
                for position, ref in enumerate([row["request"]] + row["responses"]):
                    _exact(ref, {"sha256", "size_bytes", "media_type", "visibility", "schema_version"})
                    require(type(ref["schema_version"]) is int and ref["schema_version"] == 1
                            and type(ref["size_bytes"]) is int and ref["visibility"] == "private_continuation"
                            and ref["media_type"] == "application/octet-stream", "Exact private raw reference required")
                    blob = self._private(connection, ref["sha256"], helper.MAX_REQUEST if position == 0 else helper.MAX_RESPONSE,
                                         media_type="application/octet-stream")
                    require(len(blob) == ref["size_bytes"], "Raw image reference size changed")
                    size += len(blob); count += position != 0
                    require(size <= helper.MAX_CAPTURE and count <= helper.MAX_MESSAGES + len(helper.UNARY), "Raw image closure bound exceeded")
                    blobs.append(blob)
                require(hashlib.sha256(blobs[0]).hexdigest() == row["request_sha256"], "Original request digest changed")
                receipts.append(helper.ImageImportReceipt(**{k: row[k] for k in row if k not in {"request", "responses"}},
                                                          request_bytes=blobs[0], responses=tuple(blobs[1:])))
        return body, tuple(receipts)

    def _custody(self, connection, execution_id):
        b, run, attempt = self._bound(connection, execution_id)
        require(attempt["worker_id"] == WORKER, "Original import claimant required")
        pointer = self.runtime._meta(connection, RECEIPT + attempt["id"])
        _exact(pointer, {"manifest_sha256", "receipt_count"})
        body, receipts = self._closure(connection, pointer["manifest_sha256"])
        require(_same(body["binding"], b) and body["observation_claim"] is None
                and type(pointer["receipt_count"]) is int and pointer["receipt_count"] == len(receipts),
                "Canonical original import manifest required")
        # At least one normal retained import outcome must cite this manifest.
        outcomes = connection.execute("SELECT artifacts,receipt FROM outcomes WHERE attempt_id=? AND anomaly=0 LIMIT 129",
                                      (attempt["id"],)).fetchall()
        require(len(outcomes) <= 128 and any(pointer["manifest_sha256"] in json.loads(r["artifacts"])
            and json.loads(r["receipt"]).get("kind") == "modal_image_import" for r in outcomes), "Import outcome/custody join missing")
        require([r.method for r in receipts[:4]] == list(helper.UNARY), "Original app/secret/environment/create sequence required")
        a = helper._sdk()
        messages = []
        for r in receipts[:4]:
            require(r.state == "received" and r.reason == "response_received" and r.wire_attempted is True
                    and len(r.responses) == 1, "Unambiguous original unary ACK required")
            try:
                request = getattr(a, r.method + "Request").FromString(r.request_bytes)
                response = getattr(a, r.method + "Response").FromString(r.responses[0])
            except Exception:
                raise ContractError("Original image protobuf invalid") from None
            require(request.SerializeToString(deterministic=True) == r.request_bytes, "Canonical original request required")
            messages.append((request, response))
        d, c = b["declaration"], b["declaration"]["config"]
        app, app_ack = messages[0]; secret, secret_ack = messages[1]; env, env_ack = messages[2]; image, image_ack = messages[3]
        expected_app = a.AppGetOrCreateRequest(app_name=c["app_name"], environment_name=c["environment_name"],
            object_creation_type=a.OBJECT_CREATION_TYPE_CREATE_IF_MISSING if c["create_if_missing"] else 0)
        require(app == expected_app and helper._id(app_ack.app_id, "ap")
                and (c["expected_app_id"] is None or c["expected_app_id"] == app_ack.app_id), "Original app target changed")
        password = secret.env_dict.get("REGISTRY_PASSWORD", "")
        require(hashlib.sha256(password.encode()).hexdigest() == d["password_sha256"], "Original private credential binding changed")
        expected_secret = a.SecretGetOrCreateRequest(app_id=app_ack.app_id, environment_name=c["environment_name"],
            object_creation_type=a.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP,
            env_dict={"REGISTRY_USERNAME": "AWS", "REGISTRY_PASSWORD": password})
        require(secret == expected_secret and helper._id(secret_ack.secret_id, "st")
                and env == a.EnvironmentGetOrCreateRequest(deployment_name=c["environment_name"])
                and helper._id(env_ack.environment_id, "en"), "Original app/secret/environment joins changed")
        require(image == _IMAGE_REQUEST(a, app_ack.app_id, c["registry_image"], secret_ack.secret_id)
                and helper._id(image_ack.image_id, "im"), "Original image create binding changed")
        require(image_ack.result.status in (0, a.GenericResult.GENERIC_STATUS_SUCCESS,
            a.GenericResult.GENERIC_STATUS_FAILURE, a.GenericResult.GENERIC_STATUS_TERMINATED,
            a.GenericResult.GENERIC_STATUS_TIMEOUT), "Original image result status unsupported")
        if image_ack.result.status == 1:
            require(image_ack.HasField("metadata") and image_ack.metadata.image_builder_version == "2025.06", "Builder ACK changed")
        return b, run, attempt, pointer, receipts[3]

    async def dispatch_once(self, execution_id, *, transport, expected_head):
        self._closed(); require_digest(expected_head); self._fresh(transport)
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
        if run["status"] != "queued":
            return self.status(execution_id)
        grant = _CLAIM(_ClaimRuntime(self, b), execution_id, WORKER, lease_seconds=360,
                       expected_head=expected_head, command_id="modal-image-claim:" + execution_id)
        if grant["dispatch_authorized"] is not True:
            return self.status(execution_id)
        error, ref, retained, outcome_retained = None, None, False, False
        process_control_error = None
        try:
            with self.runtime._read() as connection:
                current, run, attempt = self._bound(connection, execution_id)
                require(_same(current, b), "Claimed import changed")
                config = self._eligible(connection, b, run, attempt, "dispatching")
            await _IMPORT(config, transport=transport)
            with self.runtime._read() as connection:
                current, run, attempt = self._bound(connection, execution_id)
                require(_same(current, b), "Import binding changed during provider wait")
                self._eligible(connection, current, run, attempt, "dispatching")
        except BaseException as exc:
            error = exc
            if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                process_control_error = exc
        finally:
            try:
                ref = self._manifest(b, transport.receipts, transport.observation)
                def retain(connection):
                    require(_same(self.runtime._meta(connection, BINDING + execution_id), b), "Import binding changed")
                    self._closure(connection, ref["sha256"])
                    pointer = dict(manifest_sha256=ref["sha256"], receipt_count=len(transport.receipts))
                    self._insert(connection, RECEIPT + b["attempt_id"], pointer)
                    return pointer
                self.runtime._mutate("modal.image.receipts_retained", dict(attempt_id=b["attempt_id"], manifest_sha256=ref["sha256"]),
                    retain, command_id="modal-image-receipts:" + b["attempt_id"])
                retained = True
            except BaseException as exc:
                if process_control_error is None and isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    process_control_error = exc
            disposition = "running" if error is None and retained and not transport.unknown else "uncertain"
            try:
                self.runtime.record_outcome(b["attempt_id"], disposition, receipt=dict(kind="modal_image_import",
                    pending_verification=True, private_receipts_retained=retained, image_qualified=False, billing_closed=False,
                    exact_pre_send_rpc_custody=False), artifacts=[ref] if ref is not None else [], actual_cost_nano_usd=None,
                    command_id="modal-image-outcome:" + b["attempt_id"])
                outcome_retained = True
            except BaseException as exc:
                if process_control_error is None and isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    process_control_error = exc
        if process_control_error is not None:
            process_control_error.image_retention_failed = not (retained and outcome_retained)
            raise process_control_error
        status = dict(execution_id=execution_id, status=disposition if outcome_retained else "uncertain",
            private_receipts_retained=retained, outcome_retained=outcome_retained,
            dispatch_authorized=False, retry_authorized=False, image_qualified=False, pending_verification=True,
            reservation_released=False, billing_closed=False)
        if error is not None or not (retained and outcome_retained):
            raise ModalImageEffectError(status) from None
        return status

    def _observations(self, connection, execution_id):
        ids = self.runtime._meta(connection, OBS_INDEX + execution_id) or []
        require(type(ids) is list and len(ids) <= MAX_OBSERVATIONS and len(set(ids)) == len(ids), "Bounded observation index required")
        prefix = OBS_CLAIM + execution_id + ":"
        keys = connection.execute("SELECT key FROM meta WHERE substr(key,1,?)=? LIMIT 17", (len(prefix), prefix)).fetchall()
        require({row[0] for row in keys} == {prefix + _identifier(i) for i in ids}, "Observation inventory changed")
        return ids

    def _observation_permission(self, connection, sha, b, run, attempt, pointer):
        p = self._json(connection, sha)
        _exact(p, {"schema_version", "kind", "execution_id", "manifest_sha256", "account_scope_sha256",
                   "source_sha256", "expires_at", "evidence_sha256"})
        require(_same({k: p[k] for k in p if k not in {"expires_at", "evidence_sha256"}}, dict(schema_version=1,
            kind="trusted_root_modal_image_observation_permission_v1", execution_id=b["execution_id"],
            manifest_sha256=pointer["manifest_sha256"], account_scope_sha256=b["declaration"]["account_scope_sha256"],
            source_sha256=self.source_fingerprints())), "Fresh exact image observation permission required")
        require(type(p["expires_at"]) is int and 0 < p["expires_at"] - time.time() <= 3600, "Observation permission expired")
        self._private(connection, p["evidence_sha256"])
        require(self.runtime._meta(connection, "paused") is False and self.runtime._meta(connection, "authority") is not None
                and self.runtime._budget(connection)["available_nano_usd"] >= 0, "Current read authority required")
        require(run["status"] in {"running", "uncertain"} and run["status"] == attempt["status"]
                and run["reservation_nano_usd"] > 0 and not attempt["settled"] and not run["needs_reconciliation"]
                and run["settled_spend_nano_usd"] is None and run["accepted_result_id"] is None,
                "Original unresolved nonconflicting import obligation required")

    async def observe_once(self, execution_id, observation_id, *, observer_permission_sha256, transport, expected_head):
        self._closed(); _identifier(execution_id); _identifier(observation_id); require_digest(expected_head)
        key = execution_id + ":" + observation_id
        with self.runtime._read() as connection:
            ids = self._observations(connection, execution_id)
        if observation_id in ids:
            return {**self.status(execution_id), "observation_id": observation_id, "observation_replayed": True}
        self._fresh(transport)
        original_binding = None
        def claim(connection):
            nonlocal original_binding
            b, run, attempt, pointer, creation = self._custody(connection, execution_id)
            original_binding = b
            self._observation_permission(connection, observer_permission_sha256, b, run, attempt, pointer)
            ids = self._observations(connection, execution_id)
            require(observation_id not in ids and len(ids) < MAX_OBSERVATIONS, "Observation already claimed or count exhausted")
            require(all(self.runtime._meta(connection, OBS_RESULT + execution_id + ":" + i) is not None for i in ids),
                    "Prior local observation remains unresolved")
            value = dict(schema_version=1, execution_id=execution_id, attempt_id=b["attempt_id"], observation_id=observation_id,
                original_manifest_sha256=pointer["manifest_sha256"], creation_request_sha256=creation.request_sha256,
                creation_ack_sha256=hashlib.sha256(creation.responses[0]).hexdigest(),
                observer_permission_sha256=observer_permission_sha256, reader_source_sha256=self.source_fingerprints())
            self._insert(connection, OBS_CLAIM + key, value)
            connection.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (OBS_INDEX + execution_id, canonical_json(ids + [observation_id]).decode()))
            return value
        # No generic command replay can replay this local read grant.
        claimed = self.runtime._mutate("modal.image.observation_claimed", dict(execution_id=execution_id,
            observation_id=observation_id, observer_permission_sha256=observer_permission_sha256), claim, expected_head=expected_head)
        claimed = {k: v for k, v in claimed.items() if k != "head"}
        error, ref, retained, current = None, None, False, False
        try:
            with self.runtime._read() as connection:
                b, run, attempt, pointer, creation = self._custody(connection, execution_id)
                require(pointer["manifest_sha256"] == claimed["original_manifest_sha256"], "Original image custody changed")
                self._observation_permission(connection, observer_permission_sha256, b, run, attempt, pointer)
            await _OBSERVE(creation, transport=transport)
        except BaseException as exc:
            error = exc
        finally:
            try:
                # The original binding is retained even if later joins conflict.
                ref = self._manifest(original_binding, transport.receipts, transport.observation, observation_claim=claimed)
                def finish(connection):
                    nonlocal current
                    require(_same(self.runtime._meta(connection, OBS_CLAIM + key), claimed), "Observation claim changed")
                    self._closure(connection, ref["sha256"])
                    try:
                        old, run, attempt, pointer, creation = self._custody(connection, execution_id)
                        require(pointer["manifest_sha256"] == claimed["original_manifest_sha256"], "Original manifest changed")
                        self._observation_permission(connection, observer_permission_sha256, old, run, attempt, pointer)
                        current = True
                    except ContractError:
                        current = False
                    value = dict(manifest_sha256=ref["sha256"], observation_complete=bool(transport.observation and transport.observation.observation_complete),
                        stream_complete=bool(transport.observation and transport.observation.stream_complete),
                        transport_unknown=transport.unknown, binding_usable_at_retention=current,
                        pending_verification=True, image_qualified=False, billing_closed=False, dispatch_authorized=False)
                    self._insert(connection, OBS_RESULT + key, value)
                    return value
                self.runtime._mutate("modal.image.observation_retained", dict(execution_id=execution_id,
                    observation_id=observation_id, manifest_sha256=ref["sha256"]), finish)
                retained = True
            except BaseException:
                pass
        if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
            error.image_retention_failed = not retained
            raise error
        if error is not None or not retained or not current:
            raise ModalImageEffectError(dict(execution_id=execution_id, observation_id=observation_id,
                private_receipts_retained=retained, current_binding_usable=current, dispatch_authorized=False)) from None
        return {**self.status(execution_id), "observation_id": observation_id, "observation_replayed": False}

    def status(self, execution_id):
        """Inert recorded facts, not an authorization or image readiness check."""
        _identifier(execution_id)
        with self.runtime._read() as connection:
            b, run, _ = self._bound(connection, execution_id)
            ids = self._observations(connection, execution_id)
            observations = [dict(observation_id=i, retained=self.runtime._meta(connection, OBS_RESULT + execution_id + ":" + i)) for i in ids]
            return dict(execution_id=execution_id, attempt_id=b["attempt_id"], status=run["status"],
                reservation_nano_usd=run["reservation_nano_usd"], needs_reconciliation=bool(run["needs_reconciliation"]),
                private_receipts=self.runtime._meta(connection, RECEIPT + b["attempt_id"]), observations=observations,
                dispatch_authorized=False, retry_authorized=False, image_qualified=False, billing_closed=False,
                pending_verification=True, read_only=True, head=self.runtime._head(connection))
