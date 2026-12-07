"""One Runtime execution/hold: imported candidate -> fixed witness -> nonce report.

Operational observation only. No image/science qualification, settlement,
credentials, client discovery, automatic retry, read loop, or separate ledger.
Private canonical artifacts and meta pointers retain phase-level originals.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import time
from types import SimpleNamespace, MethodType

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import source_map
from . import modal_image_effects as images
from . import modal_image_import as image_wire
from . import modal_rpc as rpc
from . import modal_runtime_witness_deployment_v1 as profile
from . import modal_runtime_witness_transport_v2 as wire
from . import runtime_witness_report as reports

BINDING = "modal.runtime.witness.v1:"
CLAIM = "modal.runtime.witness.claim.v1:"
RESULT = "modal.runtime.witness.result.v1:"
NONCE = "modal.runtime.witness.nonce.v1:"
READS = "modal.runtime.witness.reads.v1:"
WORKER = "modal-runtime-witness-v1"
WITNESS_SHA256 = "34bee33072ad67ede6b41a5c9fab085af3d86a22480a4402fde93c927857436d"
BUILD_HELPERS = {
    "stage_linux_sources_v2.py": "fd2394be2bf1222e6889653f72290290959a5842969ce28e4f4c6c5b11fec575",
    "verify_composed_inputs_v1.py": "9241372ec134560f4e8bef5f584dee5080ee0d975f699d7afb09ee039370c7a6",
    "prepare_modal_worker_v1.py": "d7e97bf3f37c5b5ec90c2661184da9832baf24cdf59d47265c0280459ae70c14",
    "prepare_modal_worker_v2.py": "41a32e59d766d95783eea59f316a6a13a4f5433dbca26ab31b54af2757400786",
}
BUILD_FLAGS = {"built", "installed_qualified", "modal_wheels_present", "deployment_configuration_included",
               "cloud_authority_installed", "witness_executed", "image_qualified"}
BUILD_FIXED = {"CPU_DEPENDENCIES.json", "WORKER_SOURCES.json", "requirements-modal-linux-074.lock",
               "requirements-linux-cpu.lock", "Dockerfile", ".dockerignore"}
KEYS = {"schema_version", "account_scope_sha256", "import_execution_id", "import_manifest_sha256",
        "import_observation_id", "registry_image", "build_manifest_sha256", "config", "versions",
        "package_root", "source_sha256", "permission_sha256", "reservation_nano_usd", "expires_at"}
CONFIG_KEYS = {"app_name", "environment_name", "mode", "expected_app_id", "expected_function_id"}
_SUBMIT, _CLAIM, _OUTCOME = Runtime.submit, Runtime.claim, Runtime.record_outcome
_DEPLOY, _SEND, _READ, _PREPARE, _REPORT = (wire.deploy_fresh_runtime_witness, rpc.ModalRpc.send_prepared,
    rpc.ModalRpc.read_once, rpc.prepare_send, reports.validate_remote_report)
_CONTROL = (asyncio.CancelledError, GeneratorExit, KeyboardInterrupt, SystemExit)
_same, _exact, _identifier = images._same, images._exact, images._identifier


class WitnessEffectError(ContractError):
    def __init__(self, status=None):
        super().__init__("Witness operation refused or uncertain; retain hold and do not resend")
        self.operation_status = status


class _AtomicRuntime(Runtime):
    def __init__(self, runtime, connection, kind):
        super().__init__(runtime.root)
        self.connection, self.kind = connection, kind

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == self.kind, "Only the fixed atomic Runtime operation is allowed")
        return action(self.connection)


def _priority(original, subsequent):
    if isinstance(original, _CONTROL):
        return original
    return subsequent if isinstance(subsequent, _CONTROL) or original is None else original


class ModalRuntimeWitnessEffects:
    __slots__ = ("runtime",)

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed witness Runtime adapter")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable witness Runtime")

    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact Runtime required")
        object.__setattr__(self, "runtime", runtime)

    _private = images.ModalImageEffects._private
    _json = images.ModalImageEffects._json
    _insert = staticmethod(images.ModalImageEffects._insert)

    @staticmethod
    def source_fingerprints():
        names = ("artifacts.py", "contracts.py", "runtime.py", "source_phase.py", "modal_rpc.py", "modal_wire.py",
            "modal_image_import.py", "modal_image_effects.py", "modal_deployment_transport.py",
            "modal_runtime_witness_deployment_v1.py", "modal_runtime_witness_transport_v2.py",
            "modal_runtime_witness_effects_v1.py", "modal_runtime_witness.py", "runtime_witness_report.py")
        closure = sorted(set(names) | set(reports.WORKER_SOURCES))
        return source_map(Path(__file__).resolve().parents[2], tuple("src/research_lab/" + n for n in closure))

    def _closed(self):
        require(Runtime.submit is _SUBMIT and Runtime.claim is _CLAIM and Runtime.record_outcome is _OUTCOME,
                "Witness Runtime methods changed")
        require(wire.deploy_fresh_runtime_witness is _DEPLOY and rpc.ModalRpc.send_prepared is _SEND
            and rpc.ModalRpc.read_once is _READ and rpc.prepare_send is _PREPARE and reports.validate_remote_report is _REPORT,
            "Witness helper/codec/reader methods changed")
        wire._owner(self)

    def _import(self, c, d):
        """Original canonical creation, optionally followed by canonical observation."""
        owner = images.ModalImageEffects(self.runtime)
        b, run, attempt, pointer, creation = owner._custody(c, d["import_execution_id"])
        old = b["declaration"]
        original_permission = self._json(c, old["permission_sha256"])
        _exact(original_permission, {"schema_version", "kind", "declaration_sha256", "evidence_sha256"})
        require(_same({k: v for k, v in original_permission.items() if k != "evidence_sha256"}, dict(schema_version=1,
            kind="trusted_root_modal_image_import_permission_v1",
            declaration_sha256=digest({k: v for k, v in old.items() if k != "permission_sha256"})))
            and _same(old["source_sha256"], owner.source_fingerprints()), "Original import permission/source changed")
        self._private(c, original_permission["evidence_sha256"])
        require(pointer["manifest_sha256"] == d["import_manifest_sha256"]
            and old["account_scope_sha256"] == d["account_scope_sha256"]
            and old["config"]["environment_name"] == d["config"]["environment_name"]
            and old["config"]["registry_image"] == d["registry_image"]
            and not run["needs_reconciliation"] and run["status"] in {"running", "uncertain", "completed"},
            "Original import provenance or target changed")
        api = rpc._sdk()
        ack = api.ImageGetOrCreateResponse.FromString(creation.responses[0])
        body, receipts = owner._closure(c, pointer["manifest_sha256"])
        if d["import_observation_id"] is not None:
            i = _identifier(d["import_observation_id"])
            require(i in owner._observations(c, b["execution_id"]), "Canonical observation inventory required")
            key = b["execution_id"] + ":" + i
            claim = self.runtime._meta(c, images.OBS_CLAIM + key)
            result = self.runtime._meta(c, images.OBS_RESULT + key)
            _exact(claim, {"schema_version", "execution_id", "attempt_id", "observation_id", "original_manifest_sha256",
                "creation_request_sha256", "creation_ack_sha256", "observer_permission_sha256", "reader_source_sha256"})
            require(claim["schema_version"] == 1 and claim["execution_id"] == b["execution_id"]
                and claim["attempt_id"] == attempt["id"] and claim["observation_id"] == i
                and claim["original_manifest_sha256"] == pointer["manifest_sha256"]
                and claim["creation_request_sha256"] == creation.request_sha256
                and claim["creation_ack_sha256"] == hashlib.sha256(creation.responses[0]).hexdigest()
                and _same(claim["reader_source_sha256"], owner.source_fingerprints()), "Original observation claim changed")
            permit = self._json(c, claim["observer_permission_sha256"])
            _exact(permit, {"schema_version", "kind", "execution_id", "manifest_sha256", "account_scope_sha256",
                           "source_sha256", "expires_at", "evidence_sha256"})
            require(type(permit["schema_version"]) is int and permit["schema_version"] == 1
                and type(permit["expires_at"]) is int and permit["execution_id"] == b["execution_id"] and permit["manifest_sha256"] == pointer["manifest_sha256"]
                and permit["account_scope_sha256"] == d["account_scope_sha256"]
                and permit["kind"] == "trusted_root_modal_image_observation_permission_v1"
                and _same(permit["source_sha256"], claim["reader_source_sha256"]), "Historical observation permission changed")
            self._private(c, permit["evidence_sha256"])
            _exact(result, {"manifest_sha256", "observation_complete", "stream_complete", "transport_unknown",
                           "binding_usable_at_retention", "pending_verification", "image_qualified", "billing_closed", "dispatch_authorized"})
            require(type(result) is dict and result.get("observation_complete") is True
                and result.get("stream_complete") is True and result.get("transport_unknown") is False
                and result.get("binding_usable_at_retention") is True, "Successful canonical observation required")
            body, receipts = owner._closure(c, result["manifest_sha256"])
            require(_same(body["binding"], b) and _same(body["observation_claim"], claim), "Observation custody changed")
        else:
            receipts = receipts[4:]
        require(body["snapshot_complete"] is True, "Complete image receipt snapshot required")
        terminal = None
        status = 0
        def accept(message):
            nonlocal terminal, status
            value = message.result.status
            require(value in (0, api.GenericResult.GENERIC_STATUS_SUCCESS, api.GenericResult.GENERIC_STATUS_FAILURE,
                api.GenericResult.GENERIC_STATUS_TERMINATED, api.GenericResult.GENERIC_STATUS_TIMEOUT), "Unsupported image terminal status")
            if value:
                raw = message.result.SerializeToString(deterministic=True)
                require(terminal is None or terminal == raw, "Conflicting image results")
                terminal, status = raw, value
                if value == api.GenericResult.GENERIC_STATUS_SUCCESS:
                    require(message.HasField("metadata") and message.metadata.image_builder_version == "2025.06",
                            "Image builder identity changed")
        accept(ack)
        require(len(receipts) <= 1, "Only one bounded image join allowed")
        for receipt in receipts:
            require(receipt.method == image_wire.STREAM and receipt.state == "received"
                and receipt.stream_complete and receipt.wire_attempted, "Complete original image stream required")
            expected = api.ImageJoinStreamingRequest(image_id=ack.image_id, timeout=55)
            require(receipt.request_bytes == expected.SerializeToString(deterministic=True), "Image observation target changed")
            for raw in receipt.responses:
                accept(api.ImageJoinStreamingResponse.FromString(raw))
        require(status == api.GenericResult.GENERIC_STATUS_SUCCESS, "Imported candidate has no successful original observation")
        return ack.image_id

    def _configuration(self, c, d):
        _exact(d, KEYS); _exact(d["config"], CONFIG_KEYS)
        require(type(d["schema_version"]) is int and d["schema_version"] == 1, "Witness declaration version required")
        require_digest(d["account_scope_sha256"])
        require(type(d["reservation_nano_usd"]) is int and 0 < d["reservation_nano_usd"] <= 10**15,
                "Bounded original witness reservation required")
        require(type(d["expires_at"]) is int and 0 < d["expires_at"] < 4102444800, "Explicit witness expiry required")
        require(_same(d["source_sha256"], self.source_fingerprints()), "Witness implementation release changed")
        image = self._import(c, d)
        config = profile.RuntimeWitnessDeploymentConfig(**d["config"], candidate_modal_image_id=image)
        profile._validate(config)
        manifest = self._json(c, d["build_manifest_sha256"])
        _exact(manifest, {"schema_version", "kind", "python_base", "platform", "cpu_manifest_sha256", "modal_lock_sha256",
            "worker_sources", "numerical_sources", "implementation_sha256", "oci_image_digest", "deployment_configuration_sha256",
            "files", "runtime_witness", "witness_sources", "packaged_sources", *BUILD_FLAGS})
        require(manifest["schema_version"] == 2 and manifest["kind"] == "research-lab-modal-worker-build-inputs/v2"
            and all(type(manifest[k]) is int and manifest[k] == n for k, n in {
                "worker_sources": 16, "numerical_sources": 8, "witness_sources": 1, "packaged_sources": 17}.items())
            and manifest["implementation_sha256"] == BUILD_HELPERS and manifest["platform"] == "linux/amd64"
            and manifest["python_base"] == "docker.io/library/python@sha256:2ed6491b93cd49272ee6de2b5a38440c3448360322c089fc23e370722d74179d"
            and manifest["modal_lock_sha256"] == "89bec8e97c6aca8a00550bb25c287333b2a7274eb984fcf8d6e5381dcdbbf424"
            and manifest["oci_image_digest"] is manifest["deployment_configuration_sha256"] is None
            and all(manifest[k] is False for k in BUILD_FLAGS)
            and manifest["runtime_witness"] == dict(path="research_lab/modal_runtime_witness.py", sha256=WITNESS_SHA256,
                entrypoint=profile.MODULE + "." + profile.FUNCTION, kind=reports.KIND)
            and manifest["image_qualified"] is False and manifest["witness_executed"] is False,
            "Original v2 build-input manifest required")
        rows = manifest["files"]
        require(type(rows) is list and len(rows) == 34 and len({r["path"] for r in rows}) == 34,
                "Exact build-input inventory required")
        require_digest(manifest["cpu_manifest_sha256"])
        for row in rows:
            _exact(row, {"path", "sha256", "size_bytes"}); require_digest(row["sha256"])
            require(type(row["size_bytes"]) is int and 0 <= row["size_bytes"] <= 512 * 1024**2,
                    "Bounded original build-input rows required")
        names = [r["path"] for r in rows]
        wheels = {n for n in names if re.fullmatch(r"cpu-wheels/[A-Za-z0-9_.+-]+\.whl", n)}
        require(names == sorted(set(names)) and len(wheels) == 11 and sum(r["size_bytes"] for r in rows) <= 512 * 1024**2
            and set(names) == BUILD_FIXED | wheels | {"worker/research_lab/" + n for n in reports.WORKER_SOURCES}
                | {"worker/research_lab/modal_runtime_witness.py"}, "Closed v2 build-input paths required")
        worker = {r["path"].removeprefix("worker/"): r["sha256"] for r in rows if r["path"].startswith("worker/")}
        require(set(worker) == {"research_lab/" + n for n in reports.WORKER_SOURCES} | {"research_lab/modal_runtime_witness.py"}
            and worker.pop("research_lab/modal_runtime_witness.py") == WITNESS_SHA256, "Exact worker/witness source closure required")
        for value in worker.values(): require_digest(value)
        require(d["versions"] == {"modal": "1.4.2", "torch": "2.10.0+cpu", "numpy": "1.26.4"}, "Fixed build versions required")
        require(d["package_root"] == "/usr/local/lib/python3.12/site-packages/research_lab", "Fixed image package root required")
        permission = self._json(c, d["permission_sha256"])
        _exact(permission, {"schema_version", "kind", "declaration_sha256", "evidence_sha256"})
        require(_same({k: v for k, v in permission.items() if k != "evidence_sha256"}, dict(schema_version=1,
            kind="trusted_root_modal_runtime_witness_permission_v1",
            declaration_sha256=digest({k: v for k, v in d.items() if k != "permission_sha256"}))), "Exact witness permission required")
        self._private(c, permission["evidence_sha256"])
        return config, worker

    @staticmethod
    def _spec(d):
        return {"schema_version": 1, "kind": "modal_runtime_witness_v1", **{k: d[k] for k in
            ("account_scope_sha256", "import_execution_id", "registry_image", "build_manifest_sha256", "config", "source_sha256")}}

    @staticmethod
    def _target(d):
        return digest(dict(account_scope_sha256=d["account_scope_sha256"], environment_name=d["config"]["environment_name"],
                           app_name=d["config"]["app_name"]))

    def prepare(self, declaration, *, expected_head, command_id):
        self._closed(); require_digest(expected_head); _identifier(command_id)
        require(type(declaration) is dict and len(canonical_json(declaration)) <= images.MAX_PRIVATE,
                "Bounded exact witness declaration required")
        d = json.loads(canonical_json(declaration))
        def action(c):
            self._configuration(c, d)
            require(0 < d["expires_at"] - time.time() <= 3600, "Witness permission must expire within one hour")
            require(self.runtime._meta(c, "paused") is False, "Runtime paused")
            job = _SUBMIT(_AtomicRuntime(self.runtime, c, "execution.submitted"), self._spec(d), resource="cpu",
                          reservation_nano_usd=d["reservation_nano_usd"])
            if not job["deduplicated"]:
                b = dict(schema_version=1, execution_id=job["execution_id"], attempt_id=job["attempt_id"], spec_id=job["spec_id"],
                         declaration=d, declaration_sha256=digest(d), target_sha256=self._target(d))
                self._insert(c, BINDING + job["execution_id"], b)
            return {**job, "dispatch_authorized": False}
        return self.runtime._mutate("modal.witness.prepared", dict(declaration_sha256=digest(d)), action,
                                    expected_head=expected_head, command_id=command_id)

    def _bound(self, c, execution_id):
        _identifier(execution_id)
        b = self.runtime._meta(c, BINDING + execution_id)
        _exact(b, {"schema_version", "execution_id", "attempt_id", "spec_id", "declaration", "declaration_sha256", "target_sha256"})
        d = b["declaration"]
        require(b["execution_id"] == execution_id and digest(d) == b["declaration_sha256"]
                and b["target_sha256"] == self._target(d), "Original witness binding changed")
        run = self.runtime._row(c, "executions", execution_id)
        attempts = c.execute("SELECT * FROM attempts WHERE execution_id=? LIMIT 2", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["id"] == b["attempt_id"], "Witness replacement attempts forbidden")
        attempt = dict(attempts[0])
        spec = c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(run["spec_id"] == b["spec_id"] and run["resource"] == "cpu" and run["investigator_id"] is None
            and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == d["reservation_nano_usd"]
            and spec is not None and _same(json.loads(spec[0]), self._spec(d)), "Witness specification/hold changed")
        return b, run, attempt

    def _eligible(self, c, b, run, attempt, *, queued=False):
        config, worker = self._configuration(c, b["declaration"])
        require(time.time() < b["declaration"]["expires_at"] and self.runtime._meta(c, "paused") is False
            and self.runtime._meta(c, "authority") is not None and self.runtime._budget(c)["available_nano_usd"] >= 0,
            "Current witness budget/permission/authority required")
        require(run["status"] == attempt["status"] and run["status"] in ({"queued"} if queued else {"dispatching", "running", "uncertain"})
            and not run["needs_reconciliation"] and not attempt["settled"] and run["settled_spend_nano_usd"] is None
            and run["accepted_result_id"] is None and run["reservation_nano_usd"] == b["declaration"]["reservation_nano_usd"],
            "Full unresolved original witness hold required")
        if not queued:
            require(attempt["worker_id"] == WORKER and type(attempt["lease_expires_at"]) in (int, float)
                    and time.time() < attempt["lease_expires_at"], "Exact current witness claimant required")
        require(c.execute("SELECT 1 FROM events WHERE kind='attempt.reconciled' AND json_extract(payload,'$.attempt_id')=?",
                          (attempt["id"],)).fetchone() is None, "Operator reconciliation fences witness work")
        for row in c.execute("SELECT receipt,anomaly FROM outcomes WHERE attempt_id=?", (attempt["id"],)):
            require(not row["anomaly"]
                and json.loads(row["receipt"]).get("kind") == "modal_runtime_witness_v1", "Conflicting witness outcome")
        for row in c.execute("SELECT id FROM executions WHERE id<>? AND (status IN ('dispatching','running','uncertain') OR needs_reconciliation=1)", (b["execution_id"],)):
            for prefix in (BINDING, images.BINDING, images.DEPLOYMENT_BINDING):
                other = self.runtime._meta(c, prefix + row["id"])
                require(other is None or other["target_sha256"] != b["target_sha256"], "Unresolved target conflict")
        return config, worker

    def _wire_gate(self, binding, claim, method, request):
        self._closed()
        with self.runtime._read() as c:
            b, run, attempt = self._bound(c, binding["execution_id"])
            require(_same(binding, b), "Claimed witness binding changed")
            self._eligible(c, b, run, attempt)
            require(_same(self.runtime._meta(c, CLAIM + claim["key"]), claim)
                and self.runtime._meta(c, RESULT + claim["key"]) is None, "Exact unresolved local phase claim required")
            phase = claim["phase"]
            require((phase == "deploy" and method in profile.base.METHODS)
                or (phase in {"send", "read"} and method == ("FunctionMap" if phase == "send" else "FunctionGetOutputs")
                    and hashlib.sha256(request).hexdigest() == claim["request_sha256"]), "Exact committed witness request required")

    def _put(self, raw, *, json_value=False):
        return self.runtime.register_artifact(canonical_json(raw) if json_value else raw, purpose="private_continuation",
            media_type="application/json" if json_value else "application/octet-stream")["artifact"]

    def _phase(self, c, b, key, *, allow_unusable_read=False):
        claim = self.runtime._meta(c, CLAIM + key)
        pointer = self.runtime._meta(c, RESULT + key)
        require(type(claim) is dict and type(pointer) is dict and type(pointer.get("usable")) is bool
            and claim.get("key") == key and claim.get("execution_id") == b["execution_id"]
            and claim.get("attempt_id") == b["attempt_id"], "Exact retained phase claim required")
        if allow_unusable_read:
            require(claim.get("phase") == "read" and key.startswith(b["execution_id"] + ":read:"),
                    "Only prior reads may retain an unusable result")
        else:
            require(pointer["usable"] is True, "Successful retained phase required")
        body = self._json(c, pointer["manifest_sha256"])
        require(body["kind"] == "modal_runtime_witness_phase_v1" and _same(body["binding"], b)
            and _same(body["claim"], claim) and type(body["success"]) is bool
            and (allow_unusable_read or body["success"] is True), "Original witness phase custody required")
        joined = False
        for row in c.execute("SELECT receipt,artifacts FROM outcomes WHERE attempt_id=? AND anomaly=0", (b["attempt_id"],)):
            receipt = json.loads(row["receipt"])
            joined |= (pointer["manifest_sha256"] in json.loads(row["artifacts"])
                       and receipt.get("kind") == "modal_runtime_witness_v1" and receipt.get("key") == key
                       and receipt.get("phase") == claim["phase"] and receipt.get("private_receipts_retained") is True)
        require(joined, "Witness outcome/custody join missing")
        for ref in body["raw"]:
            raw = self._private(c, ref["sha256"], profile.base.MAX_CAPTURE_BYTES)
            require(len(raw) == ref["size_bytes"], "Private witness closure changed")
        return body

    def _deployment(self, c, b):
        """Replay only frozen pure profile validators over canonical originals.

        This local state object is not an SDK client and makes no external call.
        It verifies the entire successful request/ACK sequence, not just a result
        dictionary or a selected FunctionCreate response.
        """
        body = self._phase(c, b, b["execution_id"] + ":deploy")
        config, _ = self._configuration(c, b["declaration"])
        api = rpc._sdk()
        from google.protobuf.message_factory import GetMessageClass
        from modal._serialization import get_callable_schema
        from .modal_runtime_witness import modal_runtime_witness
        state = SimpleNamespace(_api=api, _witness=config, _client_mount=None, _definition=None,
            _client_dependencies=None, _schema=get_callable_schema(modal_runtime_witness, is_web_endpoint=False),
            _counts={}, _graph_lookup=False, _graph_ready=False, _graph_app=config.expected_app_id,
            _graph_function=config.expected_function_id, _unknown=False, unknown=False)
        state._formats = MethodType(profile.RuntimeWitnessDeploymentTransport._formats, state)
        state._function = MethodType(profile.RuntimeWitnessDeploymentTransport._function, state)
        receipts, used = [], []
        rows = body["detail"]["receipts"]
        require(type(rows) is list and 0 < len(rows) <= profile.base.MAX_CALLS, "Bounded complete deployment closure required")
        service = api.DESCRIPTOR.services_by_name["ModalClient"]
        for index, row in enumerate(rows):
            _exact(row, {"ordinal", "method", "state", "reason", "request_sha256", "response_size", "elapsed_seconds",
                         "request_index", "response_index"})
            name = row["method"]
            require(row["ordinal"] == index and row["state"] == "response_received"
                and row["reason"] == "bounded_response_received" and name in profile.base.METHODS,
                "Original successful deployment receipt required")
            raw = []
            for position in (row["request_index"], row["response_index"]):
                require(type(position) is int and 0 <= position < len(body["raw"]) and position not in used,
                        "Unique original deployment bytes required")
                used.append(position)
                raw.append(self._private(c, body["raw"][position]["sha256"], profile.base.MAX_RESPONSE_BYTES))
            require(hashlib.sha256(raw[0]).hexdigest() == row["request_sha256"] and len(raw[1]) == row["response_size"],
                    "Deployment receipt byte bindings changed")
            method = service.methods_by_name[name]
            request = GetMessageClass(method.input_type).FromString(raw[0])
            response = GetMessageClass(method.output_type).FromString(raw[1])
            require(request.SerializeToString(deterministic=True) == raw[0], "Canonical original deployment request required")
            profile.base._request_policy(api, name, request)
            profile.RuntimeWitnessDeploymentTransport._graph_request(state, name, request)
            state._counts[name] = state._counts.get(name, 0) + 1
            require(profile.base._ack_policy(name, request, response) is None
                and profile.RuntimeWitnessDeploymentTransport._graph_ack(state, name, response) is None,
                "Original deployment ACK sequence changed")
            receipts.append(profile.base.DeploymentReceipt(**{k: v for k, v in row.items() if k not in {"request_index", "response_index"}},
                                                          request_bytes=raw[0], response_bytes=raw[1]))
        require(set(used) == set(range(len(body["raw"]))), "No unattached deployment bytes allowed")
        state.receipts = tuple(receipts)
        result = body["detail"]["result"]
        actual = profile._result(config, result["app_id"], result["function_id"], state)
        require(_same(asdict(actual), result), "Retained deployment result differs from original closure")
        return body

    def _finish(self, b, claim, raw, detail, error, *, completed=False):
        """Retain originals even on cancellation; pointer last, full hold always."""
        retained = outcome = False
        ref = None
        try:
            refs = [self._put(blob) for blob in raw]
            ref = self._put(dict(schema_version=1, kind="modal_runtime_witness_phase_v1", binding=b, claim=claim,
                raw=refs, detail=detail, success=error is None, image_qualified=False, dispatch_authorized=False), json_value=True)
            def save(c):
                require(_same(self.runtime._meta(c, CLAIM + claim["key"]), claim), "Phase claim changed")
                current = False
                if error is None:
                    current_b, run, attempt = self._bound(c, b["execution_id"])
                    require(_same(current_b, b), "Original witness binding changed")
                    self._eligible(c, b, run, attempt)
                    current = True
                value = dict(manifest_sha256=ref["sha256"], usable=current)
                self._insert(c, RESULT + claim["key"], value)
                return value
            self.runtime._mutate("modal.witness.custody_retained", dict(key=claim["key"], manifest_sha256=ref["sha256"]), save)
            retained = True
        except BaseException as exc:
            error = _priority(error, exc)
        disposition = "completed" if completed and error is None and retained else "running" if error is None and retained else "uncertain"
        try:
            _OUTCOME(self.runtime, b["attempt_id"], disposition, receipt=dict(kind="modal_runtime_witness_v1", phase=claim["phase"],
                key=claim["key"], private_receipts_retained=retained, operational_completion=disposition == "completed",
                image_qualified=False, scientific_result_accepted=False, billing_closed=False), artifacts=[ref] if ref else [],
                actual_cost_nano_usd=None, command_id="witness-outcome:" + claim["key"])
            outcome = True
        except BaseException as exc:
            error = _priority(error, exc)
        if isinstance(error, _CONTROL):
            error.witness_retention_failed = not (retained and outcome)
            raise error
        status = self.status(b["execution_id"])
        if error is not None or not (retained and outcome): raise WitnessEffectError(status) from None
        return status

    async def deploy_once(self, execution_id, *, client, expected_head):
        self._closed(); require_digest(expected_head)
        with self.runtime._read() as c:
            b, run, _ = self._bound(c, execution_id)
        if run["status"] != "queued": return self.status(execution_id)
        key = execution_id + ":deploy"
        def action(c):
            current, run, attempt = self._bound(c, execution_id)
            require(_same(b, current), "Witness binding changed")
            self._eligible(c, b, run, attempt, queued=True)
            grant = _CLAIM(_AtomicRuntime(self.runtime, c, "attempt.claimed"), execution_id, WORKER, lease_seconds=3600)
            require(grant["dispatch_authorized"] is True, "Fresh witness claim required")
            claim = dict(key=key, phase="deploy", execution_id=execution_id, attempt_id=b["attempt_id"])
            self._insert(c, CLAIM + key, claim)
            return claim
        claim = self.runtime._mutate("modal.witness.deployment_claimed", dict(execution_id=execution_id), action, expected_head=expected_head)
        claim.pop("head", None)
        transport = None; error = None; result = None
        try:
            with self.runtime._read() as c: config, _ = self._configuration(c, b["declaration"])
            transport = wire.GatedWitnessDeploymentTransport(client, owner=self, binding=b, claim=claim)
            result = await wire.deploy_fresh_runtime_witness(config, transport=transport)
        except BaseException as exc: error = exc
        raw, rows = [], []
        if transport is not None:
            for receipt in transport.receipts:
                row = {k: v for k, v in asdict(receipt).items() if k not in {"request_bytes", "response_bytes"}}
                row["request_index"] = len(raw); raw.append(receipt.request_bytes)
                row["response_index"] = None
                if receipt.response_bytes is not None: row["response_index"] = len(raw); raw.append(receipt.response_bytes)
                rows.append(row)
        return self._finish(b, claim, raw, dict(receipts=rows, result=asdict(result) if result else None), error)

    def prepare_nonce(self, execution_id, nonce, *, expected_head):
        self._closed(); require_digest(nonce); require_digest(expected_head)
        def action(c):
            b, run, attempt = self._bound(c, execution_id)
            self._eligible(c, b, run, attempt)
            deployed = self._deployment(c, b)
            result = deployed["detail"]["result"]
            # The fixed helper result is joined to original create/publish ACKs,
            # never a caller-supplied function ID or hydrated SDK object.
            entries = {r["method"]: r for r in deployed["detail"]["receipts"]}
            api = rpc._sdk()
            def message(name, side):
                row = entries[name]
                require(row["state"] == "response_received", "Successful deployment ACK required")
                blob = self._private(c, deployed["raw"][row[side + "_index"]]["sha256"], profile.base.MAX_RESPONSE_BYTES)
                return getattr(api, name + ("Request" if side == "request" else "Response")).FromString(blob)
            create, ack, publish = message("FunctionCreate", "request"), message("FunctionCreate", "response"), message("AppPublish", "request")
            require(result["app_id"] == create.app_id == publish.app_id and result["function_id"] == ack.function_id == create.existing_function_id
                and result["definition_id"] == ack.handle_metadata.definition_id
                and ack.handle_metadata.function_name == profile.FUNCTION and create.function.module_name == profile.MODULE
                and create.function.function_name == profile.FUNCTION and create.function.image_id == result["candidate_modal_image_id"]
                and dict(publish.function_ids) == {profile.FUNCTION: result["function_id"]}
                and dict(publish.definition_ids) == {result["function_id"]: result["definition_id"]}, "Original deployment/function/definition join changed")
            prepared = rpc.prepare_send(result["function_id"], nonce.encode("ascii"))
            previous = self.runtime._meta(c, NONCE + execution_id)
            require(previous is None, "Nonce already committed; never prepare a replacement send")
            ref = Runtime.register_artifact(_AtomicRuntime(self.runtime, c, "artifact.registered"), prepared, purpose="private_continuation")["artifact"]
            value = dict(nonce=nonce, prepared_sha256=ref["sha256"], deployment_manifest_sha256=self.runtime._meta(c, RESULT + execution_id + ":deploy")["manifest_sha256"],
                         app_id=result["app_id"], function_id=result["function_id"], definition_id=result["definition_id"])
            self._insert(c, NONCE + execution_id, value)
            return dict(execution_id=execution_id, prepared_sha256=ref["sha256"], dispatch_authorized=False)
        return self.runtime._mutate("modal.witness.nonce_prepared", dict(execution_id=execution_id, nonce_sha256=hashlib.sha256(nonce.encode()).hexdigest()), action, expected_head=expected_head)

    async def send_once(self, execution_id, *, client, expected_head):
        return await self._rpc_once(execution_id, "send", client=client, expected_head=expected_head)

    async def read_once(self, execution_id, observation_id, *, client, expected_head):
        _identifier(observation_id)
        return await self._rpc_once(execution_id, "read", client=client, expected_head=expected_head, observation_id=observation_id)

    async def _rpc_once(self, execution_id, phase, *, client, expected_head, observation_id=None):
        self._closed(); require_digest(expected_head)
        key = execution_id + ":" + ("send" if phase == "send" else "read:" + observation_id)
        with self.runtime._read() as c:
            if self.runtime._meta(c, CLAIM + key) is not None: return self.status(execution_id)
        selected = {}
        def action(c):
            b, run, attempt = self._bound(c, execution_id)
            _, worker = self._eligible(c, b, run, attempt)
            nonce = self.runtime._meta(c, NONCE + execution_id)
            require(type(nonce) is dict, "Original committed nonce required")
            deployed = self._deployment(c, b)
            require(nonce["deployment_manifest_sha256"] == self.runtime._meta(c, RESULT + execution_id + ":deploy")["manifest_sha256"], "Nonce deployment changed")
            prepared = self._private(c, nonce["prepared_sha256"], rpc.MAX_REQUEST_BYTES)
            require(prepared == rpc.prepare_send(deployed["detail"]["result"]["function_id"], nonce["nonce"].encode()), "Committed nonce request changed")
            if phase == "read":
                sent = self._phase(c, b, execution_id + ":send")
                detail = sent["detail"]["receipt"]
                require(type(sent["raw"]) is list and len(sent["raw"]) == 2 and sent["claim"]["phase"] == "send",
                        "Exactly one original send request and ACK required")
                actual_request = self._private(c, sent["raw"][0]["sha256"], rpc.MAX_REQUEST_BYTES,
                                               media_type="application/octet-stream")
                require(actual_request == prepared and hashlib.sha256(actual_request).hexdigest()
                    == sent["claim"]["request_sha256"] == detail["request_sha256"] == nonce["prepared_sha256"]
                    and detail["state"] == "accepted", "Original sent bytes must match the committed nonce and claim")
                actual_ack = self._private(c, sent["raw"][1]["sha256"], rpc.MAX_ACK_BYTES,
                                           media_type="application/octet-stream")
                require(detail["raw_response_size"] == len(actual_ack), "Original send ACK size changed")
                ack = rpc._sdk().FunctionMapResponse.FromString(actual_ack)
                require(len(ack.pipelined_inputs) == 1 and ack.pipelined_inputs[0].idx == 0
                    and ack.function_call_id == detail["call_id"] and ack.pipelined_inputs[0].input_id == detail["input_id"]
                    and not ack.retry_policy.retries and not ack.sync_client_retries_enabled, "Original call/input ACK changed")
                ids = self.runtime._meta(c, READS + execution_id) or []
                require(len(ids) < 16 and len(ids) == len(set(ids)) and observation_id not in ids
                    and all(self.runtime._meta(c, RESULT + execution_id + ":read:" + i) is not None for i in ids), "Prior read unresolved or exhausted")
                for prior in ids:
                    old_key = execution_id + ":read:" + prior
                    # A retained unknown read permits an explicit later read,
                    # but its claim, full raw custody AND normal outcome must
                    # all exist. A pointer alone is not completed finalization.
                    old_body = self._phase(c, b, old_key, allow_unusable_read=True)
                    previous_receipt = old_body["detail"]["receipt"]
                    require(previous_receipt is None or previous_receipt["state"] not in {"failed", "completed"},
                            "A terminal output already exists; reconcile instead of replacing it")
                c.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (READS + execution_id, canonical_json(ids + [observation_id]).decode()))
                prepared = rpc._sdk().FunctionGetOutputsRequest(function_call_id=detail["call_id"], max_values=2, timeout=15,
                    last_entry_id="0-0", clear_on_success=False, start_idx=0, end_idx=0).SerializeToString(deterministic=True)
                selected.update(call_id=detail["call_id"], input_id=detail["input_id"])
            require(self.runtime._meta(c, CLAIM + key) is None, "Phase already claimed")
            claim = dict(key=key, phase=phase, execution_id=execution_id, attempt_id=b["attempt_id"], request_sha256=hashlib.sha256(prepared).hexdigest())
            self._insert(c, CLAIM + key, claim)
            selected.update(binding=b, nonce=nonce, worker=worker, prepared=prepared, claim=claim)
            return dict(key=key, dispatch_authorized=False)
        self.runtime._mutate("modal.witness.rpc_claimed", dict(key=key), action, expected_head=expected_head)
        b, claim = selected["binding"], selected["claim"]
        boundary = receipt = None; error = None; report = None
        try:
            boundary = wire.GatedWitnessRpc(client, owner=self, binding=b, claim=claim)
            if phase == "send": receipt = await boundary.send_prepared(selected["prepared"], 30)
            else: receipt = await boundary.read_once(selected["call_id"], selected["input_id"], 30)
            require(receipt.state in ({"accepted"} if phase == "send" else {"pending", "completed"}), "Witness RPC unresolved or failed")
            if phase == "read" and receipt.state == "completed":
                report = reports.validate_remote_report(receipt.payload, nonce=selected["nonce"]["nonce"],
                    worker_sources=selected["worker"], witness_sha256=WITNESS_SHA256,
                    versions=b["declaration"]["versions"], package_root=b["declaration"]["package_root"])
        except BaseException as exc:
            error = exc
            if isinstance(exc, rpc.ModalRpcCancelled): receipt = exc.receipt
        raw = [selected["prepared"]]
        if boundary is not None and boundary.raw_response is not None: raw.append(boundary.raw_response)
        if receipt is not None and getattr(receipt, "payload", None) is not None: raw.append(receipt.payload)
        detail = dict(receipt={k: v for k, v in asdict(receipt).items() if k not in {"raw_response", "payload"}} if receipt else None,
                      transport_reason=boundary.reason if boundary else "not_constructed", report=report)
        return self._finish(b, claim, raw, detail, error, completed=report is not None)

    def status(self, execution_id):
        with self.runtime._read() as c:
            b, run, _ = self._bound(c, execution_id)
            ids = self.runtime._meta(c, READS + execution_id) or []
            keys = [execution_id + ":deploy", execution_id + ":send"] + [execution_id + ":read:" + i for i in ids]
            return dict(execution_id=execution_id, attempt_id=b["attempt_id"], status=run["status"],
                reservation_nano_usd=run["reservation_nano_usd"], needs_reconciliation=bool(run["needs_reconciliation"]),
                phases=[dict(key=k, claimed=self.runtime._meta(c, CLAIM + k) is not None,
                    custody=self.runtime._meta(c, RESULT + k)) for k in keys],
                operational_completion=run["status"] == "completed", read_only=True,
                dispatch_authorized=False, retry_authorized=False, image_qualified=False,
                scientific_result_accepted=False, reservation_released=False, billing_closed=False, head=self.runtime._head(c))
