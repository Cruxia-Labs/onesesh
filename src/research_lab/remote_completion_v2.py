"""Version-two private custody of original tiny-worker completion sidecars.

This successor changes only output-JSON capacity and explicit version domains.
Worker/control sidecars retain the frozen 20,000-value bound. Output documents
allow 32,768 values so the complete 4,096-update/four-loss-field recipe fits.
V1 evidence may be revalidated read-only; that never creates a v2 publication.

Structural completeness is NOT provider authentication, successful process exit,
checkpoint deserialization, scientific verification, acceptance or settlement.
This trusted coordinator API never launches work or creates local provenance.
All worker cost assertions remain unknown. Original admission identities can
finish custody after launch eligibility changes, without a new compute grant.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import json
import math
from pathlib import Path
import re

from .contracts import ContractError, canonical_json, digest
from .remote_admission import BINDING, RELEASE as ADMISSION_RELEASE, RemoteAdmission
from .remote_worker_contracts import _plain, validate_receipt, validate_release, validate_request
from .remote_worker_io import (COLLECTION, OBJECT, RemoteWorkerIO, _NoChange,
                               _binding_id, _put_bytes, _read_bytes)
from .source_phase import source_hash

RELEASE = "remote.completion.release.v2:"
COMPLETION = "remote.completion.record.v2:"
MAX_SIDECAR_BYTES = 1024 * 1024
MAX_OUTPUT_JSON_BYTES = 1024 * 1024
MAX_OUTPUT_VALUE_NODES = 32768
V1_SOURCE_SHA256 = "2bb478cfa1c5f893b57b09881b483c66b14e3e97878d5fb07837a2d27cf2a401"
MAX_CONFLICTS = 8
REFUSAL = "Remote completion v2 refused; inspect original binding and retained custody"
FALSE_FLAGS = dict(provider_authenticated=False, accepted=False, settlement_authorized=False,
                   reservation_released=False, start_authorized=False)
ISOLATION = "Python path checks only; OS isolation and credential stripping are coordinator responsibilities."


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _hash(blob):
    return hashlib.sha256(blob).hexdigest()


def _fields(value, fields):
    _need(type(value) is dict and set(value) == set(fields))


def _integer(value, low, high):
    _need(type(value) is int and low <= value <= high)


def _json(blob):
    _need(type(blob) is bytes and 0 < len(blob) <= MAX_SIDECAR_BYTES)
    def pairs(values):
        result = {}
        for key, value in values:
            _need(key not in result)
            result[key] = value
        return result
    def constant(_):
        raise ContractError(REFUSAL)
    result = _plain(json.loads(blob.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant))
    _need(type(result) is dict and canonical_json(result) == blob)
    return result


def _output_json(blob):
    """Output-only bound; never used for request/manifest/control JSON.

    Count JSON values, including root/containers but excluding dictionary keys,
    exactly as the frozen control validator does. Keys/strings, UTF-8, nesting,
    finite scalar types and canonical bytes remain separately bounded. Parsing
    makes a new tree; no globals, frozen validator or supplied object is changed.
    """
    _need(type(blob) is bytes and 0 < len(blob) <= MAX_OUTPUT_JSON_BYTES)
    def pairs(values):
        result = {}
        for key, value in values:
            _need(key not in result)
            result[key] = value
        return result
    def constant(_):
        raise ContractError(REFUSAL)
    result = json.loads(blob.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    pending, count = [(result, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        _need(count <= MAX_OUTPUT_VALUE_NODES and depth <= 16)
        if type(item) is dict:
            _need(len(item) <= 20000)
            for key, value in item.items():
                _need(type(key) is str and len(key) <= 200)
                key.encode("utf-8")
                pending.append((value, depth + 1))
        elif type(item) is list:
            pending.extend((value, depth + 1) for value in item)
        elif type(item) is str:
            _need(len(item) <= 8192)
            item.encode("utf-8")
        elif type(item) is int:
            _need(abs(item) <= 10**18)
        elif type(item) is float:
            _need(math.isfinite(item))
        else:
            _need(item is None or type(item) is bool)
    _need(type(result) is dict and canonical_json(result) == blob)
    return result


def _parameters(request):
    """Fixed tiny envelope structure, without importing/deserializing a model."""
    operation, params = request["operation"], request["parameters"]
    fields = {"training_identity", "expected_binding", "updates"}
    if operation == "initialize":
        fields = {"training_identity", "arm", "plan_digest", "intervention_id", "parent_model_id", "updates"}
        _need(params.get("arm") in {"dense", "residual"})
    elif operation == "fork":
        fields |= {"plan_digest", "intervention_id", "parent_model_id", "learning_rate"}
        _need(type(params.get("learning_rate")) in {int, float} and params["learning_rate"] in {.001, .0005})
    elif operation == "evaluate":
        fields = {"evaluation_name", "evaluation_identity"}
        if any(item["name"] == "checkpoint" for item in request["files"]):
            fields |= {"training_identity", "expected_binding"}
        _need(params.get("evaluation_name") == "dev")
    _fields(params, fields)
    for key in ("training_identity", "evaluation_identity", "plan_digest"):
        if key in params:
            _sha(params[key])
    for key in ("intervention_id", "parent_model_id"):
        if key in params:
            _need(type(params[key]) is str and 0 < len(params[key]) <= 200
                  and all(ord(char) >= 32 and ord(char) != 127 for char in params[key]))
    if "expected_binding" in params:
        _need(type(params["expected_binding"]) is dict)
    if "updates" in params:
        _integer(params["updates"], 1 if operation == "train" else 0, 8 if operation == "fork" else 4096)


def _training_summary(worker_request, manifest, blobs, release, descriptors):
    summary, params, operation = manifest["summary"], worker_request["parameters"], worker_request["operation"]
    _fields(summary, {"completed_updates", "updates_in_request", "sampler_cursor", "checkpoint_name",
                      "model_tensor_digest", "binding_digest", "runtime_digest", "optimizer_policy"})
    binding, training = _output_json(blobs["binding"]), _output_json(blobs["training"])
    _fields(training, {"backend", "completed_updates", "updates_in_request", "sampler_cursor", "batch_chain_digest", "losses"})
    _need(binding.get("backend") == release["backend"] and binding.get("runtime_digest") == release["runtime_sha256"]
          and binding.get("training_data_digest") == params["training_identity"]
          and summary["runtime_digest"] == release["runtime_sha256"] and summary["binding_digest"] == digest(binding)
          and summary["optimizer_policy"] == binding.get("optimizer_policy")
          and summary["optimizer_policy"] in {"continue", "reset_for_new_intervention"})
    _integer(binding.get("max_updates"), 0, 4096)
    _integer(binding.get("sampler_start_cursor"), 0, 4096 * 64)
    final = summary["completed_updates"]
    _integer(final, 0, binding["max_updates"])
    _integer(summary["updates_in_request"], 0, final)
    _integer(summary["sampler_cursor"], 0, 8192 * 64)
    _need(summary["updates_in_request"] == params["updates"]
          and summary["sampler_cursor"] == binding["sampler_start_cursor"] + final * 64
          and summary["checkpoint_name"] == f"checkpoint_{final}")
    _sha(summary["model_tensor_digest"])
    _sha(training["batch_chain_digest"])
    _need(training["backend"] == release["backend"]
          and all(type(training[key]) is int and training[key] == summary[key]
                  for key in ("completed_updates", "updates_in_request", "sampler_cursor"))
          and type(training["losses"]) is list and len(training["losses"]) == params["updates"]
          and all(type(loss) is dict and set(loss) == {"total", "addressed_mse", "unrelated_mse", "latent_mse"}
                  and all(type(value) in {int, float} for value in loss.values())
                  for loss in training["losses"]))
    if operation == "train":
        _need(binding == params["expected_binding"])
    else:
        _need(final == params["updates"])
        for key in ("plan_digest", "intervention_id", "parent_model_id"):
            _need(binding.get(key) == params[key])
        if operation == "initialize":
            _need(binding.get("arm") == params["arm"] and binding["optimizer_policy"] == "continue")
            inputs = {item["name"]: item["sha"] for item in worker_request["files"]}
            _need(binding.get("parent_checkpoint_sha256") == inputs["parent_checkpoint"]
                  and binding.get("parent_manifest_sha256") == inputs["parent_manifest"])
        else:
            _need(binding["optimizer_policy"] == "reset_for_new_intervention"
                  and binding.get("learning_rate") == params["learning_rate"]
                  and binding.get("parent_checkpoint_sha256") == next(item["sha"] for item in worker_request["files"]
                                                                     if item["name"] == "checkpoint"))
    start = final - params["updates"]
    expected = {final}
    if binding["optimizer_policy"] == "continue":
        expected |= {boundary for boundary in (2048, 4096) if start < boundary < final}
    if operation in {"initialize", "fork"}:
        expected.add(0)
    actual = {int(name[11:]) for name in descriptors if name.startswith("checkpoint_")}
    _need(actual == expected)
    for boundary in actual:
        receipt = _output_json(blobs[f"load_receipt_{boundary}"])
        _fields(receipt, {"schema_version", "verified", "backend", "tensor_digest", "runtime_digest", "payload_sha256"})
        _need(type(receipt["schema_version"]) is int and receipt["schema_version"] == 1 and receipt["verified"] is True
              and receipt["backend"] == release["backend"] and receipt["runtime_digest"] == release["runtime_sha256"]
              and receipt["payload_sha256"] == descriptors[f"checkpoint_{boundary}"]["sha256"])
        _sha(receipt["tensor_digest"])
        if boundary == final:
            _need(receipt["tensor_digest"] == summary["model_tensor_digest"])


def _evaluation_summary(worker_request, manifest, blobs, release):
    summary, params, evaluation = manifest["summary"], worker_request["parameters"], _output_json(blobs["evaluation"])
    _fields(summary, {"model_tensor_digest", "data_digest", "split", "dtype", "metrics"})
    _fields(evaluation, {*summary, "backend", "world_count", "valid_post_edit_scalars", "limitations"})
    _sha(summary["model_tensor_digest"])
    _need(evaluation["backend"] == release["backend"] and all(evaluation[key] == value for key, value in summary.items())
          and summary["data_digest"] == params["evaluation_identity"] and summary["split"] == "dev"
          and summary["dtype"] == "float64" and type(summary["metrics"]) is dict and bool(summary["metrics"])
          and all(type(value) in {int, float} for value in summary["metrics"].values()))
    _integer(evaluation["world_count"], 1, 10**9)
    _integer(evaluation["valid_post_edit_scalars"], 1, 10**12)
    _need(type(evaluation["limitations"]) is list and all(type(value) is str for value in evaluation["limitations"]))
    if "expected_binding" in params:
        _need(params["expected_binding"].get("runtime_digest") == release["runtime_sha256"]
              and params["expected_binding"].get("training_data_digest") == params["training_identity"])


@_safe
def validate_sidecars(*, request, release, receipt, output_blobs, request_blob, manifest_blob):
    """Return parsed worker request/manifest after bounded structural checks only.

    ``request`` is the ORIGINAL remote envelope, not a reconstructed worker claim.
    Output bytes are rehashed; tensor/NPZ contents are never decoded or executed.
    """
    release = validate_release(release)
    request = validate_request(request, release=release)
    receipt = validate_receipt(receipt, request=request, release=release)
    _need(receipt["state"] == "completed" and receipt["cost"] == {"state": "unknown", "nano_usd": None})
    worker_request, manifest = _json(request_blob), _json(manifest_blob)
    expected = dict(schema_version=1, backend=release["backend"], operation=request["spec"]["operation"],
                    parameters=request["spec"]["parameters"], files=[dict(name=item["name"], path=item["path"], sha=item["sha256"])
                                                                  for item in request["spec"]["inputs"]])
    _need(canonical_json(expected) == request_blob)
    _parameters(worker_request)
    _fields(manifest, {"schema_version", "backend", "operation", "complete", "request_sha256", "outputs", "summary", "error",
                      "worker_source_sha256", "isolation"})
    _need(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
          and manifest["backend"] == expected["backend"] and manifest["operation"] == expected["operation"]
          and manifest["complete"] is True and manifest["error"] is None and manifest["request_sha256"] == _hash(request_blob)
          and manifest["isolation"] == ISOLATION)
    # Exact key used by the fixed remote_tiny_client release; no basename guessing.
    source = release["source_sha256"].get("research_lab/backends/tiny_worker.py")
    _sha(source)
    _need(manifest["worker_source_sha256"] == source)
    descriptors = {item["name"]: item for item in receipt["artifacts"]}
    _need(type(output_blobs) is dict and set(output_blobs) == set(descriptors)
          and type(manifest["outputs"]) is list and len(manifest["outputs"]) == len(descriptors))
    seen = set()
    for item in manifest["outputs"]:
        _fields(item, {"name", "path", "sha256", "size_bytes", "media_type", "visibility"})
        name = item["name"]
        _need(type(name) is str and name in descriptors and name not in seen)
        seen.add(name)
        descriptor = descriptors[name]
        media = "application/x-pytorch" if name.startswith("checkpoint_") else "application/x-npz" if name == "predictions" else "application/json"
        _need(type(item["size_bytes"]) is int and item == dict(name=name, path=descriptor["path"], sha256=descriptor["sha256"],
                    size_bytes=descriptor["size_bytes"], media_type=media, visibility=descriptor["role"]))
        blob = output_blobs[name]
        _need(type(blob) is bytes and len(blob) == descriptor["size_bytes"] and _hash(blob) == descriptor["sha256"])
    if expected["operation"] == "evaluate":
        _evaluation_summary(worker_request, manifest, output_blobs, release)
    else:
        _training_summary(worker_request, manifest, output_blobs, release, descriptors)
    return dict(worker_request=worker_request, manifest=manifest)


class RemoteCompletionV2:
    def __init__(self, runtime):
        self.runtime = runtime
        self.io = RemoteWorkerIO(runtime)

    @staticmethod
    @_safe
    def source_fingerprints():
        source = Path(__file__).resolve()
        legacy = source_hash(source.parent / "remote_completion.py")
        _need(legacy == V1_SOURCE_SHA256)
        return {**RemoteWorkerIO.source_fingerprints(), "remote_completion.py": legacy,
                "remote_completion_v2.py": source_hash(source)}

    def _release(self, connection):
        expected = dict(schema_version=2, source_sha256=self.source_fingerprints())
        sha = digest(expected)
        _need(self.runtime._meta(connection, RELEASE + sha) == expected)
        return sha

    @_safe
    def install_release(self, *, source_sha256, expected_head, command_id):
        """Private source installation; no start, completion or financial grant."""
        _sha(expected_head)
        _need(type(command_id) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", command_id) is not None)
        _need(type(source_sha256) is dict and source_sha256 == self.source_fingerprints())
        payload = dict(schema_version=2, source_sha256=dict(source_sha256))
        sha = digest(payload)
        def action(connection):
            _need(self.runtime._meta(connection, RELEASE + sha) is None)
            connection.execute("INSERT INTO meta(key,value) VALUES(?,?)", (RELEASE + sha, canonical_json(payload).decode()))
            return dict(completion_release_sha256=sha, **FALSE_FLAGS)
        return self.runtime._mutate("remote.completion.v2.release_installed", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _context(self, connection, binding_id, credentials=None):
        _binding_id(binding_id)
        completion_release = self._release(connection)
        self.io._release(connection)
        binding = self.runtime._meta(connection, BINDING + binding_id)
        _need(type(binding) is dict and type(binding.get("grant")) is dict)
        if credentials is not None:
            request, release, _ = self.io._auth(connection, binding_id, credentials)
        else:
            installed = self.runtime._meta(connection, ADMISSION_RELEASE + binding["release_id"])
            release = validate_release(installed["release"])
            request = validate_request(binding["request"], release=release)
            _need(digest(release) == binding["release_sha256"] and binding_id == "radm_" + request["request_sha256"])
            grant = binding["grant"]
            RemoteAdmission.validate_start(binding_id, token="0" * 64, remote_job_id=grant["remote_job_id"],
                                            remote_invocation_id=grant["remote_invocation_id"])
            _need(grant == dict(binding_id=binding_id, request_sha256=request["request_sha256"],
                               remote_job_id=grant["remote_job_id"], remote_invocation_id=grant["remote_invocation_id"]))
            run = self.runtime._row(connection, "executions", request["binding"]["execution_id"])
            attempt = self.runtime._row(connection, "attempts", request["binding"]["attempt_id"])
            _need(attempt["execution_id"] == run["id"] and run["spec_id"] == request["binding"]["spec_id"])
        custody = self.runtime._meta(connection, COLLECTION + binding_id)
        if custody is not None:
            receipt = validate_receipt(custody["assessment"]["record"]["receipt"], request=request, release=release)
            _need(custody["binding_id"] == binding_id and custody["request_sha256"] == request["request_sha256"]
                  and receipt["state"] == "completed" and receipt["cost"] == {"state": "unknown", "nano_usd": None}
                  and all(receipt[key] == binding["grant"][key] for key in ("remote_job_id", "remote_invocation_id"))
                  and custody["assessment"]["status"]["collection_state"] == "bytes_verified")
        else:
            receipt = None
        legacy = self._legacy(connection, binding_id, request, release, receipt)
        return request, release, completion_release, custody, receipt, legacy

    def _legacy(self, connection, binding_id, request, release, receipt):
        """Read historical v1 evidence; version changes never erase ambiguity."""
        from .remote_completion import COMPLETION as V1_COMPLETION, RemoteCompletion
        stored = self.runtime._meta(connection, V1_COMPLETION + binding_id)
        if stored is None:
            return None
        original = RemoteCompletion(self.runtime)
        context = original._context(connection, binding_id)
        _need(context[0] == request and context[1] == release and context[4] == receipt
              and type(stored["schema_version"]) is int and stored["schema_version"] == 1)
        original._retained(connection, binding_id, context, stored)
        # Validate identity of each original raw pair, never reserialize originals.
        for pair in stored["pairs"]:
            raw = {key + "_blob": _read_bytes(self.runtime.artifacts, pair[key]["sha256"], pair[key]["size_bytes"])
                   for key in ("request", "manifest")}
            _need(pair["completion_id"] == original._identity(binding_id, request, release, receipt, **raw))
        return stored

    @staticmethod
    def _legacy_conflict(legacy, pair=None):
        if legacy is None:
            return False
        first = legacy["pairs"][0]
        return len(legacy["pairs"]) > 1 or (pair is not None and any(pair[key] != first[key] for key in ("request", "manifest")))

    @staticmethod
    def _io_conflict(custody):
        return custody is not None and bool(custody["assessment"]["status"]["unresolved_conflict"]
                                           or custody["assessment"]["record"].get("conflicting_receipts"))

    def _outputs(self, connection, receipt):
        _need(receipt is not None)
        blobs = {}
        for item in receipt["artifacts"]:
            self.io._registered(connection, item, required=False)
            _need(self.io._custody_role(connection, item) == self.runtime._meta(connection, OBJECT + item["sha256"]))
            blobs[item["name"]] = _read_bytes(self.runtime.artifacts, item["sha256"], item["size_bytes"])
        return blobs

    def _private(self, connection, descriptor):
        # Refuse role collisions rather than granting a new read of global data.
        _need(connection.execute("SELECT 1 FROM artifacts WHERE sha256=?", (descriptor["sha256"],)).fetchone() is None
              and self.runtime._meta(connection, OBJECT + descriptor["sha256"]) is None)

    @staticmethod
    def _identity(binding_id, request, release, receipt, request_blob, manifest_blob):
        identity = dict(schema_version=2, binding_id=binding_id, request_sha256=request["request_sha256"],
                        release_sha256=digest(release), custody_receipt_sha256=digest(receipt),
                        worker_request_sha256=_hash(request_blob), manifest_sha256=_hash(manifest_blob))
        return "rcomp_" + digest(identity)

    def _summary(self, binding_id, context, stored, *, duplicate=False):
        request, _, completion_release, custody, receipt, legacy = context
        first = stored["pairs"][0] if stored is not None else None
        conflict = (self._io_conflict(custody) or (stored is not None and len(stored["pairs"]) > 1)
                    or self._legacy_conflict(legacy, first))
        return dict(schema_version=2, binding_id=binding_id, completion_id=first["completion_id"] if first else None,
                    request_sha256=request["request_sha256"], worker_request_sha256=first["request"]["sha256"] if first else None,
                    manifest_sha256=first["manifest"]["sha256"] if first else None,
                    custody_receipt_sha256=digest(receipt) if receipt else None, completion_release_sha256=completion_release,
                    disposition="conflict" if conflict else "duplicate" if duplicate else "candidate" if first else "pending",
                    evidence_complete=bool(first and not conflict), unresolved_conflict=bool(conflict), **FALSE_FLAGS)

    def _retained(self, connection, binding_id, context, stored):
        if stored is None:
            return None
        request, release, completion_release, _, receipt, _ = context
        _need(type(stored["schema_version"]) is int and stored["schema_version"] == 2
              and stored["binding_id"] == binding_id and stored["request_sha256"] == request["request_sha256"]
              and stored["release_sha256"] == digest(release) and stored["custody_receipt_sha256"] == digest(receipt)
              and stored["completion_release_sha256"] == completion_release
              and type(stored["pairs"]) is list and 1 <= len(stored["pairs"]) <= 1 + MAX_CONFLICTS)
        for pair in stored["pairs"]:
            for key in ("request", "manifest"):
                self._private(connection, pair[key])
                _read_bytes(self.runtime.artifacts, pair[key]["sha256"], pair[key]["size_bytes"])
        return stored

    @_safe
    def submit_sidecars(self, binding_id, *, token, remote_job_id, remote_invocation_id, request_blob, manifest_blob):
        """Retain one completed pair; repeated/new invocation IDs never start work.

        Exact retries are read-only. Distinct valid pairs retain both original
        byte strings and fence completeness permanently (maximum eight conflicts).
        Malformed pairs refuse before custody; failed transactions may leave
        unreferenced private CAS bytes, never accepted artifacts. Lost responses
        must be reconciled, not treated as proof of no effect.
        """
        credentials = dict(token=token, remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
        with self.runtime._read() as connection:
            context = self._context(connection, binding_id, credentials)
            request, release, completion_release, custody, receipt, legacy = context
            _need(receipt is not None and not self._io_conflict(custody) and not self._legacy_conflict(legacy))
            outputs = self._outputs(connection, receipt)
            validate_sidecars(request=request, release=release, receipt=receipt, output_blobs=outputs,
                              request_blob=request_blob, manifest_blob=manifest_blob)
            pair = dict(completion_id=self._identity(binding_id, request, release, receipt, request_blob, manifest_blob),
                        request=dict(sha256=_hash(request_blob), size_bytes=len(request_blob)),
                        manifest=dict(sha256=_hash(manifest_blob), size_bytes=len(manifest_blob)))
            _need(not self._legacy_conflict(legacy, pair))
            for key in ("request", "manifest"):
                self._private(connection, pair[key])
            stored = self._retained(connection, binding_id, context, self.runtime._meta(connection, COMPLETION + binding_id))
            if stored is not None and pair in stored["pairs"]:
                return {**self._summary(binding_id, context, stored, duplicate=True), "head": self.runtime._head(connection)}
            _need(stored is None or len(stored["pairs"]) < 1 + MAX_CONFLICTS)
        for key, blob in (("request", request_blob), ("manifest", manifest_blob)):
            _put_bytes(self.runtime.artifacts, pair[key]["sha256"], blob)
        def action(connection):
            current = self._context(connection, binding_id, credentials)
            _need(current[:3] == context[:3] and current[4] == receipt and not self._io_conflict(current[3])
                  and not self._legacy_conflict(current[5], pair))
            outputs = self._outputs(connection, receipt)
            validate_sidecars(request=request, release=release, receipt=receipt, output_blobs=outputs,
                              request_blob=request_blob, manifest_blob=manifest_blob)
            for key in ("request", "manifest"):
                self._private(connection, pair[key])
                _read_bytes(self.runtime.artifacts, pair[key]["sha256"], pair[key]["size_bytes"])
            previous = self._retained(connection, binding_id, current, self.runtime._meta(connection, COMPLETION + binding_id))
            if previous is not None and pair in previous["pairs"]:
                raise _NoChange({**self._summary(binding_id, current, previous, duplicate=True), "head": self.runtime._head(connection)})
            _need(previous is None or len(previous["pairs"]) < 1 + MAX_CONFLICTS)
            record = dict(schema_version=2, binding_id=binding_id, request_sha256=request["request_sha256"],
                          release_sha256=digest(release), custody_receipt_sha256=digest(receipt),
                          completion_release_sha256=completion_release, pairs=[*(previous["pairs"] if previous else []), pair])
            connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (COMPLETION + binding_id, canonical_json(record).decode()))
            return self._summary(binding_id, current, record)
        try:
            return self.runtime._mutate("remote.completion.v2.sidecars_retained", dict(binding_id=binding_id,
                                        completion_id=pair["completion_id"]), action)
        except _NoChange as unchanged:
            return unchanged.result

    @_safe
    def status(self, binding_id):
        """Trusted inert status; current complete custody is reverified, not science.

        Known conflicts stay visible without claiming complete evidence. Otherwise
        missing/corrupt output bytes refuse rather than retaining a stale true flag.
        """
        with self.runtime._read() as connection:
            context = self._context(connection, binding_id)
            stored = self._retained(connection, binding_id, context, self.runtime._meta(connection, COMPLETION + binding_id))
            status = {**self._summary(binding_id, context, stored), "head": self.runtime._head(connection)}
            if status["evidence_complete"]:
                request, release, _, _, receipt, _ = context
                pair = stored["pairs"][0]
                raw = {key + "_blob": _read_bytes(self.runtime.artifacts, pair[key]["sha256"], pair[key]["size_bytes"])
                       for key in ("request", "manifest")}
                validate_sidecars(request=request, release=release, receipt=receipt,
                                  output_blobs=self._outputs(connection, receipt), **raw)
                _need(pair["completion_id"] == self._identity(binding_id, request, release, receipt, **raw))
            return status

    @_safe
    def inspect(self, binding_id):
        """Trusted exact original evidence read, refusing any known conflict.

        Callers must recheck inside their publication transaction before future
        adoption; a successful read cannot predict later contradictory evidence.
        This method cannot select arbitrary artifacts and never deserializes them.
        """
        with self.runtime._read() as connection:
            context = self._context(connection, binding_id)
            stored = self._retained(connection, binding_id, context, self.runtime._meta(connection, COMPLETION + binding_id))
            status = {**self._summary(binding_id, context, stored), "head": self.runtime._head(connection)}
            _need(status["evidence_complete"])
            request, release, _, _, receipt, _ = context
            pair = stored["pairs"][0]
            raw = {key + "_blob": _read_bytes(self.runtime.artifacts, pair[key]["sha256"], pair[key]["size_bytes"])
                   for key in ("request", "manifest")}
            outputs = self._outputs(connection, receipt)
            parsed = validate_sidecars(request=request, release=release, receipt=receipt, output_blobs=outputs, **raw)
            _need(pair["completion_id"] == self._identity(binding_id, request, release, receipt, **raw))
            return dict(status=status, remote_request=request, release=release, receipt=receipt,
                        output_blobs=outputs, **raw, **parsed)

    @_safe
    def revalidate_v1(self, binding_id):
        """Recheck pinned original v1 custody without activation or any write.

        This reads original v1 evidence plus any existing v2 conflict history.
        It requires the original v1 source installation and consumed grant, but
        does not require or create a v2 installation when no v2 record exists.
        The returned validator map identifies the code doing this prospective
        read-only check; it is not an installed release or publication receipt.
        Existing v2 records never replace or bless the v1 evidence; their known
        conflicts also fence a prospective validated-for-v2 projection.
        """
        from .remote_completion import COMPLETION as V1_COMPLETION, RemoteCompletion
        sources = self.source_fingerprints()  # Includes exact pinned v1 bytes.
        original = RemoteCompletion(self.runtime)
        with self.runtime._read() as connection:
            context = original._context(connection, binding_id)
            stored = original._retained(connection, binding_id, context,
                                        self.runtime._meta(connection, V1_COMPLETION + binding_id))
            status = original._summary(binding_id, context, stored)
            _need(status["evidence_complete"] and type(stored["schema_version"]) is int and stored["schema_version"] == 1)
            request, release, _, _, receipt = context
            pair = stored["pairs"][0]
            current = self.runtime._meta(connection, COMPLETION + binding_id)
            if current is not None:
                current_context = self._context(connection, binding_id)
                self._retained(connection, binding_id, current_context, current)
                _need(self._summary(binding_id, current_context, current)["evidence_complete"])
            raw = {key + "_blob": _read_bytes(self.runtime.artifacts, pair[key]["sha256"], pair[key]["size_bytes"])
                   for key in ("request", "manifest")}
            validate_sidecars(request=request, release=release, receipt=receipt,
                              output_blobs=original._outputs(connection, receipt), **raw)
            _need(pair["completion_id"] == original._identity(binding_id, request, release, receipt, **raw))
            return dict(schema_version=2, kind="remote_completion_v1_revalidation", binding_id=binding_id,
                        original_completion_id=pair["completion_id"], original_record_sha256=digest(stored),
                        original_completion_release_sha256=status["completion_release_sha256"],
                        request_sha256=request["request_sha256"], worker_request_sha256=pair["request"]["sha256"],
                        manifest_sha256=pair["manifest"]["sha256"], custody_receipt_sha256=digest(receipt),
                        validator_source_sha256=sources, validated_for_v2=True, v2_record_created=False,
                        activation_authorized=False, head=self.runtime._head(connection), **FALSE_FLAGS)
