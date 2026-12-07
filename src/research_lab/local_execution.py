"""Durable coordinator adapter for the fixed local tiny worker.

This is workspace and environment scoping for trusted code, not an operating
system security sandbox. No shell, arbitrary executable, provider or paid route
is available here. Constructors/imports perform no work.
"""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from typing import Mapping
import zipfile

from .artifacts import ArtifactStore
from .contracts import Conflict, ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime

BACKEND = "tiny_revision_v1"
WORKER_MODULE = "research_lab.backends.tiny_worker"
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_TIMEOUT_SECONDS = 3600
SOURCE_FILES = ("__init__.py", "contracts.py", "backends/__init__.py", "backends/tiny_worker.py",
                "backends/tiny_revision.py", "backends/tiny_data.py")
LIMITATIONS = (
    "Executed by a fixed local development worker; this is not a qualified operating-system sandbox.",
    "No provider, paid execution, cloud continuity, or infrastructure qualification is established.",
    "Execution failures are pipeline failures and are not scientific negative results.",
)


def _sha(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _json(blob: bytes):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    def invalid(_):
        raise ContractError("Nonfinite JSON value")
    try:
        return json.loads(blob, object_pairs_hook=pairs, parse_constant=invalid)
    except (UnicodeDecodeError, ValueError) as exc:
        raise ContractError("Invalid worker JSON") from exc


def _write_once(path: Path, blob: bytes):
    """Private no-overwrite publication; existing identical material is reusable."""
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        require(_read_file(path, limit=max(len(blob), MAX_MANIFEST_BYTES)) == blob,
                "Existing scoped worker file differs; no overwrite is permitted")
        return
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(blob)
        stream.flush()
        os.fsync(stream.fileno())
    ArtifactStore._sync_directory(path.parent)


def _read_file(path: Path, *, limit=MAX_FILE_BYTES):
    # All callers supply coordinator-generated absolute paths. Check every
    # component, including output directories, rather than just the leaf.
    require(path.is_absolute(), "Scoped path must be absolute")
    current = Path(path.anchor)
    try:
        for component in path.parts[1:]:
            current /= component
            require(not stat.S_ISLNK(current.lstat().st_mode), "Scoped worker symlinks are prohibited")
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "Worker file is not a bounded regular file")
            blob = stream.read(limit + 1)
            require(len(blob) <= limit, "Worker file exceeds the byte bound")
            return blob
    except OSError as exc:
        raise ContractError("Scoped worker file is unavailable") from exc


def _mkdir(path: Path):
    if not path.parent.exists():
        _mkdir(path.parent)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        ArtifactStore._sync_directory(path.parent)
    require(path.is_dir() and not path.is_symlink(), "Scoped worker directory must be a real directory")
    require(stat.S_IMODE(path.stat().st_mode) & 0o077 == 0, "Worker workspace must be private")


def _validate_request(request):
    require(type(request) is dict and set(request) == {"schema_version", "backend", "operation", "files", "parameters"},
            "Invalid fixed-worker request fields")
    require(type(request["schema_version"]) is int and request["schema_version"] == 1 and request["backend"] == BACKEND,
            "Unsupported local worker contract")
    operation, parameters = request["operation"], request["parameters"]
    require(operation in {"initialize", "train", "evaluate", "fork"} and type(parameters) is dict,
            "Unknown local operation or parameter object")
    require(type(request["files"]) is list and 1 <= len(request["files"]) <= 4, "Invalid scoped file list")
    files = {}
    for item in request["files"]:
        require(type(item) is dict and set(item) == {"name", "path", "sha"}, "Invalid scoped file reference")
        name = item["name"]
        require(name in {"training_data", "evaluation_data", "parent_manifest", "parent_checkpoint", "checkpoint"}
                and name not in files and item["path"] == name + ".artifact", "Invalid scoped file role or path")
        require_digest(item["sha"])
        files[name] = item
    training = {"training_identity", "expected_binding"}
    if operation == "initialize":
        require(set(files) == {"training_data", "parent_manifest", "parent_checkpoint"}, "Initialization requires scoped training and parent files")
        fields = {"training_identity", "arm", "plan_digest", "intervention_id", "parent_model_id", "updates"}
        require(parameters.get("arm") in {"dense", "residual"}, "Unknown tiny arm")
    elif operation in {"train", "fork"}:
        require(set(files) == {"training_data", "checkpoint"}, "Training/fork rejects evaluation or extra input roles")
        fields = training | {"updates"}
        if operation == "fork":
            fields |= {"plan_digest", "intervention_id", "parent_model_id", "learning_rate"}
    else:
        fields = {"evaluation_name", "evaluation_identity"}
        require(parameters.get("evaluation_name") in {"dev", "confirmation_short", "composition"}, "Unknown evaluation split")
        if set(files) == {"evaluation_data", "training_data", "checkpoint"}:
            fields |= training
        else:
            require(set(files) == {"evaluation_data", "parent_manifest", "parent_checkpoint"}, "Evaluation needs scoped data and model files")
    require(set(parameters) == fields, "Unexpected fixed-worker parameters")
    for key in ("training_identity", "evaluation_identity", "plan_digest"):
        if key in parameters:
            require_digest(parameters[key])
    if "expected_binding" in parameters:
        require(type(parameters["expected_binding"]) is dict, "Expected checkpoint binding must be an object")
    for key in ("intervention_id", "parent_model_id"):
        if key in parameters:
            require(isinstance(parameters[key], str) and 0 < len(parameters[key]) <= 200, "Invalid model/intervention identity")
    if "updates" in parameters:
        bound = 8 if operation == "fork" else 4096
        require(type(parameters["updates"]) is int and 0 <= parameters["updates"] <= bound, "Invalid local update bound")
        require(operation != "train" or parameters["updates"] > 0, "Continuation needs positive updates")
    if operation == "fork":
        require(type(parameters["learning_rate"]) in {int, float} and parameters["learning_rate"] in {.001, .0005}, "Invalid reset learning rate")
    return files


class LocalExecutor:
    def __init__(self, runtime: Runtime, *, development=False, _transport=None):
        require(type(development) is bool, "Development mode must be explicit")
        self.runtime = runtime
        self.development = development
        # Private injection exists only for trusted coordinator tests. No command
        # payload, request field or environment variable can select a transport.
        self._transport = _transport or self._launch
        self._package = Path(__file__).resolve().parent

    def _sources(self):
        return {name: _read_file(self._package / name) for name in SOURCE_FILES}

    @staticmethod
    def _runtime_pin():
        # Optional numerical imports occur only during an explicit preparation
        # or dispatch operation, never construction or an ordinary query.
        from .backends import tiny_revision as tiny
        identity = tiny.runtime_identity()
        identity["threads"] = 2
        identity["deterministic_algorithms"] = False  # fresh fixed-worker default
        environment = {"python": sys.version, "interpreter_sha256": _sha(_read_file(Path(sys.executable).resolve())),
                       "torch": importlib.metadata.version("torch"), "numpy": importlib.metadata.version("numpy")}
        return environment, digest(identity)

    @staticmethod
    def _inspect_model(request, inputs, expected_runtime_digest):
        from .backends import tiny_revision as tiny
        import torch
        source_name = "checkpoint" if "checkpoint" in inputs else "parent_checkpoint"
        blob = inputs[source_name]
        require(zipfile.is_zipfile(io.BytesIO(blob)), "Checkpoint must be a bounded ZIP archive")
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = archive.infolist()
            require(len(members) <= 256 and sum(item.file_size for item in members) <= 64 * 1024 * 1024,
                    "Checkpoint expanded size exceeds the inspection bound")
        if source_name == "parent_checkpoint":
            require(_sha(blob) == tiny.PARENT_CHECKPOINT_SHA and _sha(inputs["parent_manifest"]) == tiny.PARENT_MANIFEST_SHA,
                    "Initialization/evaluation requires the pinned audited parent bytes")
        try:
            payload = torch.load(io.BytesIO(blob), weights_only=True, map_location="cpu")
            require(type(payload) is dict, "Checkpoint metadata must be an object")
            if source_name == "checkpoint":
                binding = payload["binding"]
                require(binding == request["parameters"]["expected_binding"] and payload["binding_digest"] == digest(binding),
                        "Source checkpoint binding differs from the prepared request")
                require(binding["runtime_digest"] == expected_runtime_digest
                        and binding["training_data_digest"] == request["parameters"]["training_identity"],
                        "Source checkpoint runtime/data binding differs from this worker release")
                tensor_digest = tiny.tensor_identity(payload["model_state"])
                require(tensor_digest == payload["model_tensor_digest"], "Source checkpoint tensor metadata is corrupt")
                completed = payload["completed_updates"]
                cursor = payload["sampler_cursor"]
                require(type(completed) is int and type(binding.get("max_updates")) is int
                        and 0 <= completed <= binding["max_updates"] <= 4096 and type(cursor) is int
                        and cursor == binding.get("sampler_start_cursor", 0) + completed * 64,
                        "Invalid source checkpoint update boundary")
                return {"source": source_name, "sha256": _sha(blob), "tensor_digest": tensor_digest,
                        "completed_updates": completed, "sampler_cursor": cursor, "binding": binding}
            require(payload["seed"] == tiny.PARENT_SEED and payload["updates_completed"] == 2000, "Pinned parent metadata mismatch")
            return {"source": source_name, "sha256": _sha(blob), "tensor_digest": tiny.tensor_identity(payload["state_dict"]),
                    "completed_updates": 2000, "sampler_cursor": 0, "binding": None}
        except ContractError:
            raise
        except Exception as exc:
            raise ContractError("Source checkpoint metadata cannot be verified") from exc

    def _metadata(self, sha256):
        require_digest(sha256)
        with self.runtime._read() as connection:
            row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
            require(row is not None, "Local inputs must be coordinator-registered artifacts")
            return dict(row)

    def _inputs(self, request):
        files = _validate_request(request)
        blobs = {}
        for name, item in files.items():
            metadata = self._metadata(item["sha"])
            if name == "training_data":
                allowed = {"training"}
            elif name == "evaluation_data":
                allowed = {"development"} if request["parameters"]["evaluation_name"] == "dev" else {"confirmation"}
            elif name == "parent_manifest":
                allowed = {"evidence", "model"}
            else:
                allowed = {"model"}
            require(metadata["visibility"] in allowed, "Artifact classification does not permit this worker input role")
            require(metadata["size_bytes"] <= MAX_FILE_BYTES, "Local worker input exceeds byte bound")
            blob = self.runtime.artifacts.read(item["sha"])
            require(len(blob) == metadata["size_bytes"], "Local artifact size changed")
            blobs[name] = blob
        return blobs

    def prepare(self, operation: str, parameters: Mapping, inputs: Mapping, *, timeout_seconds=300,
                branch_id=None, replication=False, investigator_id=None, expected_head=None, command_id=None):
        require(type(timeout_seconds) is int and 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS, "Invalid local timeout")
        require(type(inputs) is dict and type(parameters) is dict, "Parameters and scoped inputs must be objects")
        files = []
        for name, reference in sorted(inputs.items()):
            if is_dataclass(reference):
                reference = asdict(reference)
            sha256 = reference if isinstance(reference, str) else reference.get("sha256")
            metadata = self._metadata(sha256)
            if isinstance(reference, dict):
                for key in ("visibility", "size_bytes", "media_type"):
                    require(key not in reference or reference[key] == metadata[key], "Caller artifact metadata cannot override coordinator roles")
            files.append({"name": name, "path": name + ".artifact", "sha": sha256})
        request = {"schema_version": 1, "backend": BACKEND, "operation": operation,
                   "files": files, "parameters": parameters}
        blob = canonical_json(request)
        require(len(blob) <= MAX_MANIFEST_BYTES, "Worker request exceeds byte bound")
        inputs_bytes = self._inputs(request)
        source_bytes = self._sources()
        source_hashes = {name: _sha(data) for name, data in source_bytes.items()}
        runtime_environment, expected_runtime_digest = self._runtime_pin()
        input_model = self._inspect_model(request, inputs_bytes, expected_runtime_digest)
        worker_sha256 = source_hashes["backends/tiny_worker.py"]
        request_replayed, captured_head = False, None
        if command_id:
            with self.runtime._read() as connection:
                captured_head = self.runtime._head(connection)
                request_replayed = connection.execute("SELECT 1 FROM commands WHERE id=?", (command_id + ":request",)).fetchone() is not None
                submitted_before = connection.execute("SELECT 1 FROM commands WHERE id=?", (command_id,)).fetchone() is not None
            if not submitted_before and expected_head is not None and expected_head != captured_head:
                raise Conflict("Expected event head is stale")
        registered = self.runtime.register_artifact(blob, purpose="private_continuation", media_type="application/json",
                    expected_head=expected_head, command_id=command_id + ":request" if command_id else None)
        spec = {"backend": BACKEND, "operation": operation, "local_worker": WORKER_MODULE,
                "request_sha256": registered["artifact"]["sha256"], "worker_source_sha256": worker_sha256,
                "source_sha256": source_hashes, "runtime_environment": runtime_environment,
                "expected_runtime_digest": expected_runtime_digest, "input_model": input_model,
                "timeout_seconds": timeout_seconds, "execution_boundary": "local_development"}
        if branch_id is not None:
            spec["branch_id"] = branch_id
        submitted = self.runtime.submit(spec, resource="cpu", reservation_nano_usd=0, replication=replication,
                     investigator_id=investigator_id, expected_head=captured_head if request_replayed else registered["head"], command_id=command_id)
        return {**submitted, "request_sha256": spec["request_sha256"]}

    def _state(self, *, execution_id=None, attempt_id=None):
        with self.runtime._read() as connection:
            if attempt_id:
                attempt = self.runtime._row(connection, "attempts", attempt_id)
                execution_id = attempt["execution_id"]
            else:
                row = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal DESC LIMIT 1", (execution_id,)).fetchone()
                require(row is not None, "Local execution has no attempt")
                attempt = dict(row)
            run = self.runtime._row(connection, "executions", execution_id)
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            head = self.runtime._head(connection)
        require(run["resource"] == "cpu" and run["original_reservation_nano_usd"] == 0,
                "Local executor only consumes zero-cost CPU reservations")
        require(spec.get("local_worker") == WORKER_MODULE and spec.get("backend") == BACKEND
                and spec.get("execution_boundary") == "local_development", "Execution is not a prepared local worker request")
        require(type(spec.get("timeout_seconds")) is int and 1 <= spec["timeout_seconds"] <= MAX_TIMEOUT_SECONDS, "Invalid prepared timeout")
        metadata = self._metadata(spec["request_sha256"])
        require(metadata["visibility"] == "private_continuation", "Prepared request must remain private")
        blob = self.runtime.artifacts.read(spec["request_sha256"])
        request = _json(blob)
        _validate_request(request)
        require(request["operation"] == spec["operation"], "Prepared operation binding mismatch")
        require(re.fullmatch(r"attempt_[0-9a-f]{32}", attempt["id"]) is not None, "Invalid local attempt identity")
        workspace = self.runtime.root.resolve() / "local-workers" / attempt["id"]
        return run, attempt, spec, request, blob, workspace, head

    def _environment(self, workspace):
        result = {"PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONSAFEPATH": "1",
                  "PYTHONHASHSEED": "0", "OMP_NUM_THREADS": "2", "MKL_NUM_THREADS": "2",
                  "OPENBLAS_NUM_THREADS": "2", "TMPDIR": str(workspace / "tmp"), "LANG": "C.UTF-8"}
        if self.development:
            require(self._package.parent.name == "src", "Development worker path must be the package source directory")
            result["PYTHONPATH"] = str(workspace / "source")
        return result

    @staticmethod
    def _launch(argv, *, cwd, env, timeout, stdout, stderr):
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                                   stdin=subprocess.DEVNULL, close_fds=True, start_new_session=True)
        try:
            return process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            raise

    def run(self, execution_id: str, *, worker_id="local-tiny-worker", claim_command_id=None, expected_head=None):
        run, attempt, spec, request, blob, workspace, head = self._state(execution_id=execution_id)
        if expected_head is not None and expected_head != head:
            raise Conflict("Expected event head is stale")
        if attempt["status"] != "queued":
            return {"execution_id": run["id"], "attempt_id": attempt["id"], "status": run["status"],
                    "dispatch_authorized": False, "requires_collection": True, "head": head}
        sources = self._sources()
        require({name: _sha(data) for name, data in sources.items()} == spec.get("source_sha256"),
                "Prepared transitive worker source changed before dispatch")
        environment_pin, expected_runtime_digest = self._runtime_pin()
        require(environment_pin == spec.get("runtime_environment") and expected_runtime_digest == spec.get("expected_runtime_digest"),
                "Prepared interpreter/dependency runtime changed before dispatch")
        inputs = self._inputs(request)
        _mkdir(workspace.parent)
        _mkdir(workspace)
        _mkdir(workspace / "inputs")
        _mkdir(workspace / "tmp")
        _mkdir(workspace / "source")
        _mkdir(workspace / "source" / "research_lab")
        _mkdir(workspace / "source" / "research_lab" / "backends")
        for name, data in sources.items():
            _write_once(workspace / "source" / "research_lab" / name, data)
        for item in request["files"]:
            _write_once(workspace / "inputs" / item["path"], inputs[item["name"]])
        _write_once(workspace / "inputs" / "request.json", blob)
        require(not (workspace / "output").exists() and not (workspace / "output").is_symlink(),
                "An existing worker output prohibits dispatch; collect it explicitly")
        claim = self.runtime.claim(run["id"], worker_id, lease_seconds=spec["timeout_seconds"],
                    expected_head=head, command_id=claim_command_id or f"local:{attempt['id']}:claim")
        if not claim["dispatch_authorized"]:
            return {**claim, "requires_collection": True}
        require(claim["attempt_id"] == attempt["id"] and claim["spec_id"] == run["spec_id"],
                "Dispatch grant does not match the staged attempt and specification")
        receipt = {"executor": "local-development", "request_sha256": spec["request_sha256"]}
        self.runtime.record_outcome(attempt["id"], "running", receipt=receipt,
                                    command_id=f"local:{attempt['id']}:running")
        argv = [sys.executable, "-B", "-s", "-P", "-m", WORKER_MODULE,
                "--request", str(workspace / "inputs" / "request.json"), "--output", str(workspace / "output")]
        try:
            with (workspace / "stdout.log").open("xb") as stdout, (workspace / "stderr.log").open("xb") as stderr:
                code = self._transport(argv, cwd=workspace, env=self._environment(workspace), timeout=spec["timeout_seconds"],
                                       stdout=stdout, stderr=stderr)
                stdout.flush(); os.fsync(stdout.fileno())
                stderr.flush(); os.fsync(stderr.fileno())
            _write_once(workspace / "process.json", canonical_json({"returncode": code, "request_sha256": spec["request_sha256"]}))
        except subprocess.TimeoutExpired:
            return self._uncertain(attempt["id"], spec, "timeout")
        except Exception:
            return self._uncertain(attempt["id"], spec, "transport_failed_or_interrupted")
        try:
            return self.collect(attempt["id"])
        except (ContractError, OSError):
            return self._uncertain(attempt["id"], spec, "missing_or_invalid_completion")

    def _report(self, attempt_id, spec, status, *, manifest_sha256=None, outputs=()):
        payload = {"schema_version": 1, "kind": "local_execution_report", "backend": BACKEND,
                   "operation": spec["operation"], "attempt_id": attempt_id, "request_sha256": spec["request_sha256"],
                   "status": status, "manifest_sha256": manifest_sha256, "outputs": list(outputs),
                   "scientific_claim": None, "limitations": list(LIMITATIONS)}
        return self.runtime.register_artifact(canonical_json(payload), purpose="evidence", media_type="application/json",
                    command_id=f"local:{attempt_id}:report:{_sha(canonical_json(payload))}")["artifact"]

    def _uncertain(self, attempt_id, spec, reason):
        report = self._report(attempt_id, spec, "uncertain")
        result = self.runtime.record_outcome(attempt_id, "uncertain", receipt={"executor": "local-development",
                  "request_sha256": spec["request_sha256"], "reason": reason}, artifacts=[report],
                  command_id=f"local:{attempt_id}:uncertain:{reason}")
        return {**result, "attempt_id": attempt_id, "status": "uncertain", "report": report,
                "dispatch_authorized": False, "requires_collection": True}

    @staticmethod
    def _output_role(operation, parameters, output):
        name = output["name"]
        if operation == "evaluate":
            require(name in {"predictions", "evaluation"}, "Unknown evaluation output")
            role = "development" if parameters["evaluation_name"] == "dev" else "confirmation"
            path, media = ("predictions.npz", "application/x-npz") if name == "predictions" else ("evaluation.json", "application/json")
            return role, role, path, media
        checkpoint = re.fullmatch(r"checkpoint_(\d+)", name)
        receipt = re.fullmatch(r"load_receipt_(\d+)", name)
        if checkpoint:
            return "checkpoint", "model", f"checkpoint-{int(checkpoint[1]):06d}.pt", "application/x-pytorch"
        if receipt:
            return "load_receipt", "evidence", f"load-receipt-{int(receipt[1]):06d}.json", "application/json"
        require(name in {"binding", "training"}, "Unknown training output")
        return ("model", "model", "binding.json", "application/json") if name == "binding" else ("evidence", "evidence", "training.json", "application/json")

    def _manifest(self, workspace, spec, request, blob):
        require(set(spec.get("source_sha256", {})) == set(SOURCE_FILES), "Prepared source release is incomplete")
        for name, expected in spec["source_sha256"].items():
            require(_sha(_read_file(workspace / "source" / "research_lab" / name)) == expected,
                    "Retained source capsule differs from the prepared release")
        require(_read_file(workspace / "inputs" / "request.json", limit=MAX_MANIFEST_BYTES) == blob,
                "Retained request differs from the prepared request")
        raw = _read_file(workspace / "output" / "manifest.json", limit=MAX_MANIFEST_BYTES)
        manifest_sha256 = _sha(raw)
        require(_read_file(workspace / "output" / "manifest.sha256", limit=65) == (manifest_sha256 + "\n").encode(),
                "Terminal manifest digest mismatch")
        manifest = _json(raw)
        expected = {"schema_version", "backend", "operation", "complete", "request_sha256", "outputs",
                    "summary", "error", "worker_source_sha256", "isolation"}
        require(type(manifest) is dict and set(manifest) == expected, "Invalid terminal manifest fields")
        require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
                and type(manifest["complete"]) is bool and manifest["backend"] == BACKEND
                and manifest["operation"] == spec["operation"] and manifest["request_sha256"] == spec["request_sha256"]
                and manifest["worker_source_sha256"] == spec["worker_source_sha256"], "Terminal manifest binding mismatch")
        require(type(manifest["outputs"]) is list and len(manifest["outputs"]) <= 20, "Invalid worker output list")
        outputs, paths = {}, set()
        for item in manifest["outputs"]:
            require(type(item) is dict and set(item) == {"name", "path", "sha256", "size_bytes", "media_type", "visibility"},
                    "Invalid worker output reference")
            require(isinstance(item["name"], str) and len(item["name"]) <= 100
                    and isinstance(item["path"], str) and len(item["path"]) <= 100
                    and item["name"] not in outputs and item["path"] not in paths,
                    "Duplicate worker output role or path")
            role, visibility, path, media = self._output_role(spec["operation"], request["parameters"], item)
            require(item["path"] == path and item["visibility"] == visibility and item["media_type"] == media,
                    "Worker output role cannot override coordinator classification")
            require_digest(item["sha256"])
            require(type(item["size_bytes"]) is int and 0 <= item["size_bytes"] <= MAX_FILE_BYTES, "Invalid output byte bound")
            data = _read_file(workspace / "output" / path)
            require(_sha(data) == item["sha256"] and len(data) == item["size_bytes"], "Worker output integrity mismatch")
            outputs[item["name"]] = {"reference": item, "purpose": role, "bytes": data}
            paths.add(path)
        if manifest["complete"]:
            require(manifest["error"] is None and type(manifest["summary"]) is dict, "Completion must have a successful terminal summary")
            if spec["operation"] == "evaluate":
                require(set(outputs) == {"predictions", "evaluation"}, "Incomplete evaluation output set")
                evaluation = _json(outputs["evaluation"]["bytes"])
                require(type(evaluation) is dict and manifest["summary"].get("split") == request["parameters"]["evaluation_name"]
                        and evaluation.get("data_digest") == request["parameters"]["evaluation_identity"]
                        and evaluation.get("split") == request["parameters"]["evaluation_name"]
                        and evaluation.get("model_tensor_digest") == spec["input_model"]["tensor_digest"]
                        and manifest["summary"].get("model_tensor_digest") == spec["input_model"]["tensor_digest"]
                        and manifest["summary"].get("data_digest") == request["parameters"]["evaluation_identity"]
                        and manifest["summary"].get("dtype") == evaluation.get("dtype") == "float64",
                        "Evaluation completion binding mismatch")
            else:
                self._training_completion(manifest, outputs, request, spec)
        else:
            require(type(manifest["error"]) is dict and manifest["error"].get("type"), "Failed terminal manifest needs an error marker")
        return manifest, raw, manifest_sha256, outputs

    @staticmethod
    def _training_completion(manifest, outputs, request, spec):
        require({"binding", "training"} <= outputs.keys(), "Incomplete training output set")
        summary = manifest["summary"]
        final = summary.get("completed_updates")
        require(type(final) is int and 0 <= final <= 4096 and type(summary.get("updates_in_request")) is int
                and summary["updates_in_request"] == request["parameters"]["updates"],
                "Training update boundary is not complete")
        require(summary.get("checkpoint_name") == f"checkpoint_{final}" and f"checkpoint_{final}" in outputs,
                "Final checkpoint is missing")
        binding, training = _json(outputs["binding"]["bytes"]), _json(outputs["training"]["bytes"])
        require(type(binding) is dict and type(training) is dict
                and binding.get("backend") == BACKEND and training.get("backend") == BACKEND
                and training.get("completed_updates") == final
                and training.get("updates_in_request") == request["parameters"]["updates"]
                and binding.get("runtime_digest") == summary.get("runtime_digest"), "Training metadata binding mismatch")
        parameters, operation, source = request["parameters"], request["operation"], spec["input_model"]
        if operation == "train":
            require(binding == parameters["expected_binding"] == source["binding"], "Training changed its requested checkpoint binding")
            start, cursor_start = source["completed_updates"], source["sampler_cursor"]
        elif operation == "fork":
            require(source["completed_updates"] == 2048 and source["binding"].get("optimizer_policy") == "continue",
                    "Reset fork source is not the exact update-2048 continuation")
            require(all(parameters[key] != source["binding"].get(key) for key in ("plan_digest", "intervention_id", "parent_model_id")),
                    "Reset fork requires a new plan, intervention and parent model identity")
            expected = {**parameters["expected_binding"], "plan_digest": parameters["plan_digest"],
                        "intervention_id": parameters["intervention_id"], "parent_model_id": parameters["parent_model_id"],
                        "parent_checkpoint_sha256": source["sha256"], "parent_tensor_digest": source["tensor_digest"],
                        "optimizer_policy": "reset_for_new_intervention", "learning_rate": parameters["learning_rate"],
                        "max_updates": 8, "sampler_start_cursor": source["sampler_cursor"], "parent_completed_updates": 2048}
            require(binding == expected, "Reset fork changed its requested intervention binding")
            start, cursor_start = 0, source["sampler_cursor"]
        else:
            refs = {item["name"]: item["sha"] for item in request["files"]}
            expected = {"backend": BACKEND, "schema_version": 1, "arm": parameters["arm"],
                        "plan_digest": parameters["plan_digest"], "intervention_id": parameters["intervention_id"],
                        "parent_model_id": parameters["parent_model_id"], "training_data_digest": parameters["training_identity"],
                        "parent_checkpoint_sha256": refs["parent_checkpoint"], "parent_manifest_sha256": refs["parent_manifest"],
                        "parent_tensor_digest": source["tensor_digest"], "optimizer_policy": "continue", "learning_rate": .001,
                        "max_updates": 4096, "sampler_start_cursor": 0}
            require(all(binding.get(key) == value for key, value in expected.items()), "Initialization changed its requested plan/data/parent binding")
            start, cursor_start = 0, 0
        require(binding.get("runtime_digest") == spec["expected_runtime_digest"], "Output belongs to another numerical runtime")
        require(final == start + parameters["updates"] and type(binding.get("max_updates")) is int and final <= binding["max_updates"],
                "Completed update boundary does not match source plus requested updates")
        require(summary.get("binding_digest") == digest(binding) and summary.get("optimizer_policy") == binding.get("optimizer_policy"),
                "Terminal summary binding/policy differs from the requested model")
        require(summary.get("sampler_cursor") == training.get("sampler_cursor") == cursor_start + parameters["updates"] * 64,
                "Sampler cursor does not match requested updates")
        checkpoints = {name.removeprefix("checkpoint_") for name in outputs if name.startswith("checkpoint_")}
        receipts = {name.removeprefix("load_receipt_") for name in outputs if name.startswith("load_receipt_")}
        require(checkpoints == receipts and checkpoints, "Checkpoint/load-receipt set is incomplete")
        expected_boundaries = {final}
        if operation in {"initialize", "fork"}:
            expected_boundaries.add(0)
        if binding["optimizer_policy"] == "continue":
            expected_boundaries |= {boundary for boundary in (2048, 4096) if start < boundary <= final}
        require(checkpoints == {str(boundary) for boundary in expected_boundaries}, "Requested checkpoint boundary set is incomplete")
        for boundary in checkpoints:
            receipt = _json(outputs["load_receipt_" + boundary]["bytes"])
            require(type(receipt) is dict and type(receipt.get("schema_version")) is int and receipt["schema_version"] == 1
                    and receipt.get("verified") is True and receipt.get("backend") == BACKEND
                    and receipt.get("payload_sha256") == outputs["checkpoint_" + boundary]["reference"]["sha256"]
                    and receipt.get("runtime_digest") == binding["runtime_digest"], "Load receipt does not bind its checkpoint")
            require_digest(receipt.get("tensor_digest"))
            require_digest(receipt.get("runtime_digest"))
            if int(boundary) == final:
                require(receipt["tensor_digest"] == summary.get("model_tensor_digest"), "Final tensor identity mismatch")

    def collect(self, attempt_id: str, *, expected_head=None):
        run, attempt, spec, request, blob, workspace, head = self._state(attempt_id=attempt_id)
        if expected_head is not None and expected_head != head:
            raise Conflict("Expected event head is stale")
        require(attempt["status"] != "queued", "Unclaimed work cannot publish a completion")
        # Validate every byte and role before registering even one output.
        manifest, raw, manifest_sha256, outputs = self._manifest(workspace, spec, request, blob)
        manifest_ref = self.runtime.register_artifact(raw, purpose="private_continuation", media_type="application/json",
                         command_id=f"local:{attempt_id}:manifest:{manifest_sha256}")["artifact"]
        published = {}
        if manifest["complete"]:
            for name, item in outputs.items():
                published[name] = self.runtime.register_artifact(item["bytes"], purpose=item["purpose"],
                    media_type=item["reference"]["media_type"],
                    command_id=f"local:{attempt_id}:output:{name}:{item['reference']['sha256']}")["artifact"]
        status = "completed" if manifest["complete"] else "failed"
        # The report intentionally contains metadata, never confirmation metrics,
        # private bindings, raw worker errors or copied model contents.
        visible_metadata = [{"name": name, "sha256": ref["sha256"], "visibility": ref["visibility"]}
                            for name, ref in sorted(published.items())]
        report = self._report(attempt_id, spec, status, manifest_sha256=manifest_sha256, outputs=visible_metadata)
        receipt = {"executor": "local-development", "request_sha256": spec["request_sha256"],
                   "manifest_sha256": manifest_sha256, "pipeline_status": status}
        outcome = self.runtime.record_outcome(attempt_id, status, receipt=receipt,
                      artifacts=[manifest_ref, report, *published.values()], actual_cost_nano_usd=0,
                      command_id=f"local:{attempt_id}:outcome:{manifest_sha256}")
        if not outcome["anomaly"]:
            settled = self.runtime.settle(run["id"], 0, command_id=f"local:{attempt_id}:settle:{manifest_sha256}")
            outcome["head"] = settled["head"]
        return {**outcome, "attempt_id": attempt_id, "status": status, "manifest_sha256": manifest_sha256,
                "artifacts": published, "report": report, "dispatch_authorized": False,
                "requires_collection": False}
