"""Serialized, fixed-operation worker for trusted tiny instruments.

Input path checks are misuse guards, not OS isolation. A real isolated worker
must mount only coordinator-scoped files and receive a sanitized environment.
This module does not load credentials, databases, providers, user code or shells.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tempfile
import zipfile

import numpy as np
import torch

from research_lab.contracts import ContractError, canonical_json, digest, require, require_digest
from . import tiny_revision as tiny
from .tiny_data import decode_split

SCHEMA_VERSION = 1
MAX_REQUEST_BYTES = 1024 * 1024
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
OPERATIONS = {"initialize", "train", "evaluate", "fork"}
FILE_ROLES = {"training_data", "evaluation_data", "parent_manifest", "parent_checkpoint", "checkpoint"}


def _sha(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result


def _json(blob: bytes):
    def reject_constant(_):
        raise ContractError("JSON numbers must be finite")
    return json.loads(blob, object_pairs_hook=_object, parse_constant=reject_constant)


def _fields(value, expected, label):
    require(isinstance(value, dict) and set(value) == set(expected), f"Invalid {label} fields")


def _absolute_no_symlinks(path: Path, *, missing_leaf=False):
    require(path.is_absolute() and ".." not in path.parts, "Worker paths must be absolute without traversal")
    current = Path(path.anchor)
    for i, component in enumerate(path.parts[1:]):
        current /= component
        if missing_leaf and i == len(path.parts) - 2:
            require(not current.exists() and not current.is_symlink(), "Output must be a new directory")
            return
        info = current.lstat()
        require(not stat.S_ISLNK(info.st_mode), "Symlinks are not permitted")


def _relative_parts(path: str) -> tuple[str, ...]:
    require(isinstance(path, str) and bool(path) and "\\" not in path and "\x00" not in path,
            "Invalid input path")
    parsed = PurePosixPath(path)
    require(not parsed.is_absolute() and all(part not in {"", ".", ".."} for part in path.split("/")),
            "Input paths must be relative without traversal")
    return parsed.parts


def _read_scoped(workspace: Path, relative: str, *, limit=MAX_INPUT_BYTES) -> bytes:
    """Read through directory handles with NOFOLLOW on every component."""
    parts = _relative_parts(relative)
    descriptor = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        source = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(source, "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode), "Worker input must be a regular file")
            require(info.st_size <= limit, "Worker input exceeds byte limit")
            blob = stream.read(limit + 1)
            require(len(blob) <= limit, "Worker input exceeds byte limit")
            return blob
    finally:
        os.close(descriptor)


def _check_archive(blob: bytes):
    require(zipfile.is_zipfile(io.BytesIO(blob)), "Expected a bounded ZIP-based data/checkpoint artifact")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        entries = archive.infolist()
        require(len(entries) <= 256 and sum(entry.file_size for entry in entries) <= MAX_ARCHIVE_BYTES,
                "Artifact expanded size exceeds worker bound")


def _validate_envelope(request):
    _fields(request, {"schema_version", "backend", "operation", "files", "parameters"}, "request")
    require(type(request["schema_version"]) is int and request["schema_version"] == SCHEMA_VERSION,
            "Unsupported worker request schema")
    require(request["backend"] == tiny.BACKEND, "Unsupported worker backend")
    require(request["operation"] in OPERATIONS, "Unknown worker operation")
    require(isinstance(request["files"], list) and 1 <= len(request["files"]) <= 4, "Invalid input file list")
    refs, paths = {}, set()
    for reference in request["files"]:
        _fields(reference, {"name", "path", "sha"}, "file reference")
        name = reference["name"]
        require(isinstance(name, str) and name in FILE_ROLES and name not in refs, "Unknown or repeated input role")
        _relative_parts(reference["path"])
        require(reference["path"] not in paths, "Input paths must be distinct")
        require_digest(reference["sha"])
        refs[name] = reference
        paths.add(reference["path"])
    operation, parameters = request["operation"], request["parameters"]
    require(isinstance(parameters, dict), "Parameters must be an object")
    training_fields = {"training_identity", "expected_binding"}
    initialization_fields = {"training_identity", "arm", "plan_digest", "intervention_id", "parent_model_id", "updates"}
    if operation == "initialize":
        require(set(refs) == {"training_data", "parent_manifest", "parent_checkpoint"},
                "Initialization requires only parent and training inputs")
        _fields(parameters, initialization_fields, "initialization parameters")
        require(parameters["arm"] in {"dense", "residual"}, "Unknown arm")
    elif operation in {"train", "fork"}:
        require(set(refs) == {"training_data", "checkpoint"}, "Training/fork refuses evaluation or other inputs")
        fields = training_fields | {"updates"}
        if operation == "fork":
            fields |= {"plan_digest", "intervention_id", "parent_model_id", "learning_rate"}
        _fields(parameters, fields, f"{operation} parameters")
        require(isinstance(parameters["expected_binding"], dict), "Expected checkpoint binding required")
    else:
        fields = {"evaluation_name", "evaluation_identity"}
        require(parameters.get("evaluation_name") in {"dev", "confirmation_short", "composition"},
                "Unknown evaluation split")
        if set(refs) == {"evaluation_data", "checkpoint", "training_data"}:
            fields |= training_fields
            require(isinstance(parameters.get("expected_binding"), dict), "Expected checkpoint binding required")
        else:
            require(set(refs) == {"evaluation_data", "parent_manifest", "parent_checkpoint"},
                    "Evaluation requires a scoped model and evaluation data")
        _fields(parameters, fields, "evaluation parameters")
    for name in ("training_identity", "evaluation_identity", "plan_digest"):
        if name in parameters:
            require_digest(parameters[name])
    for name in ("intervention_id", "parent_model_id"):
        if name in parameters:
            require(isinstance(parameters[name], str) and bool(parameters[name]), "Model/intervention identity required")
    if "updates" in parameters:
        bound = 8 if operation == "fork" else tiny.MAX_UPDATES
        require(type(parameters["updates"]) is int and 0 <= parameters["updates"] <= bound,
                "Invalid bounded update count")
        if operation == "train":
            require(parameters["updates"] > 0, "Continuation requires positive updates")
    if operation == "fork":
        require(type(parameters["learning_rate"]) in {float, int} and parameters["learning_rate"] in {.001, .0005},
                "Unknown reset learning rate")
    return refs


def _load_inputs(workspace, refs):
    inputs = {}
    for name, ref in refs.items():
        blob = _read_scoped(workspace, ref["path"])
        require(_sha(blob) == ref["sha"], "Input artifact hash mismatch")
        if name != "parent_manifest":
            _check_archive(blob)
        inputs[name] = blob
    return inputs


def _parent(inputs):
    """Use the already-hashed immutable copies, avoiding path reopens."""
    manifest_blob, checkpoint_blob = inputs["parent_manifest"], inputs["parent_checkpoint"]
    require(_sha(manifest_blob) == tiny.PARENT_MANIFEST_SHA, "Parent manifest hash mismatch")
    require(_sha(checkpoint_blob) == tiny.PARENT_CHECKPOINT_SHA, "Parent checkpoint hash mismatch")
    manifest = _json(manifest_blob)
    records = [item for item in manifest["models"] if item["seed"] == tiny.PARENT_SEED]
    require(len(records) == 1 and records[0]["checkpoint"] == f"seed-{tiny.PARENT_SEED}-checkpoint.pt"
            and records[0]["checkpoint_sha256"] == tiny.PARENT_CHECKPOINT_SHA, "Parent manifest checkpoint mismatch")
    stored = torch.load(io.BytesIO(checkpoint_blob), weights_only=True, map_location="cpu")
    require(stored["seed"] == tiny.PARENT_SEED and stored["updates_completed"] == 2000, "Incomplete parent")
    state = {key: value.detach().clone() for key, value in stored["state_dict"].items()}
    require(all(value.dtype == torch.float32 and torch.isfinite(value).all() for value in state.values()),
            "Invalid parent tensors")
    return tiny.ParentTensors(state, tiny.PARENT_CHECKPOINT_SHA, tiny.PARENT_MANIFEST_SHA, tiny.tensor_identity(state))


class _Output:
    def __init__(self, path: Path):
        self.path, self.records = path, []
        _absolute_no_symlinks(path, missing_leaf=True)
        path.mkdir(mode=0o700)
        parent_descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent_descriptor)
        finally:
            os.close(parent_descriptor)

    def write(self, name, path, blob, media_type, visibility):
        require(len(_relative_parts(path)) == 1, "Worker outputs must be leaf files")
        descriptor, temporary = tempfile.mkstemp(prefix=".pending-", dir=self.path)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(blob)
                stream.flush()
                os.fsync(stream.fileno())
            # Hard-link publication is atomic and fails if the target exists.
            os.link(temporary, self.path / path, follow_symlinks=False)
        finally:
            os.unlink(temporary)
        record = {"name": name, "path": path, "sha256": _sha(blob), "size_bytes": len(blob),
                  "media_type": media_type, "visibility": visibility}
        self.records.append(record)
        return record

    def sync(self):
        descriptor = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _checkpoint(output: _Output, session):
    boundary = session.completed_updates
    blob = tiny.save(session)
    # Verify actual serialized bytes before publishing a load receipt.
    restored = tiny.restore(blob, expected_sha256=_sha(blob), expected_binding=session.binding,
                            training_split=session.training_split)
    name = f"checkpoint_{boundary}"
    reference = output.write(name, f"checkpoint-{boundary:06d}.pt", blob, "application/x-pytorch", "model")
    receipt = {"schema_version": 1, "verified": True, "backend": tiny.BACKEND,
               "tensor_digest": tiny.tensor_identity(restored.model.state_dict()),
               "runtime_digest": restored.binding["runtime_digest"], "payload_sha256": reference["sha256"]}
    output.write(f"load_receipt_{boundary}", f"load-receipt-{boundary:06d}.json", canonical_json(receipt),
                 "application/json", "evidence")
    output.sync()
    return name


def _run(request, refs, inputs, output: _Output):
    operation, parameters = request["operation"], request["parameters"]
    torch.set_num_threads(tiny.THREADS)
    training = None
    if "training_data" in inputs:
        training = decode_split(inputs["training_data"], name="train", expected_identity=parameters["training_identity"])
    if "checkpoint" in inputs:
        source = tiny.restore(inputs["checkpoint"], expected_sha256=refs["checkpoint"]["sha"],
                              expected_binding=parameters["expected_binding"], training_split=training)
    else:
        source = _parent(inputs)
    if operation == "evaluate":
        split = decode_split(inputs["evaluation_data"], name=parameters["evaluation_name"],
                             expected_identity=parameters["evaluation_identity"])
        result = tiny.evaluate(source, split)
        predictions = result.pop("raw_predictions")
        visibility = "development" if split.name == "dev" else "confirmation"
        stream = io.BytesIO(); np.savez_compressed(stream, raw_predictions=predictions)
        output.write("predictions", "predictions.npz", stream.getvalue(), "application/x-npz", visibility)
        output.write("evaluation", "evaluation.json", canonical_json(result), "application/json", visibility)
        return {"model_tensor_digest": result["model_tensor_digest"], "data_digest": result["data_digest"],
                "split": split.name, "dtype": result["dtype"], "metrics": result["metrics"]}
    if operation == "initialize":
        session = tiny.initialize(source, training, arm=parameters["arm"], plan_digest=parameters["plan_digest"],
                                  intervention_id=parameters["intervention_id"], parent_model_id=parameters["parent_model_id"])
    elif operation == "fork":
        session = tiny.fork_reset_optimizer(source, checkpoint_sha256=refs["checkpoint"]["sha"],
                                            plan_digest=parameters["plan_digest"], intervention_id=parameters["intervention_id"],
                                            parent_model_id=parameters["parent_model_id"], learning_rate=parameters["learning_rate"])
    else:
        session = source
    remaining = parameters["updates"]
    require(remaining <= session.binding["max_updates"] - session.completed_updates, "Requested updates exceed remaining bound")
    # Initial checkpoint bytes are durable before the first optimizer effect.
    checkpoint_name = _checkpoint(output, session) if operation in {"initialize", "fork"} else None
    start = session.completed_updates
    all_losses = []
    while remaining:
        boundary = (next(n for n in tiny.CHECKPOINT_BOUNDARIES if n > session.completed_updates)
                    if session.binding["optimizer_policy"] == "continue" else session.binding["max_updates"])
        count = min(remaining, boundary - session.completed_updates)
        report = tiny.train_slice(session, count)
        all_losses.extend(report["losses"])
        remaining -= count
        checkpoint_name = _checkpoint(output, session)
    output.write("binding", "binding.json", canonical_json(session.binding), "application/json", "model")
    training_report = {"backend": tiny.BACKEND, "completed_updates": session.completed_updates,
                       "updates_in_request": session.completed_updates - start, "sampler_cursor": session.sampler_cursor,
                       "batch_chain_digest": session.batch_chain_digest, "losses": all_losses}
    output.write("training", "training.json", canonical_json(training_report), "application/json", "evidence")
    return {"completed_updates": session.completed_updates, "updates_in_request": session.completed_updates - start,
            "sampler_cursor": session.sampler_cursor, "checkpoint_name": checkpoint_name,
            "model_tensor_digest": tiny.tensor_identity(session.model.state_dict()),
            "binding_digest": session.binding_digest, "runtime_digest": session.binding["runtime_digest"],
            "optimizer_policy": session.binding["optimizer_policy"]}


def run_request(request_path: str | Path, output_path: str | Path) -> dict:
    """Run one explicit envelope, publishing an exclusive result directory.

    Input/schema errors raise before creating output. Execution failures produce
    complete:false; their artifacts are diagnostics and must not be adopted.
    """
    request_path, output_path = Path(request_path), Path(output_path)
    _absolute_no_symlinks(request_path)
    workspace = request_path.parent
    require(output_path != workspace and workspace not in output_path.parents,
            "Output must be outside the scoped input directory")
    raw = _read_scoped(workspace, request_path.name, limit=MAX_REQUEST_BYTES)
    request = _json(raw)
    refs = _validate_envelope(request)
    inputs = _load_inputs(workspace, refs)
    output = _Output(output_path)
    complete, summary, error = False, {}, None
    try:
        summary = _run(request, refs, inputs, output)
        complete = True
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc) if isinstance(exc, ContractError) else "Worker execution failed"}
    manifest = {"schema_version": SCHEMA_VERSION, "backend": tiny.BACKEND, "operation": request["operation"],
                "complete": complete, "request_sha256": _sha(raw), "outputs": list(output.records),
                "summary": summary, "error": error,
                "worker_source_sha256": _sha(Path(__file__).read_bytes()),
                "isolation": "Python path checks only; OS isolation and credential stripping are coordinator responsibilities."}
    manifest_bytes = canonical_json(manifest)
    manifest_hash = _sha(manifest_bytes)
    output.write("manifest", "manifest.json", manifest_bytes, "application/json", "evidence")
    output.write("manifest_hash", "manifest.sha256", (manifest_hash + "\n").encode(), "text/plain", "evidence")
    output.sync()
    return {"schema_version": SCHEMA_VERSION, "complete": complete, "manifest_sha256": manifest_hash,
            "manifest_path": str(output.path / "manifest.json")}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Execute one coordinator-scoped tiny worker request")
    parser.add_argument("--request", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        result = run_request(args.request, args.output)
    except Exception as exc:
        result = {"schema_version": SCHEMA_VERSION, "complete": False, "error_type": type(exc).__name__}
    print(canonical_json(result).decode())
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
