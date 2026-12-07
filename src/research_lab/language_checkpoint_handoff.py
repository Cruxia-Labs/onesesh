"""Worker-local bridge from completed lifecycle results to backend references.

Not a remote entrypoint: caller owns claim admission, mounted-volume identity,
runtime qualification, resource enforcement and durable commit/readback.
"""
import hashlib
import json
from pathlib import Path

from .backend_checkpoint_bytes import _directory
from .backend_checkpoint_publish import _read_manifest, _unique, publish_joint_checkpoint
from .contracts import canonical_json, digest, require, require_digest
from .large_model_reference import validate_reference


def _join_manifest(manifest, item, result, step):
    fields = {"format", "bindings", "config", "step", "cursor", "generation", "structure",
              "ownership", "modes", "tensor_sha256", "payload_file", "torch_version",
              "payload_sha256", "payload_bytes"}
    require(type(manifest) is dict and set(manifest) == fields and
            manifest["format"] == "joint-full-checkpoint/2" and manifest["payload_file"] == "payload.pt",
            "Invalid joint checkpoint schema")
    require(type(manifest["step"]) is int and manifest["step"] == step and
            type(manifest["generation"]) is int and manifest["generation"] == step,
            "Checkpoint boundary differs")
    cursor = dict(global_update=step, global_batches_completed=step, within_episode=0)
    require(canonical_json(manifest["cursor"]) == canonical_json(cursor) == canonical_json(item["cursor"]),
            "Checkpoint cursor differs")
    expected = dict(result["bindings"], selected_model_sha256=item["tensor_sha256"])
    require_digest(item["tensor_sha256"])
    require(canonical_json(manifest["bindings"]) == canonical_json(expected) and
            manifest["tensor_sha256"] == item["tensor_sha256"], "Checkpoint parent/tensor binding differs")
    config = manifest["config"]
    require(type(config) is dict and config.get("schema") == "foundation-episode-boundary-checkpoint-v2"
            and config.get("arm") == result["arm"] and config.get("state_reconstruction_required_on_training_resume") is True
            and config.get("gradient_boundary") == "complete_episode" and
            canonical_json(config.get("training")) == canonical_json(result["config"]),
            "Checkpoint training configuration differs")
    sources = result["config"]["sources"]
    require(config.get("shared_checkpoint_sha256") == sources["full_checkpoint_v2.py"] and
            config.get("episode_checkpoint_sha256") == sources["episode_checkpoint.py"],
            "Checkpoint implementation differs")


def publish_lifecycle_checkpoints(result, output_root, publication_root, *, expected_result_sha256,
                                  volume, execution_id, attempt_id, max_total_bytes, publication_fd=None):
    """Publish this-run checkpoints only, with one aggregate storage envelope.

    Completed result is pinned by its canonical JSON hash from the trusted local
    numerical child. Resumed inherited checkpoints remain explicitly listed but
    are not copied or relabeled as produced by the current attempt.
    Partial publication never retries or returns a completed handoff receipt.
    """
    require_digest(expected_result_sha256)
    raw = canonical_json(result)
    require(len(raw) <= 1024**2 and hashlib.sha256(raw).hexdigest() == expected_result_sha256,
            "Lifecycle result pin or size mismatch")
    result = json.loads(raw)
    require(result.get("status") == "completed-local-engineering" and
            result.get("final_trainer_step") == 3 and type(result.get("final_trainer_step")) is int,
            "Completed lifecycle required")
    require(type(max_total_bytes) is int and max_total_bytes > 0, "Explicit storage envelope required")
    root = Path(output_root)
    require(root.is_absolute() and ".." not in root.parts, "Absolute lifecycle root required")
    checkpoints = result["checkpoints"]
    require(set(checkpoints) == {"boundary2", "final3"}, "Complete checkpoint inventory required")
    context = dict(volume=volume, execution_id=execution_id, attempt_id=attempt_id,
        runtime_sha256=digest(result["config"]["runtime"]), plan_sha256=digest(result["config"]),
        parent_sha256=result["bindings"]["initial_model_sha256"], data_sha256=result["config"]["workload_sha256"])
    prepared, inherited, total = [], [], 0
    for label, step in (("boundary2", 2), ("final3", 3)):
        item = checkpoints[label]
        if label == "boundary2" and item["origin"] == "explicit-resume":
            require(result["initial_trainer_step"] == 2, "Invalid inherited boundary")
            inherited.append({"label": label, "manifest_sha256": item["manifest_sha256"]})
            continue
        require(item["origin"] == "this-run" and type(item["step"]) is int and item["step"] == step
                and Path(item["path"]) == root / f"checkpoint-{step}", "Checkpoint escaped lifecycle root")
        with _directory(item["path"]) as fd:
            manifest_raw = _read_manifest(fd, item["manifest_sha256"])
        manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
        _join_manifest(manifest, item, result, step)
        require(manifest["payload_sha256"] == item["payload_sha256"] and
                type(manifest["payload_bytes"]) is int and manifest["payload_bytes"] == item["payload_bytes"]
                and type(manifest["step"]) is int and manifest["step"] == step,
                "Checkpoint descriptor mismatch")
        value = dict(context, schema="backend-checkpoint-joint/1", backend="modal-volume",
            completed_updates=step, objects=[
                dict(role="manifest", sha256=item["manifest_sha256"], size_bytes=len(manifest_raw)),
                dict(role="payload", sha256=item["payload_sha256"], size_bytes=item["payload_bytes"])])
        ref = validate_reference(value, expected_context=context, max_total_bytes=max_total_bytes)
        total += sum(o.size_bytes for o in ref.objects)
        require(total <= max_total_bytes, "Aggregate checkpoint storage exceeds envelope")
        prepared.append((label, item))
    published = {}
    for label, item in prepared:
        published[label] = publish_joint_checkpoint(item["path"], publication_root,
            expected_manifest_sha256=item["manifest_sha256"], expected_context=context,
            max_total_bytes=max_total_bytes, publication_fd=publication_fd)
    return {"schema": "language-checkpoint-handoff/1", "lifecycle_result_sha256": expected_result_sha256,
            "context": context, "published": published, "inherited": inherited,
            "total_checkpoint_bytes": total, "remote_commit_verified": False,
            "coordinator_accepted": False, "capability_confirmed": False}
