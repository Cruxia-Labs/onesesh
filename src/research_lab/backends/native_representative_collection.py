"""Collect one already-run saved-Qwen attempt in an independent, private store.

The caller supplies the ticket and selection, the authenticated worker receipt's
digest, the independently restored recipe identity and (for development) the
qualified tokenizer. Collection reads original bytes; it does not load weights.

A later recipient can retrieve the full original, including an explicitly aborted
readout, with only the private destination and the independent collector's return.
Run `python -m research_lab.backends.native_representative_collection --help`
for the read-only command. Its stdout contains the exact verified report bytes.
"""
import hashlib
import json
import os
import stat
from pathlib import Path

from ..artifacts import ArtifactStore
from ..contracts import canonical_json, digest, require, require_digest
from .native_representative import _SOURCE_PINS, assess_predictions
from .native_representative_resources import STAGES
from .native_representative_update import _verify_training
from .native_representative_worker import _historical_sha, attempt_binding, prepare


def _private_store(store):
    require(isinstance(store, ArtifactStore) and store.root.is_absolute()
            and store.root.resolve(strict=True) == store.root, "Expected a fixed private result store")
    info = store.root.stat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.geteuid(), "Expected an owner-private result directory")


def _read_object(store, pin, maximum, expected_size=None):
    fd = os.open(store.path_for(pin), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum
                and (expected_size is None or info.st_size == expected_size),
                "Result object differs in size or file type")
        data = stream.read(info.st_size + 1)
    require(len(data) == info.st_size and hashlib.sha256(data).hexdigest() == pin,
            "Result object differs from its retained digest")
    return data


def _original(store, ref, maximum):
    require(type(ref) is dict and set(ref) == {"sha256", "size_bytes"}
            and type(ref["size_bytes"]) is int and 0 < ref["size_bytes"] <= maximum,
            "Original report exceeds its selected read allowance")
    return _read_object(store, ref["sha256"], maximum, ref["size_bytes"])


def _memory_sample(row, *, device, stage, operation, arm):
    def count(value):
        return type(value) is int and value >= 0

    require(set(row["host"]) == {"before", "after"}, "Host memory sample is incomplete")
    for host in row["host"].values():
        require(type(host) is dict and set(host) == {"resident_bytes", "process_lifetime_peak_rss_bytes"}
                and all(v is None or count(v) for v in host.values()), "Invalid host memory counters")
    cuda = row["cuda"]
    if device != "cuda:0" or stage == "verify_parent":
        require(cuda is None, "Unexpected GPU memory attribution")
        return
    owner = {"checkpoint_restore": "historical_checkpoint_reload", "evaluate": "historical_evaluator"}.get(stage, "outer_stage")
    if stage == "update" and operation == "update" and arm == "complete_evidence":
        owner = "historical_training_segments"
    require(isinstance(cuda, dict) and cuda["peak_owner"] == owner, "Missing GPU counters or wrong peak owner")
    for sample in (cuda["before"], cuda["after"]):
        require(set(sample) == {"allocated_bytes", "reserved_bytes"} and all(count(v) for v in sample.values())
                and sample["reserved_bytes"] >= sample["allocated_bytes"], "Invalid GPU allocator sample")
    for size in ("allocated_bytes", "reserved_bytes"):
        peak = cuda["peak_" + size]
        if owner == "outer_stage":
            require(count(peak) and peak >= max(cuda["before"][size], cuda["after"][size]),
                    "Invalid stage-owned GPU peak")
        else:
            require(peak is None, "GPU peak attributed to two counter owners")


def _check_cuda_device(report):
    if report["schema"] == "native-representative-resources/1":
        require("cuda_device" not in report, "Legacy resource report cannot attest CUDA device properties")
        return
    require(report["schema"] == "native-representative-resources/2" and "cuda_device" in report,
            "Unknown or incomplete representative resource report")
    device = report["cuda_device"]
    if report["device"] != "cuda:0":
        require(device is None, "CUDA device properties on a non-CUDA worker")
        return
    if device == {"status": "unavailable"}:
        return
    require(isinstance(device, dict)
            and set(device) == {"status", "model_name", "total_memory_bytes", "compute_capability"}
            and device["status"] == "observed" and isinstance(device["model_name"], str)
            and device["model_name"].strip() and device["model_name"].isprintable()
            and type(device["total_memory_bytes"]) is int and device["total_memory_bytes"] > 0,
            "Invalid observed CUDA device")
    capability = device["compute_capability"]
    require(isinstance(capability, list) and len(capability) == 2
            and all(type(v) is int for v in capability) and capability[0] > 0 and capability[1] >= 0,
            "Invalid CUDA compute capability")


def _check_resources(before, after, operation, arm):
    """Only publication and the end of the measured interval may change between samples."""
    for report in (before, after):
        require(report["device"] in ("cpu", "cuda:0", "mps", "mps:0")
                and report["clock"] == "monotonic_perf_counter_ns" and set(report["stages"]) == set(STAGES)
                and type(report["observed_phase_span_ns"]) is int and report["observed_phase_span_ns"] >= 0,
                "Missing representative measurements")
        _check_cuda_device(report)
    require({k: v for k, v in before.items() if k not in ("stages", "observed_phase_span_ns")}
            == {k: v for k, v in after.items() if k not in ("stages", "observed_phase_span_ns")}
            and before["observed_phase_span_ns"] <= after["observed_phase_span_ns"]
            and before["stages"]["publish"] is None,
            "Publication changed the measurement conditions")
    expected = {"load_and_transfer", "checkpoint_restore", "publish"}
    expected.update(("update", "verify_parent") if operation == "update" else ("evaluate",))
    for stage, row in after["stages"].items():
        if stage != "publish":
            require(canonical_json(row) == canonical_json(before["stages"][stage]),
                    "Worker receipt changed an earlier measurement")
        if stage in expected:
            require(isinstance(row, dict) and row["status"] == "completed"
                    and type(row["operation_wall_ns"]) is int and type(row["stage_wall_ns"]) is int
                    and 0 <= row["operation_wall_ns"] <= row["stage_wall_ns"] <= after["observed_phase_span_ns"],
                    "Missing completed stage or invalid measured time")
            _memory_sample(row, device=after["device"], stage=stage, operation=operation, arm=arm)
        else:
            require(row is None, "Unexpected stage in representative measurement")


def _development(report, inputs, recipe, tokenizer):
    require(tokenizer is not None and report["optimizer_unchanged"] is True and report["sources"] == _SOURCE_PINS
            and report["checkpoint_sha256"] == inputs.model.sha256, "Development checker or parent differs")
    result = report["predictions"]
    checked = assess_predictions(result, row=inputs.row, model=inputs.model,
                                 registry_identity=inputs.comparison["registry_identity"],
                                 recipe_identity=recipe, tokenizer=tokenizer)
    text = [tokenizer.decode(p["readout"]["generated_ids"], skip_special_tokens=False,
                             clean_up_tokenization_spaces=False)
            for p in result["predictions"] if "readout" in p]
    require(report["raw_generated_text"] == text and report["completed"] is checked["completed"],
            "Full generated text or completion differs from retained output tokens")
    return checked


def _update(report, inputs, binding, recipe):
    row, model = inputs.training_row, inputs.model
    before, after = model.producer_identity, report["producer_after"]
    require(type(after) is str and after.startswith("native-trained-producer-v1:"), "Invalid trained producer")
    require_digest(after.split(":", 1)[1])
    scope = dict(execution_id=binding["execution_id"], arm=model.arm, parent_checkpoint_sha256=model.sha256,
                 producer_before=before, history_id=row["history"]["history_id"],
                 history_identity=row["receipt"]["result"]["history_identity"], parent_completed_updates=24,
                 branch_update=1)
    scope["branch_identity"] = _historical_sha(dict(scope, scope="fresh-representative-resource-update-v1",
                                                   selection_sha256=binding["selection_sha256"],
                                                   comparison_identity=model.comparison_identity))
    for key, value in scope.items():
        require(canonical_json(report[key]) == canonical_json(value), "Training branch differs from ticket")
    require(report["completed"] is True and report["status"] == "completed"
            and report["saved_parent_verified_sha256"] == model.sha256 and report["recipe_identity"] == recipe
            and report["update_spec_sha256"] == binding["specification_sha256"]
            and report["registry_identity"] == inputs.comparison["registry_identity"]
            and report["training_implementation_identity"] == inputs.comparison["training_implementation_identity"]
            and report["branch_completed_updates"] == 1 and type(report["branch_completed_updates"]) is int
            and report["optimizer_step_before"] == 24 and report["optimizer_step_after"] == 25
            and report["child_checkpoint_published"] is False and report["capability_evidence"] is False
            and type(report["automatic_retries"]) is int and report["automatic_retries"] == 0,
            "Training scope, parent preservation, or measured update differs")
    for key in ("optimizer_identity_before", "optimizer_identity_after"):
        require_digest(report[key])
    require(report["optimizer_identity_before"] != report["optimizer_identity_after"],
            "Expected a measured optimizer change")
    progress = report["progress"]
    require(isinstance(progress, list) and len(progress) >= 2
            and progress[0] == dict(scope, event="representative_update_started")
            and progress[-1] == dict(scope, event="representative_update_completed", producer_after=after,
                                     branch_completed_updates=1, scope="verified_in_memory_numerical_update",
                                     child_checkpoint_published=False)
            and all(all(event.get(k) == v for k, v in scope.items()) for event in progress),
            "Training progress belongs to a different execution or is incomplete")
    _verify_training(report["training"], row=row, registry_identity=inputs.comparison["registry_identity"],
                     tokenizer_id=model.base_identity, condition="complete_evidence" if model.arm == "complete_evidence"
                     else "native", before=before, after=after, progress=progress[1:-1])
    return dict(optimizer_steps=1, parent_checkpoint_sha256=model.sha256,
                producer_before=before, producer_after=after, child_checkpoint_published=False)


def collect_attempt(selection, packet, *, arm, operation, execution_id, attempt_id, expected_selection_sha256,
                    expected_specification_sha256, expected_recipe_sha256, expected_receipt_sha256,
                    worker_receipt, worker_store, destination, max_output_bytes, tokenizer=None):
    """Verify and retain an original and its receipt. Re-opening them has no dispatch effect."""
    inputs = prepare(selection, packet, expected_selection_sha256=expected_selection_sha256, arm=arm)
    binding = attempt_binding(inputs, operation=operation, execution_id=execution_id, attempt_id=attempt_id)
    require(binding["specification_sha256"] == expected_specification_sha256, "Admitted specification differs")
    require_digest(expected_recipe_sha256)
    expected_fields = {"schema", "attempt_binding", "original", "completed", "resources", "resources_sha256", "backend"}
    require(type(worker_receipt) is dict and set(worker_receipt) == expected_fields
            and worker_receipt["schema"] == "alpha-native-representative-attempt-result/1"
            and worker_receipt["backend"] == "private_worker_artifact_store"
            and worker_receipt["attempt_binding"] == binding and type(worker_receipt["completed"]) is bool
            and digest(worker_receipt) == expected_receipt_sha256
            and digest(worker_receipt["resources"]) == worker_receipt["resources_sha256"],
            "Worker receipt differs from the retained observation or the admitted attempt")
    require(type(max_output_bytes) is int and 0 < max_output_bytes <= min(256 * 1024**2,
            inputs.comparison["retention"]["other_artifact_max_bytes"]), "Invalid collection byte limit")
    _private_store(worker_store)
    _private_store(destination)
    require(not os.path.samefile(worker_store.root, destination.root)
            and not worker_store.root.is_relative_to(destination.root)
            and not destination.root.is_relative_to(worker_store.root), "Collection needs independent storage")
    raw = _original(worker_store, worker_receipt["original"], max_output_bytes)
    report = json.loads(raw)
    require(canonical_json(report) == raw and report["schema"] == f"alpha-native-representative-{operation}/2"
            and report["attempt_binding"] == binding and report["arm"] == arm
            and report["selection_sha256"] == expected_selection_sha256 and report["packet_sha256"] == inputs.packet_sha256
            and report["model_binding_sha256"] == inputs.model.binding_sha256
            and report["comparison_identity"] == inputs.model.comparison_identity
            and report["completed"] is worker_receipt["completed"], "Original report belongs to different work")
    restored = report["restore"]
    device = worker_receipt["resources"]["device"]
    require(restored["schema"] == "mission-checkpoint-reload-v1" and restored["checkpoint_sha256"] == inputs.model.sha256
            and restored["completed_updates"] == 24 and restored["producer_identity"] == inputs.model.producer_identity
            and restored["optimizer_equal"] is True and restored["same_process"] is True
            and restored["fresh_process_restart_verified"] is False
            and restored["resources"]["schema"] == "mission-phase-resources-v1"
            and restored["resources"]["device"] == device, "Original report lacks its selected parent restore")
    for name in ("host_before_mount", "host_after_mount", "host_final"):
        audit = report[name]
        require(audit["schema"] == "resource-loaded-host-audit-v1" and audit["actual_device"] == device
                and audit["floating_dtype"] == "torch.float32" and audit["parameter_tensors"] > 0
                and audit["meta_tensors"] == audit["acceleration_hooks"] == 0, "Model placement differs from the measurements")
    require(report["verified_scientific_sources"] == dict(files=len(inputs.science_sources),
            files_identity=_historical_sha(inputs.science_sources)), "Worker scientific sources differ")
    _check_resources(report["resources"], worker_receipt["resources"], operation, arm)
    checked = (_development(report, inputs, expected_recipe_sha256, tokenizer) if operation == "development"
               else _update(report, inputs, binding, expected_recipe_sha256))
    record = dict(schema="alpha-native-representative-collection/1", attempt_binding=binding,
                  original=worker_receipt["original"], worker_receipt_sha256=expected_receipt_sha256,
                  completed=worker_receipt["completed"], resources=worker_receipt["resources"],
                  recipe_sha256=expected_recipe_sha256, checked=checked)
    # Immutable objects may outlive an interrupted call. Publish their joined reference last.
    require(destination.put(raw) == record["original"]["sha256"], "Stored original report differs")
    require(destination.put(canonical_json(worker_receipt)) == expected_receipt_sha256, "Stored receipt differs")
    return dict(record, collection_sha256=destination.put(canonical_json(record)))


def reopen_collected_evidence(destination, *, collection_sha256, execution_id, attempt_id, max_output_bytes):
    """Return the verified collection record together with its exact original report."""
    _private_store(destination)
    require(type(max_output_bytes) is int and 0 < max_output_bytes <= 256 * 1024**2, "Invalid result byte limit")
    collection = json.loads(_read_object(destination, collection_sha256, 512 * 1024))
    require(type(collection) is dict and collection.get("schema") == "alpha-native-representative-collection/1"
            and type(collection.get("checked")) is dict,
            "Expected a retained representative collection")
    binding = collection["attempt_binding"]
    require(binding["schema"] == "alpha-native-representative-attempt/1"
            and (binding["execution_id"], binding["attempt_id"]) == (execution_id, attempt_id),
            "Collection belongs to a different execution or attempt")
    receipt = json.loads(_read_object(destination, collection["worker_receipt_sha256"], 256 * 1024))
    require(type(receipt) is dict and receipt.get("schema") == "alpha-native-representative-attempt-result/1"
            and receipt["backend"] == "private_worker_artifact_store"
            and receipt["attempt_binding"] == binding and receipt["original"] == collection["original"]
            and type(collection["completed"]) is bool and receipt["completed"] is collection["completed"]
            and receipt["resources_sha256"] == digest(collection["resources"]) == digest(receipt["resources"]),
            "Retained worker receipt and collection disagree")
    return collection, _original(destination, collection["original"], max_output_bytes)


def reopen_collected_report(destination, *, collection_sha256, execution_id, attempt_id, max_output_bytes):
    """Return exact report bytes from the recipient's store using the collection digest from its trusted checker."""
    _, raw = reopen_collected_evidence(destination, collection_sha256=collection_sha256, execution_id=execution_id,
                                       attempt_id=attempt_id, max_output_bytes=max_output_bytes)
    return raw


if __name__ == "__main__":
    import argparse
    import sys

    cli = argparse.ArgumentParser(description=reopen_collected_report.__doc__)
    cli.add_argument("--destination", type=Path, required=True, help="Owner-private collection store")
    cli.add_argument("--collection-sha256", required=True, help="Digest returned by the independent collector")
    cli.add_argument("--execution-id", required=True)
    cli.add_argument("--attempt-id", required=True)
    cli.add_argument("--max-output-bytes", type=int, required=True)
    args = cli.parse_args()
    sys.stdout.buffer.write(reopen_collected_report(
        ArtifactStore(args.destination), collection_sha256=args.collection_sha256,
        execution_id=args.execution_id, attempt_id=args.attempt_id, max_output_bytes=args.max_output_bytes))
