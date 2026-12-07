"""Scientific inputs and numerical body for one supervised saved-Qwen development history.

prepare extracts scientific contracts from a pinned historical packet. The callable
worker expects a future isolated GPU admission, authenticated volume selection and
private result store supplied by its caller. This module has no remote launch path.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from ..artifacts import ArtifactStore
from ..backend_checkpoint_bytes import _directory
from ..contracts import canonical_json, digest, require
from ..native_checkpoint_catalog import (
    MountCheck, MountCheckError, SavedNativeModel, _identity, _mounted_file, _verify_read_only_mount,
)
from .native_representative import _representative_row, _selected, run_representative
from .native_representative_resources import ResourceProfile


def _historical_sha(value):
    # This serialization was used to address the original comparison and registry.
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Prepared:
    model: SavedNativeModel
    assets: dict
    registry: dict
    full: dict
    comparison: dict
    predecessor: dict
    row: dict
    training_row: dict
    science_sources: dict
    packet_sha256: str
    selection_sha256: str

    def summary(self, *, training=False):
        row = self.training_row if training else self.row
        bounds = row["receipt"]["result"]
        return dict(arm=self.model.arm, binding_sha256=self.model.binding_sha256,
                    checkpoint_sha256=self.model.sha256, checkpoint_bytes=self.model.size_bytes,
                    producer_identity=self.model.producer_identity, comparison_identity=self.model.comparison_identity,
                    original_packet_sha256=self.packet_sha256, selection_sha256=self.selection_sha256,
                    completed_updates=self.predecessor["completed_updates"], history_id=row["history"]["history_id"],
                    history_identity=bounds["history_identity"], split=row["history"]["split"],
                    decisions=len(bounds["decisions"]), maximum_position=bounds["maximum_position"],
                    max_new_tokens=self.comparison["max_new_tokens"])


def prepare(selection: bytes, packet: bytes, *, expected_selection_sha256: str, arm: str) -> Prepared:
    """Pure selection. No provider, Torch, credential, file or checkpoint access."""
    selected, model = _selected(selection, expected_selection_sha256, arm)
    require(type(packet) is bytes and 0 < len(packet) <= 8 * 1024**2 and
            hashlib.sha256(packet).hexdigest() == selected["packet_sha256"],
            "Historical scientific packet differs from its selected original")
    bindings = json.loads(packet)["manifest"]["proposal"]["bindings"]
    assets, registry, entry = bindings["assets"], bindings["registry"], bindings["entry"]
    comparison = entry["comparison"]
    predecessor = entry["evaluation"]["predecessor"]
    full = entry["original_full_manifest"]
    reference = predecessor["checkpoint"]
    recipe = dict(seed=7, layers=[0], hidden_dim=8, scale=1.0, dtype="torch.float32",
                  base_asset_identity=model.base_identity)
    require(comparison["condition"] == arm and comparison["model_recipe"] == recipe and
            full["condition"] == arm and comparison["max_new_tokens"] == full["max_new_tokens"] == 1024,
            "Arm, training recipe or readout differs")
    identity = _historical_sha({k: v for k, v in comparison.items() if k != "identity"})
    require(identity == model.comparison_identity == comparison["identity"] == predecessor["comparison_identity"] and
            _historical_sha(full) == comparison["original_manifest_identity"] and
            _historical_sha(registry) == comparison["registry_identity"] and
            _historical_sha(assets) == model.base_identity == comparison["assets_identity"] == comparison["tokenizer_id"],
            "Restoration inputs differ from the saved arm")
    require(set(predecessor) == {"checkpoint", "comparison_identity", "completed_updates", "producer_identity"}
            and predecessor["completed_updates"] == 24 and predecessor["producer_identity"] == model.producer_identity
            and model.relative_path == Path(model.relative_path).as_posix()
            and not Path(model.relative_path).is_absolute() and ".." not in Path(model.relative_path).parts
            and reference == dict(path=f"/__modal/volumes/{model.volume_id}/{model.relative_path}",
                                  bytes=model.size_bytes, sha256=model.sha256),
            "Wrong checkpoint location, phase or producer")
    original_binding = dict(arm=arm, comparison_identity=identity, checkpoint=reference, completed_updates=24,
                            producer_identity=model.producer_identity, assets_identity=model.base_identity,
                            tokenizer_id=comparison["tokenizer_id"], model_recipe=recipe)
    require(_historical_sha(original_binding) == model.binding_sha256, "Checkpoint catalog binding differs")
    training = _representative_row(comparison, "training", selected["history_selection"]["training"])
    row = _representative_row(comparison, "development", selected["history_selection"]["development"])
    for split, selected_row in (("development", row), ("training", training)):
        history = selected_row["history"]
        member = registry["histories"][history["history_id"]]
        receipt = selected_row["receipt"]
        require(member["split"] == split and member["identity"] == _historical_sha(history)
                == receipt["result"]["history_identity"] and selected_row["receipt_binding"] == receipt["binding"]
                and len(receipt["result"]["decisions"]) == 52, f"Unregistered or incomplete {split} history")
    sources = {}
    for record in (entry["source_inventory"], entry["evaluation"]["source_inventory"]):
        require(record["schema"] == "whole-cycle-static-source-inventory-v1", "Unknown original source inventory")
        for name, info in record["files"].items():
            require(name not in sources or sources[name] == info, "Conflicting scientific sources")
            sources[name] = info
    return Prepared(model, assets, registry, full, comparison, predecessor, row, training, sources,
                    selected["packet_sha256"], expected_selection_sha256)


def update_specification(inputs):
    """Scientific scope to pin in a separate admitted update ticket. Compiling it performs no work."""
    comparison = inputs.comparison
    row = inputs.training_row
    return dict(schema="alpha-native-representative-update-spec/1", purpose="measure_one_training_update",
                parent=inputs.summary(training=True), optimizer="restore_parent_adam_state",
                updates=1, checkpoint_publication="none", result="complete_private_numerical_report",
                schedule_identity=comparison["original_schedule_identity"], registry_identity=comparison["registry_identity"],
                training_implementation=comparison["training_implementation_identity"],
                maximum_native_host_bytes=comparison["native_host_limit_bytes"],
                training_receipt_binding=row["receipt_binding"], passage_sha256=row["passage_sha256"],
                passage_token_identity=row["passage_token_identity"])


def development_specification(inputs):
    """Scientific identity of one fixed-weight full-history readout, independent of retries."""
    return dict(schema="alpha-native-representative-development-spec/1",
                purpose="evaluate_one_development_history", parent=inputs.summary(),
                optimizer="restore_parent_adam_state_and_verify_unchanged", updates=0,
                checkpoint_publication="none", result="complete_private_numerical_report",
                registry_identity=inputs.comparison["registry_identity"],
                development_receipt_binding=inputs.row["receipt_binding"])


def attempt_binding(inputs, *, operation, execution_id, attempt_id):
    """Bind a separately allocated execution and attempt to the verified scientific inputs."""
    require(operation in ("development", "update"), "Unknown representative operation")
    for identity in (execution_id, attempt_id):
        require(type(identity) is str and identity.isprintable() and identity.strip() == identity
                and 0 < len(identity.encode("utf-8")) <= 256, "Expected a bounded execution or attempt identity")
    specification = update_specification(inputs) if operation == "update" else development_specification(inputs)
    return dict(schema="alpha-native-representative-attempt/1", operation=operation, execution_id=execution_id,
                attempt_id=attempt_id, arm=inputs.model.arm, selection_sha256=inputs.selection_sha256,
                specification_sha256=digest(specification))


def verify_sources(inputs, science_root):
    """Reopen the original entry and evaluator's source bytes. Installed packages have separate identities."""
    root = Path(science_root)
    require(root.is_absolute() and root.resolve() == root, "Expected a fixed scientific source directory")
    for name, expected in inputs.science_sources.items():
        require(Path(name).name == name and name.endswith(".py"), "Unexpected release filename")
        path = root / name
        require(not path.is_symlink() and path.is_file() and path.stat().st_size == expected["bytes"]
                and hashlib.sha256(path.read_bytes()).hexdigest() == expected["sha256"],
                f"Scientific source differs from the original release: {name}")
        module = sys.modules.get(name[:-3])
        if module is not None:
            require(Path(module.__file__).resolve() == path, f"Scientific module loaded from another release: {name}")
    return {"files": len(inputs.science_sources), "files_identity": _historical_sha(inputs.science_sources)}


def _verify_parent_bytes(fd, model):
    before = _identity(fd)
    with os.fdopen(os.dup(fd), "rb") as source:
        source.seek(0)
        observed = hashlib.file_digest(source, "sha256").hexdigest()
    require(before == _identity(fd) and os.fstat(fd).st_size == model.size_bytes and observed == model.sha256,
            "Saved parent bytes changed during the disposable update")


@contextmanager
def _selected_checkpoint(model, checkpoint_root, mounted_volume_id, *, update_profile=None):
    """Pin the name and inode while the historical loader verifies and restores its exact bytes."""
    root = Path(checkpoint_root)
    MountCheck.CHECKPOINT_VOLUME.require(mounted_volume_id == model.volume_id)
    MountCheck.CHECKPOINT_ROOT.require(root != Path("/"))
    with _directory(root) as root_fd:
        mount_id = _verify_read_only_mount(root_fd, root)
        with _mounted_file(root_fd, mount_id, model) as file_fd:
            before = _identity(file_fd)
            def verify_name():
                with _directory(root) as current_root:
                    require(_verify_read_only_mount(current_root, root) == mount_id, "Checkpoint mount changed")
                    with _mounted_file(current_root, mount_id, model) as current_file:
                        require(_identity(current_file) == before == _identity(file_fd), "Checkpoint name changed")
            def verify_parent():
                if update_profile is None:
                    verify_name()
                    return
                with update_profile.stage("verify_parent"):
                    _verify_parent_bytes(file_fd, model)
                    verify_name()
            try:
                yield str(root / model.relative_path)
            except BaseException as operation_error:
                try:
                    verify_parent()
                except Exception as integrity_error:
                    operation_error.add_note("Parent verification also failed: " + type(integrity_error).__name__)
                    raise operation_error from integrity_error
                raise
            else:
                verify_parent()


def _publish(report, store, maximum):
    require(type(maximum) is int and 0 < maximum <= 256 * 1024**2, "Invalid publication limit")
    raw = canonical_json(report)
    require(0 < len(raw) <= maximum, "Original numerical report exceeds its publication budget")
    sha = hashlib.sha256(raw).hexdigest()
    require(store.put(raw) == sha and store.read(sha) == raw, "Numerical report failed byte readback")
    return dict(sha256=sha, size_bytes=len(raw))


def run_on_worker(selection, packet, *, expected_selection_sha256, arm, snapshot, checkpoint_root,
                  mounted_volume_id, output_store: ArtifactStore, max_output_bytes):
    """One scientific body for an already admitted operation, in a fresh process on one CUDA GPU.

    The caller retains admission and attempt ownership, enforces worker limits and
    collects the private result. The alpha content-only CPU ticket cannot run this body.
    """
    inputs = prepare(selection, packet, expected_selection_sha256=expected_selection_sha256, arm=arm)
    return _run_prepared(selection, inputs, snapshot=snapshot, checkpoint_root=checkpoint_root,
                         mounted_volume_id=mounted_volume_id, output_store=output_store, max_output_bytes=max_output_bytes)


def run_update_on_worker(selection, packet, *, expected_selection_sha256, arm, expected_update_spec_sha256,
                         execution_id, emit, snapshot, checkpoint_root, mounted_volume_id,
                         output_store: ArtifactStore, max_output_bytes):
    """Run the one-update body for a separately admitted execution in a disposable process.

    The caller binds the ticket to a fresh execution and supplies its durable progress
    sink. The source volume stays read-only. The worker publishes only the measured report.
    """
    inputs = prepare(selection, packet, expected_selection_sha256=expected_selection_sha256, arm=arm)
    require(expected_update_spec_sha256 == digest(update_specification(inputs)),
            "Ticket differs from the selected one-update specification")
    require(isinstance(execution_id, str) and execution_id.strip() and len(execution_id) <= 256 and callable(emit),
            "Expected an admitted update execution and an owned progress sink")
    scope = dict(execution_id=execution_id, arm=arm, update_spec_sha256=expected_update_spec_sha256,
                 parent_checkpoint_sha256=inputs.model.sha256)
    return _run_reporting(scope, emit, selection, inputs, snapshot=snapshot, checkpoint_root=checkpoint_root,
                          mounted_volume_id=mounted_volume_id, output_store=output_store, max_output_bytes=max_output_bytes,
                          update_execution_id=execution_id)


def run_attempt_on_worker(selection, packet, *, binding, emit, snapshot, checkpoint_root, mounted_volume_id,
                          output_store: ArtifactStore, max_output_bytes):
    """Consume the caller's admitted scientific scope in a fresh worker. This entry never allocates an attempt."""
    keys = {"schema", "operation", "execution_id", "attempt_id", "arm", "selection_sha256", "specification_sha256"}
    require(type(binding) is dict and binding.keys() == keys and all(type(v) is str for v in binding.values()),
            "Malformed native representative attempt binding")
    require(callable(emit), "An owned progress sink is required")
    inputs = prepare(selection, packet, expected_selection_sha256=binding["selection_sha256"], arm=binding["arm"])
    selected = attempt_binding(inputs, operation=binding["operation"], execution_id=binding["execution_id"],
                               attempt_id=binding["attempt_id"])
    require(selected == binding, "The representative attempt differs from its scientific specification")

    def observed(event):
        # A mutable progress consumer cannot modify the identity used for later events or collection.
        emit(dict(event, attempt_binding=dict(selected)))

    return _run_reporting({}, observed, selection, inputs, snapshot=snapshot, checkpoint_root=checkpoint_root,
                          mounted_volume_id=mounted_volume_id, output_store=output_store, max_output_bytes=max_output_bytes,
                          update_execution_id=selected["execution_id"] if selected["operation"] == "update" else None,
                          bound_attempt=selected)


def _run_reporting(scope, emit, selection, inputs, **options):
    result = None
    try:
        result = _run_prepared(selection, inputs, emit=emit, **options)
        emit(dict(scope, event="representative_worker_result_verified", original=dict(result["original"])))
        return result
    except BaseException as error:
        try:
            event = dict(scope, event="representative_worker_result_unconfirmed", failure_type=type(error).__name__,
                         verified_original=None if result is None else dict(result["original"]), automatic_retries=0)
            if isinstance(error, MountCheckError) and isinstance(error.check, MountCheck):
                event.update(mount_check=error.check.name.lower(), mount_diagnostic=error.check.value)
            emit(event)
        except Exception as diagnostic:
            error.add_note("Could not journal the worker failure: " + type(diagnostic).__name__)
        raise


def _run_prepared(selection, inputs, *, snapshot, checkpoint_root, mounted_volume_id, output_store,
                  max_output_bytes, update_execution_id=None, emit=None, bound_attempt=None):
    arm = inputs.model.arm
    require(isinstance(output_store, ArtifactStore) and type(max_output_bytes) is int
            and 0 < max_output_bytes <= inputs.comparison["retention"]["other_artifact_max_bytes"],
            "Expected a private output store with a bounded allocation")
    destination = output_store.root
    require(destination.is_absolute() and destination.resolve() == destination and destination.is_dir(),
            "Expected an existing result directory in the isolated worker")
    mode = destination.stat()
    require(mode.st_uid == os.geteuid() and stat.S_IMODE(mode.st_mode) == 0o700,
            "Expected an owner-private result directory (0700)")
    snapshot = Path(snapshot)
    MountCheck.BASE_ABSOLUTE.require(snapshot.is_absolute())
    MountCheck.BASE_DIRECTORY.require(snapshot.is_dir())
    MountCheck.BASE_CANONICAL.require(snapshot.resolve() == snapshot)
    MountCheck.CHECKPOINT_VOLUME.require(mounted_volume_id == inputs.model.volume_id)
    # These modules must come from the original scientific release on the worker.
    import torch
    import checkpoint_owner
    import resource_host_policy_275
    from .native_representative import _source
    from checkpoint_owner import CheckpointOwner
    from full_shared_comparison_binding_321 import verify
    from full_shared_evaluation_driver_332 import optimizer_identity
    from matched_native_module import mount
    from matched_training_binding import bind
    from resource_host_policy_275 import ASSET_ID, precision_scope
    from resource_loaded_host_audit_279 import audit
    from resource_tokenizer_loader_275 import load_tokenizer
    from strict_text_loader import load_text_model

    require(inputs.model.base_identity == ASSET_ID and torch.cuda.is_available() and torch.cuda.device_count() == 1,
            "Representative workload requires the original asset identity and a single visible GPU")
    MountCheck.BASE_READ_ONLY.require(os.statvfs(snapshot).f_flag & os.ST_RDONLY)
    source_dir = Path(resource_host_policy_275.__file__).resolve().parent
    sources = verify_sources(inputs, source_dir)
    _source(checkpoint_owner)
    verify(inputs.comparison, inputs.full)
    device = "cuda:0"
    profile = ResourceProfile(device=device)
    updating = update_execution_id is not None
    checkpoint = _selected_checkpoint(inputs.model, checkpoint_root, mounted_volume_id,
                                      update_profile=profile if updating else None)
    with checkpoint as checkpoint_path, precision_scope():
        recipe = inputs.comparison["model_recipe"]
        torch.manual_seed(recipe["seed"])
        torch.cuda.manual_seed_all(recipe["seed"])
        torch.set_float32_matmul_precision("highest")
        torch.backends.cuda.matmul.allow_tf32 = False
        torch.backends.cudnn.allow_tf32 = False
        with profile.stage("load_and_transfer"):
            model, load = load_text_model(snapshot, inputs.assets, device=device, dtype=torch.float32)
            before = audit(model, expected_device=device)
            tokenizer, _ = load_tokenizer(snapshot, inputs.assets)
            mount(model, layers=tuple(recipe["layers"]), candidate=arm == "native_candidate",
                  hidden_dim=recipe["hidden_dim"], scale=recipe["scale"])
            after = audit(model, expected_device=device)
            binding, optimizer = bind(model, base_asset_sha256=inputs.model.base_identity)
        with profile.stage("checkpoint_restore"):
            original = inputs.predecessor
            predecessor = dict(original, checkpoint=dict(original["checkpoint"], path=checkpoint_path))
            owner = CheckpointOwner.restore_comparison(model, binding, optimizer, tokenizer,
                comparison=inputs.comparison, full=inputs.full, registry=inputs.registry, predecessor=predecessor)
        if updating:
            from .native_representative_update import run_representative_update
            row = inputs.training_row
            report = run_representative_update(selection, expected_selection_sha256=inputs.selection_sha256,
                        arm=arm, comparison=inputs.comparison, registry=inputs.registry, history=row["history"],
                        receipt=row["receipt"], owner=owner, optimizer=optimizer, execution_id=update_execution_id,
                        emit=emit, profile=profile)
        else:
            optimizer_before = optimizer_identity(optimizer)
            report = run_representative(selection, expected_selection_sha256=inputs.selection_sha256, arm=arm,
                        comparison=inputs.comparison, registry=inputs.registry, history=inputs.row["history"],
                        receipt=inputs.row["receipt"], owner=owner, profile=profile)
            owner.check()
            require(optimizer_identity(optimizer) == optimizer_before, "Optimizer changed during fixed-weight readout")
            report["optimizer_unchanged"] = True
        require(verify_sources(inputs, source_dir) == sources, "Scientific implementation changed")
        _source(checkpoint_owner)
        report.update(load=load, host_before_mount=before, host_after_mount=after,
                      host_final=audit(model, expected_device=device),
                      verified_scientific_sources=sources)
    if updating:
        report.update(saved_parent_verified_sha256=inputs.model.sha256,
                      update_spec_sha256=digest(update_specification(inputs)))
    if bound_attempt is not None:
        # These bytes bind the original itself, even if an outer receipt is paired with another attempt.
        report_kind = "alpha-native-representative-update" if updating else "alpha-native-representative-development"
        require(report.get("schema") == report_kind + "/1" and type(report.get("completed")) is bool,
                "Unexpected numerical report for the bound representative operation")
        report.update(schema=report_kind + "/2", attempt_binding=dict(bound_attempt), resources=profile.report())
    with profile.stage("publish"):
        ref = _publish(report, output_store, max_output_bytes)
    if bound_attempt is not None:
        resources = profile.report()
        return dict(schema="alpha-native-representative-attempt-result/1", attempt_binding=dict(bound_attempt),
                    original=ref, completed=report["completed"], resources=resources,
                    resources_sha256=digest(resources), backend="private_worker_artifact_store")
    result = dict(schema="alpha-native-representative-worker-result/1", **inputs.summary(training=updating),
                  original=ref, completed=report["completed"], resources=profile.report(),
                  backend="private_worker_artifact_store")
    if updating:
        result.update(schema="alpha-native-representative-update-worker-result/1", execution_id=update_execution_id,
                      update_spec_sha256=report["update_spec_sha256"], saved_parent_verified_sha256=inputs.model.sha256)
    return result
