"""Entry in a supervised, source-staged worker. Its caller owns admission, mounts and custody of stdout/stderr.

Use the externally selected interpreter and source release. The inspect operation reads only the
supplied metadata, release and (for the original update selection) public passage references.
The run operation requires the selected numerical environment, one CUDA device and read-only
model mounts. Select --operation update explicitly for the single disposable training update.
The separate collector accepts the original inputs, independent recipe index and completed worker artifacts.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys


SELECTION = "e81cfa6ea432938c6d27e0d0f881d9c6ce3ed792b3b868478d1602acdf19f095"
OVERLAY = "60e502ed4e321105e85f1ba0b4eb5447505aa48b4a869303296e432a93e64dac"


def read(path, maximum, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 <= st.st_size <= maximum:
            raise ValueError("Input exceeds its allowed size or is not a regular file")
        raw = stream.read(st.st_size + 1)
    if len(raw) != st.st_size or (expected is not None and sha256(raw).hexdigest() != expected):
        raise ValueError(f"Input differs from its selected bytes: {path.name}")
    return raw


def load_release(root, expected):
    manifest = json.loads(read(root / "manifest.json", 128 * 1024, expected))
    if manifest["schema"] != "native-representative-source-release/2":
        raise ValueError("Unexpected source release")
    found = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError("Symbolic link in source release")
        if path.is_dir() or path == root / "manifest.json":
            continue
        name = path.relative_to(root).as_posix()
        pin = manifest["files"].get(name)
        if pin is None or type(pin["bytes"]) is not int or not 0 <= pin["bytes"] <= 2 * 1024**2:
            raise ValueError(f"Unlisted or oversized release file: {name}")
        raw = read(path, pin["bytes"], pin["sha256"])
        if len(raw) != pin["bytes"]:
            raise ValueError(f"Changed release file length: {name}")
        found.add(name)
    if found != manifest["files"].keys():
        raise ValueError("Source release is incomplete")
    # The immutable launcher and interpreter must be chosen independently by the supervisor.
    modules = {Path(name).stem for name in found if name.startswith("science/") and name.endswith(".py")} | {"research_lab"}
    if modules.intersection(sys.modules):
        raise ValueError("A worker source module was imported before selecting the release")
    sys.path[:0] = [str(root), str(root / "science")]
    return manifest


def verify_training_passage(inputs, packet, manifest):
    from public_language_training_admission import admit
    from research_lab.contracts import digest

    pins = json.loads(packet)["manifest"]["proposal"]["sources"]
    for name in ("PUBLIC_LANGUAGE_TOKEN_PREFLIGHT_001.json", "PUBLIC_LANGUAGE_RETENTION_SAMPLE_001.json",
                 "public_language_token_preflight.py", "conditional_language_loss.py"):
        if pins[name] != manifest["files"]["science/" + name]["sha256"]:
            raise ValueError("Public language input differs from the original packet: " + name)
    row = inputs.training_row
    passage = admit(row["passage_sha256"], inputs.model.base_identity)
    token_identity = digest(passage["token_ids"])
    if token_identity != row["passage_token_identity"]:
        raise ValueError("Public training passage tokens differ from the selected update")
    return {"passage_sha256": passage["text_sha256"], "passage_token_identity": token_identity,
            "split": passage["split"], "supervised_tokens": passage["supervised_tokens"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-sha256", required=True, help="SHA-256 of the selected source manifest")
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("inspect", "run", "inspect-collection", "collect"):
        command = sub.add_parser(mode)
        command.add_argument("--operation", choices=("development", "update"), default="development")
        for name in ("selection", "packet", "binding"):
            command.add_argument("--" + name, type=Path, required=True)
        command.add_argument("--binding-sha256", required=True)
        if mode == "run":
            for name in ("snapshot", "checkpoint-root", "output-store", "overlay-root"):
                command.add_argument("--" + name, required=True, type=Path)
            command.add_argument("--mounted-volume-id", required=True)
            command.add_argument("--max-output-bytes", type=int, required=True)
        elif mode in ("inspect-collection", "collect"):
            command.add_argument("--recipe-index", type=Path, required=True)
            command.add_argument("--tokenizer-root", type=Path, help="Seven pinned tokenizer files for development")
            if mode == "collect":
                for name in ("worker-receipt", "worker-store", "destination"):
                    command.add_argument("--" + name, type=Path, required=True)
                command.add_argument("--receipt-sha256", required=True, help="Digest from the authenticated result channel")
                command.add_argument("--max-output-bytes", type=int, required=True)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError("Use an isolated interpreter with -I -B")
    root = Path(__file__).resolve().parent
    manifest = load_release(root, args.release_sha256)
    from research_lab.artifacts import ArtifactStore
    from research_lab.backends.native_representative_worker import (
        attempt_binding, prepare, run_attempt_on_worker, verify_sources,
    )
    from research_lab.contracts import canonical_json

    raw_binding = read(args.binding, 16 * 1024, args.binding_sha256)
    binding = json.loads(raw_binding)
    if type(binding) is not dict or canonical_json(binding) != raw_binding or binding.get("operation") != args.operation:
        raise ValueError(f"Expected a canonical {args.operation} attempt binding")
    selection = read(args.selection, 128 * 1024, binding["selection_sha256"])
    packet = read(args.packet, 8 * 1024**2)
    inputs = prepare(selection, packet, expected_selection_sha256=binding["selection_sha256"], arm=binding["arm"])
    checked = attempt_binding(inputs, operation=args.operation, execution_id=binding["execution_id"],
                              attempt_id=binding["attempt_id"])
    if checked != binding:
        raise ValueError(f"Attempt binding differs from the selected {args.operation} specification")
    if args.mode in ("inspect-collection", "collect"):
        from research_lab.backends.native_representative_checker import collect_gpu_result, inspect_inputs

        os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_HUB_DISABLE_TELEMETRY="1")
        tokenizer, summary = inspect_inputs(inputs, operation=args.operation, science_root=root / "science",
                                           recipe_index=args.recipe_index, tokenizer_root=args.tokenizer_root)
        if args.mode == "inspect-collection":
            result = dict(schema="native-representative-collection-inputs/1", attempt_binding=checked,
                          checker_inputs=summary, numerical_execution=False)
        else:
            protected = [root, args.selection, args.packet, args.binding, args.recipe_index, args.worker_receipt]
            if args.tokenizer_root is not None:
                protected.append(args.tokenizer_root)
            result = collect_gpu_result(selection, packet, checked=summary, tokenizer=tokenizer,
                execution_id=checked["execution_id"], attempt_id=checked["attempt_id"],
                specification_sha256=checked["specification_sha256"], worker_receipt=args.worker_receipt,
                receipt_sha256=args.receipt_sha256, worker_store=args.worker_store, destination=args.destination,
                max_output_bytes=args.max_output_bytes, protected_roots=[p.resolve(strict=True) for p in protected])
        sys.stdout.buffer.write(canonical_json(result))
        return
    sources = verify_sources(inputs, root / "science")
    passage = None
    if args.operation == "update" and binding["selection_sha256"] == SELECTION:
        passage = verify_training_passage(inputs, packet, manifest)
    if args.mode == "inspect":
        result = dict(schema=f"native-{args.operation}-source-inspection/1", attempt_binding=checked,
                      scientific_sources=sources, numerical_execution=False)
        if args.operation == "update":
            result["training_passage"] = passage
    else:
        if binding["selection_sha256"] != SELECTION or sources["files_identity"] != manifest["scientific_inventory_sha256"]:
            raise ValueError("Run requires the original saved-Qwen selection and complete scientific release")
        os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_HUB_DISABLE_TELEMETRY="1")
        verify_runtime(root, packet, args.overlay_root)

        def progress(observation):
            sys.stderr.buffer.write(canonical_json(observation) + b"\n")
            sys.stderr.buffer.flush()

        result = run_attempt_on_worker(selection, packet, binding=checked, emit=progress, snapshot=args.snapshot,
                                      checkpoint_root=args.checkpoint_root, mounted_volume_id=args.mounted_volume_id,
                                      output_store=ArtifactStore(args.output_store), max_output_bytes=args.max_output_bytes)
    # Retain exact receipt bytes. The separate progress stream is never part of their digest.
    sys.stdout.buffer.write(canonical_json(result))


def verify_runtime(root, packet, overlay_root):
    import runtime_overlay

    from research_lab.contracts import canonical_json

    proposal = json.loads(packet)["manifest"]["proposal"]
    manifest_path = root / "environment" / "runtime_overlay_001.json"
    source_path = root / "science" / "runtime_overlay.py"
    environment = runtime_overlay.load_manifest(manifest_path)
    wheels = {row["filename"]: row["sha256"] for row in environment["files"]}
    if (runtime_overlay.manifest_id(environment) != OVERLAY
            or canonical_json(environment) != canonical_json(proposal["bindings"]["overlay"])
            or proposal["base_image"] != environment["base_image_id"] or wheels != proposal["wheels"]
            or Path(runtime_overlay.__file__).resolve() != source_path
            or sha256(source_path.read_bytes()).hexdigest() != proposal["sources"]["runtime_overlay.py"]
            or sha256(manifest_path.read_bytes()).hexdigest() != proposal["sources"]["runtime_overlay_001.json"]):
        raise ValueError("Runtime selection differs from the saved-Qwen job")
    if not overlay_root.is_absolute() or overlay_root.resolve(strict=True) != overlay_root or not overlay_root.is_dir():
        raise ValueError("Expected the supervisor's verified absolute overlay directory")
    sys.path.insert(2, str(overlay_root))
    runtime_overlay.verify_environment(environment, overlay_root)


if __name__ == "__main__":
    main()
