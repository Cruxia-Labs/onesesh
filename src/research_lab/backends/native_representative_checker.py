"""Independent saved-Qwen checker using explicit scientific inputs on the collection host."""
from hashlib import sha256
from importlib.metadata import version
from importlib.util import find_spec
import json
from pathlib import Path

from ..artifacts import ArtifactStore
from ..contracts import canonical_json, digest, require
from ..history import capture_document
from .native_representative_collection import collect_attempt
from .native_representative_worker import development_specification, update_specification, verify_sources


ORIGINAL_SELECTION = "e81cfa6ea432938c6d27e0d0f881d9c6ce3ed792b3b868478d1602acdf19f095"
RECIPE_INDEX_SHA = "ce47bd98f057a0b5aef6c5a499c33cb4aff55161d338e60d3285d54dca5aaa20"
TOKENIZER_LOADER_SHA = "b18263029e93b9774b6306fdd51b3922493116a6fcd130cfd41985265d20df9c"


def inspect_inputs(prepared, *, operation, science_root, recipe_index, tokenizer_root=None):
    """Check the independent recipe and read only the tokenizer needed for a development result."""
    require(prepared.selection_sha256 == ORIGINAL_SELECTION, "Checker requires the original saved-Qwen selection")
    require(operation in {"development", "update"}, "Unknown representative operation")
    sources = verify_sources(prepared, science_root)
    for name in prepared.science_sources:
        module = find_spec(name[:-3])
        require(module is not None and module.origin and Path(module.origin).resolve() == science_root / name,
                f"Scientific import resolves outside its checked source tree: {name}")
    index = json.loads(capture_document(recipe_index, RECIPE_INDEX_SHA, max_bytes=128 * 1024).content)
    rows = [row for row in index["rows"] if row["arm"] == prepared.model.arm]
    require(index["selection_sha256"] == ORIGINAL_SELECTION and len(rows) == 1,
            "Missing independent recipe for the selected arm")
    row = rows[0]
    require(row["packet_sha256"] == prepared.packet_sha256 and row["checkpoint_sha256"] == prepared.model.sha256
            and row["independent_invocation"] != row["source_invocation"], "Recipe source differs from saved parent")
    tokenizer = None
    token_files = 0
    if operation == "development":
        require(tokenizer_root is not None and tokenizer_root.is_absolute()
                and tokenizer_root.resolve(strict=True) == tokenizer_root, "Development requires the exact tokenizer directory")
        import resource_tokenizer_loader_275 as loader

        origin = Path(loader.__file__).resolve()
        require(origin == science_root / "resource_tokenizer_loader_275.py" and
                sha256(origin.read_bytes()).hexdigest() == index["tokenizer_loader_source_sha256"] == TOKENIZER_LOADER_SHA
                and loader.ASSET_ID == prepared.model.base_identity, "Unexpected tokenizer implementation or asset identity")
        require(version("transformers") == "5.17.0" and
                {p.name for p in tokenizer_root.iterdir()} == {item["path"] for item in index["local_tokenizer_files"]},
                "Wrong tokenizer runtime or tokenizer directory contents")
        tokenizer, loaded = loader.load_tokenizer(tokenizer_root, prepared.assets)
        require([{k: item[k] for k in ("path", "bytes", "sha256")} for item in loaded] ==
                index["local_tokenizer_files"], "Tokenizer files differ from the independent recipe check")
        token_files = len(loaded)
        spec = development_specification(prepared)
    else:
        require(tokenizer_root is None, "Update collection takes no tokenizer directory")
        spec = update_specification(prepared)
    summary = dict(operation=operation, arm=prepared.model.arm, selection_sha256=ORIGINAL_SELECTION,
                   specification_sha256=digest(spec), packet_sha256=prepared.packet_sha256,
                   parent_checkpoint_sha256=prepared.model.sha256, recipe_sha256=row["recipe_identity"],
                   recipe_source_result_sha256=row["recipe_source_result_sha256"],
                   recipe_index_sha256=RECIPE_INDEX_SHA, verified_scientific_sources=sources,
                   tokenizer_files_verified=token_files)
    return tokenizer, summary


def collect_gpu_result(selection, packet, *, checked, tokenizer, execution_id, attempt_id, specification_sha256,
                       worker_receipt, receipt_sha256, worker_store, destination, max_output_bytes, protected_roots):
    """Verify an independently authenticated production receipt and publish the joined result last."""
    require(specification_sha256 == checked["specification_sha256"], "Admitted specification differs from the selected operation")
    raw = capture_document(worker_receipt, receipt_sha256, max_bytes=256 * 1024).content
    receipt = json.loads(raw)
    require(raw == canonical_json(receipt) and receipt["resources"]["device"] == "cuda:0",
            "Expected an authenticated canonical receipt for one GPU worker")
    require(destination.is_absolute() and destination.resolve(strict=True) == destination and
            all(not destination.is_relative_to(tree) and not tree.is_relative_to(destination) for tree in protected_roots),
            "Use a private destination outside the checker release and its inputs")
    result = collect_attempt(selection, packet, arm=checked["arm"], operation=checked["operation"],
        execution_id=execution_id, attempt_id=attempt_id, expected_selection_sha256=ORIGINAL_SELECTION,
        expected_specification_sha256=specification_sha256, expected_recipe_sha256=checked["recipe_sha256"],
        expected_receipt_sha256=receipt_sha256, worker_receipt=receipt, worker_store=ArtifactStore(worker_store),
        destination=ArtifactStore(destination), max_output_bytes=max_output_bytes, tokenizer=tokenizer)
    return {k: result[k] for k in ("collection_sha256", "original", "worker_receipt_sha256", "completed", "attempt_binding")}
