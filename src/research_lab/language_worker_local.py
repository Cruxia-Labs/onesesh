"""Worker-local language qualification pipeline; not a remotely callable service.

External admission, resource reservations, isolated process/volume custody and
commit/readback remain deployment responsibilities. No provider calls or retry.
"""
from pathlib import Path
import re
import time

from .backend_checkpoint_bytes import _directory
from .contracts import canonical_json, digest, require
from .language_checkpoint_handoff import publish_lifecycle_checkpoints


def _execute(built, output_root, publication_root, *, episodes, arm, expected_torch_version,
             volume, execution_id, attempt_id, max_checkpoint_bytes, construction_seconds, publication_fd=None):
    from .backends.olmo_lifecycle_v1.lifecycle import run_lifecycle
    workload_sha = digest([episode.to_dict() for episode in episodes])
    plan = {"schema": "language-worker-local/1", "arm": arm, "updates": 3,
            "episodes": workload_sha, "asset_manifest": built.evidence["manifest_sha256"],
            "seed": built.evidence["seed"], "bf16": built.evidence["bf16"]}
    bindings = dict(model_id="olmo-" + built.evidence["manifest_sha256"],
        data_id="data-" + workload_sha, plan_id="plan-" + digest(plan),
        tokenizer_sha256=built.adapter.tokenizer_identity,
        initial_model_sha256=built.model.content_identity())
    result = run_lifecycle(output_root, model=built.model, adapter=built.adapter,
        episodes=episodes, bindings=bindings, training_config={"bf16": built.evidence["bf16"],
        "max_output_tokens": 8}, arm=arm, eos_id=built.eos_id, expected_torch_version=expected_torch_version)
    start = time.monotonic()
    handoff = publish_lifecycle_checkpoints(result, output_root, publication_root,
        expected_result_sha256=digest(result), volume=volume, execution_id=execution_id,
        attempt_id=attempt_id, max_total_bytes=max_checkpoint_bytes, publication_fd=publication_fd)
    receipt = {"schema": "language-worker-local-result/1", "construction": built.evidence,
        "lifecycle": result, "checkpoint_handoff": handoff,
        "timing_seconds": {"construction": construction_seconds, "publication": time.monotonic()-start},
        "provider_qualified": False, "remote_commit_verified": False, "capability_confirmed": False}
    raw = canonical_json(receipt)
    require(len(raw) <= 2*1024**2, "Metadata result exceeds worker envelope")
    # Exclusive result publication; failures remain local and never authorize retry.
    path = Path(output_root) / "worker-result.json"
    with path.open("xb") as stream:
        import os
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return receipt


def _paths(output_root, publication_root, bound, publication_fd):
    output, publication = Path(output_root), Path(publication_root)
    require(type(bound) is int and bound > 0, "Explicit checkpoint storage bound required")
    require(output.is_absolute() and publication.is_absolute() and
            ".." not in output.parts and ".." not in publication.parts and
            output.parent.is_dir() and not output.exists() and not output.is_symlink() and
            publication.is_dir() and not publication.is_symlink(), "Exclusive output and publication roots required")
    if publication_fd is not None:
        # Refuse a mismatched workspace before constructing or training the model.
        with _directory(publication, held_fd=publication_fd):
            pass


def _admit(episodes, arm, volume, execution_id, attempt_id):
    from .backends.olmo_lifecycle_v1.experience import Episode
    require(type(arm) is str and arm in {"native", "experience_text"}, "Unsupported training arm")
    for name in (volume, execution_id, attempt_id):
        require(type(name) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", name),
                "Invalid volume/execution/attempt identity")
    require(type(episodes) is tuple and len(episodes) == 2 and
            all(type(ep) is Episode and len(ep.questions) == 4 for ep in episodes), "Exact lifecycle workload required")
    detached = tuple(Episode.from_dict(ep.to_dict()) for ep in episodes)
    require(len({ep.episode_id for ep in detached}) == 2 and
            all(min(q.after_event for q in ep.questions) < max(q.after_event for q in ep.questions)
                for ep in detached), "Distinct histories and early/late cutoffs required")
    require(len(canonical_json([ep.to_dict() for ep in detached])) <= 1024**2, "Workload metadata exceeds bound")
    return detached


def run_pretrained_local(asset_root, output_root, publication_root, *, construction, episodes,
                         arm, volume, execution_id, attempt_id, max_checkpoint_bytes, publication_fd=None):
    """Exact pinned pretrained CUDA constructor, then fixed real lifecycle."""
    from .backends.olmo_lifecycle_v1.pretrained import construct_pretrained
    _paths(output_root, publication_root, max_checkpoint_bytes, publication_fd)
    episodes = _admit(episodes, arm, volume, execution_id, attempt_id)
    started = time.monotonic()
    built = construct_pretrained(asset_root, **construction)
    return _execute(built, output_root, publication_root, episodes=episodes, arm=arm,
        expected_torch_version=construction["expected_torch_version"], volume=volume,
        execution_id=execution_id, attempt_id=attempt_id, max_checkpoint_bytes=max_checkpoint_bytes,
        construction_seconds=time.monotonic()-started, publication_fd=publication_fd)


def run_generated_fixture_local(asset_root, output_root, publication_root, *, construction, episodes,
                                arm, volume, execution_id, attempt_id, max_checkpoint_bytes, publication_fd=None):
    """Explicit generated CPU fixture, never fallback for pretrained execution."""
    from .backends.olmo_lifecycle_v1.pretrained import construct_tiny_fixture
    _paths(output_root, publication_root, max_checkpoint_bytes, publication_fd)
    episodes = _admit(episodes, arm, volume, execution_id, attempt_id)
    started = time.monotonic()
    built = construct_tiny_fixture(asset_root, **construction)
    return _execute(built, output_root, publication_root, episodes=episodes, arm=arm,
        expected_torch_version=construction["expected_torch_version"], volume=volume,
        execution_id=execution_id, attempt_id=attempt_id, max_checkpoint_bytes=max_checkpoint_bytes,
        construction_seconds=time.monotonic()-started, publication_fd=publication_fd)
