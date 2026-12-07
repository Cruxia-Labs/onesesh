"""Train a local conventional LoRA fork from an independently selected supervised teaching packet."""

import argparse
from dataclasses import asdict
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time

from research_lab.contracts import (
    ArtifactRef,
    ModelArtifact,
    ResearchIntervention,
    ResourceBounds,
    Visibility,
    canonical_json,
    digest,
    require,
    require_digest,
)
from . import catechism_adapter_dev as reader

BACKEND = "catechism-supervised-lora-cpu/1"
ROLES = ("decision", "result", "revision")
TARGETS = ("q_proj", "k_proj", "v_proj", "o_proj")
OBJECTIVE = {
    "name": "supervised_revision_completion",
    "loss": "full_vocabulary_cross_entropy",
    "normalization": "sum_over_selected_completion_tokens_per_update",
}
RECIPE = {
    "rank": 16,
    "alpha": 32,
    "target_modules": list(TARGETS),
    "dropout": 0,
    "bias": "none",
    "learning_rate": 0.0002,
    "optimizer": "AdamW",
    "betas": [0.9, 0.999],
    "eps": 1e-8,
    "weight_decay": 0.01,
    "clip_grad_norm": 1.0,
    "microbatch_size": 2,
    "gradient_accumulation": 4,
    "max_sequence_tokens": 1024,
    "seed": 99,
    "dtype": "float32",
    "device": "cpu",
}


def runtime():
    return {
        "profile": BACKEND,
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "packages": {
            n: version(n) for n in ("numpy", "torch", "peft", "transformers", "safetensors", "tokenizers")
        },
        "writer_sha256": reader._file_sha(Path(__file__)),
        "reader_sha256": reader._file_sha(Path(reader.__file__)),
    }


def _keys(value, fields):
    require(isinstance(value, dict) and set(value) == set(fields), "Unexpected teaching selection fields")


def _name(value):
    require(
        isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,150}", value),
        "Invalid teaching identifier",
    )


def read_original(path, maximum):
    require(
        not path.is_symlink() and path.is_file() and path.stat().st_size <= maximum,
        "Original is missing or exceeds its bound",
    )
    with path.open("rb") as f:
        raw = f.read(maximum + 1)
    require(len(raw) <= maximum, "Original exceeds its bound")
    return raw


def selected(inputs, expected):
    require_digest(expected)
    selection = json.loads(read_original(inputs / "selection.json", 262144))
    require(digest(selection) == expected, "Selection differs from its independent digest")
    _keys(
        selection,
        (
            "schema",
            "episode",
            "owner_id",
            "execution_id",
            "parent_sha256",
            "responds_to_sha256",
            "intervention",
            "intervention_id",
        ),
    )
    require(selection["schema"] == "catechism-local-learn-selection/1", "Unknown teaching selection")
    episode = selection["episode"]
    _keys(episode, ("generation", "session_id", "investigation_id"))
    for value in [*episode.values(), selection["owner_id"], selection["execution_id"]]:
        _name(value)
    for key in ("parent_sha256", "responds_to_sha256"):
        require_digest(selection[key])
    raw = selection["intervention"]
    iv = ResearchIntervention(
        **{
            **raw,
            "evidence": tuple(ArtifactRef(**v) for v in raw["evidence"]),
            "training_data": ArtifactRef(**raw["training_data"]),
            "resources": ResourceBounds(**raw["resources"]),
        }
    )
    require(
        canonical_json(iv) == canonical_json(raw)
        and iv.id == selection["intervention_id"]
        and iv.backend == BACKEND
        and iv.objective == OBJECTIVE
        and iv.runtime_digest == digest(runtime()),
        "Different intervention or runtime",
    )
    require(
        isinstance(iv.parent_model_id, str)
        and re.fullmatch(r"model_[0-9a-f]{64}", iv.parent_model_id)
        and re.fullmatch(r"spec_[0-9a-f]{64}", iv.evaluation_spec_id),
        "Frozen parent and development identities required",
    )
    require(
        iv.resources.cpu == 1 and iv.resources.gpu is None and iv.resources.max_cost_nusd == 0,
        "This local writer requires one CPU thread and zero provider allowance",
    )
    updates = iv.permitted_change.get("updates")
    require(
        type(updates) is int
        and 1 <= updates <= 1500
        and canonical_json(iv.permitted_change) == canonical_json(dict(RECIPE, updates=updates)),
        "Different learning recipe",
    )
    require(
        len(iv.evidence) == 3
        and all(ref.visibility == Visibility.EVIDENCE for ref in iv.evidence)
        and len({ref.sha256 for ref in iv.evidence}) == 3,
        "Three distinct granted evidence originals required",
    )
    require(
        iv.training_data.media_type == "application/json",
        "Expected a training-visible JSON teaching packet",
    )
    return selection, iv


def _checked_bytes(path, ref, maximum):
    require(0 < ref.size_bytes <= maximum, "Invalid selected original size")
    data = read_original(path, ref.size_bytes)
    require(
        len(data) == ref.size_bytes and hashlib.sha256(data).hexdigest() == ref.sha256,
        "Original digest or size differs",
    )
    return data


def _teaching_packet(inputs, selection, iv):
    packet = json.loads(_checked_bytes(inputs / "teaching.json", iv.training_data, 1024**2))
    _keys(packet, ("schema", "episode", "author_id", "tokenizer_sha256", "sources", "examples"))
    require(
        packet["schema"] == "catechism-supervised-teaching/1" and packet["episode"] == selection["episode"],
        "Different teaching episode",
    )
    _name(packet["author_id"])
    _keys(packet["sources"], ROLES)
    refs = {ref.sha256: ref for ref in iv.evidence}
    role_refs, grants = {}, set()
    for role in ROLES:
        source = packet["sources"][role]
        _keys(source, ("sha256", "grant_id", "grant_version"))
        _name(source["grant_id"])
        require(
            type(source["grant_version"]) is int
            and source["grant_version"] > 0
            and source["sha256"] in refs
            and source["grant_id"] not in grants,
            "Unbound or repeated source grant",
        )
        role_refs[role] = refs.pop(source["sha256"])
        require(0 < role_refs[role].size_bytes <= 8 * 1024**2, "Oversized or empty evidence original")
        grants.add(source["grant_id"])
    require(
        packet["sources"]["decision"]["sha256"] == selection["responds_to_sha256"],
        "Different original decision",
    )
    return packet, role_refs


def stage_granted_sources(episode_client, handle, inputs, *, selection_sha256):
    """Read existing versioned grants through CodexEpisodeClient, preserving accepted teaching bytes."""
    inputs = Path(inputs)
    selection, iv = selected(inputs, selection_sha256)
    packet, refs = _teaching_packet(inputs, selection, iv)
    require(all(handle.get(k) == v for k, v in selection["episode"].items()), "Different selected episode")
    before = episode_client.lab.info()
    require(before["generation"] == handle["generation"], "Different source generation")
    originals = {}
    for role, ref in refs.items():
        entry = packet["sources"][role]
        raw = episode_client.read_evidence(
            handle, entry["grant_id"], grant_version=entry["grant_version"], expected_sha256=ref.sha256
        )
        require(
            len(raw) == ref.size_bytes and hashlib.sha256(raw).hexdigest() == ref.sha256,
            "Granted source differs from the intervention",
        )
        originals[role] = raw
    after = episode_client.lab.info()
    require(
        (after["generation"], after["head"]) == (before["generation"], before["head"]),
        "Authority changed during grant readback",
    )
    for role, raw in originals.items():
        dst = inputs / role
        if dst.exists():
            _checked_bytes(dst, refs[role], 8 * 1024**2)
        else:
            _publish(dst, raw)
    return {
        "selection_sha256": selection_sha256,
        "source_head": before["head"],
        "sources": packet["sources"],
    }


def teaching(inputs, selection, iv, tokenizer, parent_files):
    packet, refs = _teaching_packet(inputs, selection, iv)
    require(packet["tokenizer_sha256"] == parent_files["tokenizer.json"], "Different teaching tokenizer")
    sources = {role: _checked_bytes(inputs / role, ref, 8 * 1024**2) for role, ref in refs.items()}

    def spans(parts, allowed):
        require(isinstance(parts, list) and 1 <= len(parts) <= 16, "Expected selected UTF-8 byte spans")
        pieces = []
        for item in parts:
            _keys(item, ("source", "start", "end"))
            role, start, end = item["source"], item["start"], item["end"]
            require(
                role in allowed
                and type(start) is int
                and type(end) is int
                and 0 <= start < end <= len(sources[role])
                and end - start <= 32768,
                "Invalid source or span",
            )
            pieces.append(sources[role][start:end].decode("utf-8"))
        return "".join(pieces)

    examples = packet["examples"]
    require(isinstance(examples, list) and 1 <= len(examples) <= 4096, "Invalid teaching set size")
    rows, prompt_set = [], set()
    for item in examples:
        _keys(item, ("prompt", "completion"))
        prefix = spans(item["prompt"], {"decision", "result"})
        require(
            any(s["source"] == "result" for s in item["prompt"]),
            "Supervised prompt must use observed result",
        )
        text = prefix + spans(item["completion"], {"revision"})
        p = tokenizer.encode(prefix, add_special_tokens=False).ids
        full = tokenizer.encode(text, add_special_tokens=False).ids
        require(
            0 < len(p) < len(full) <= RECIPE["max_sequence_tokens"] and full[: len(p)] == p,
            "Incomplete or ambiguous completion token boundary",
        )
        require(tuple(p) not in prompt_set, "Duplicate supervised prompt")
        prompt_set.add(tuple(p))
        rows.append((full, len(p)))
    return rows, packet


def _batches(n, updates, torch):
    done = 0
    epoch = 0
    width = RECIPE["microbatch_size"] * RECIPE["gradient_accumulation"]
    while done < updates:
        generator = torch.Generator().manual_seed(RECIPE["seed"] * 100003 + epoch)
        order = torch.randperm(n, generator=generator).tolist()
        for pos in range(0, n, width):
            yield order[pos : pos + width]
            done += 1
            if done == updates:
                return
        epoch += 1


def _rss_bytes():
    measured = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return measured if sys.platform == "darwin" else measured * 1024


def _fit(model, rows, iv, torch):
    import torch.nn.functional as F

    params = {k: p for k, p in model.named_parameters() if p.requires_grad}
    require(
        params
        and all(
            re.search(r"\.(q_proj|k_proj|v_proj|o_proj)\.lora_[AB]\.default\.weight$", k) for k in params
        ),
        "Unexpected trainable weight",
    )
    optimizer = torch.optim.AdamW(
        params.values(),
        lr=RECIPE["learning_rate"],
        betas=tuple(RECIPE["betas"]),
        eps=RECIPE["eps"],
        weight_decay=RECIPE["weight_decay"],
    )
    losses, targets, used = [], 0, set()
    for indices in _batches(len(rows), iv.permitted_change["updates"], torch):
        optimizer.zero_grad(set_to_none=True)
        count = sum(len(rows[i][0]) - rows[i][1] for i in indices)
        total = 0.0
        for offset in range(0, len(indices), RECIPE["microbatch_size"]):
            group = [rows[i] for i in indices[offset : offset + RECIPE["microbatch_size"]]]
            width = max(len(ids) for ids, _ in group)
            tokens = torch.zeros((len(group), width), dtype=torch.long)
            mask = torch.zeros_like(tokens)
            labels = torch.full_like(tokens, -100)
            for j, (ids, begin) in enumerate(group):
                tokens[j, : len(ids)] = torch.tensor(ids)
                mask[j, : len(ids)] = 1
                labels[j, begin : len(ids)] = tokens[j, begin : len(ids)]
            logits = model(input_ids=tokens, attention_mask=mask, use_cache=False).logits
            loss = F.cross_entropy(
                logits[:, :-1].reshape(-1, logits.shape[-1]), labels[:, 1:].reshape(-1), reduction="sum"
            )
            require(torch.isfinite(loss).item(), "Nonfinite supervised loss")
            (loss / count).backward()
            total += loss.detach().item()
        torch.nn.utils.clip_grad_norm_(params.values(), RECIPE["clip_grad_norm"], error_if_nonfinite=True)
        optimizer.step()
        require(
            _rss_bytes() <= iv.resources.memory_mib * 1024**2, "Measured process memory exceeded allocation"
        )
        losses.append(total / count)
        targets += count
        used.update(indices)
    return sorted(params), losses, targets, used


def write_loss_contexts(destination, rows, used, tokenizer_sha256):
    """Use each trained row once, irrespective of how many optimizer steps sampled it."""
    h = hashlib.sha256()
    count = 0
    with (destination / reader.CONTEXT_FILE).open("xb") as out:
        for row in sorted(used):
            ids, begin = rows[row]
            state = reader._context_state(tokenizer_sha256, ids[:begin])
            for record in reader.prediction_contexts(state, ids[begin:]):
                out.write(record)
                h.update(record)
                count += 1
        out.flush()
        os.fsync(out.fileno())
    require(0 < count <= reader.MAX_CONTEXT_RECORDS, "Invalid loss-bearing training context count")
    return {"schema": "catechism-loss-context-index/1", "records": count, "sha256": h.hexdigest()}


def _worker(parent, inputs, destination, pin):
    start = time.monotonic()
    selection, iv = selected(inputs, pin)
    import torch
    from peft import LoraConfig, get_peft_model, get_peft_model_state_dict
    from tokenizers import Tokenizer
    from .tiny_data import array_identity

    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    torch.manual_seed(RECIPE["seed"])
    parent_files = reader.artifact_files(parent, "parent")
    require(digest(parent_files) == selection["parent_sha256"], "Selected parent artifact differs")
    token = Tokenizer.from_file(str(parent / "tokenizer.json"))
    rows, packet = teaching(inputs, selection, iv, token, parent_files)
    base = reader._parent(parent)
    params_before = {
        name
        for name, mod in base.named_modules()
        if isinstance(mod, torch.nn.Linear) and name.rsplit(".", 1)[-1] in TARGETS
    }
    require(
        {n.rsplit(".", 1)[-1] for n in params_before} == set(TARGETS),
        "Parent lacks selected attention projections",
    )
    size = min(base.get_input_embeddings().weight.shape[0], base.get_output_embeddings().weight.shape[0])
    max_positions = getattr(base.config, "max_position_embeddings", None)
    require(
        all(max(ids) < size and (max_positions is None or len(ids) <= max_positions) for ids, _ in rows),
        "Teaching tokens exceed model vocabulary or context",
    )
    config = LoraConfig(
        task_type="CAUSAL_LM",
        r=RECIPE["rank"],
        lora_alpha=RECIPE["alpha"],
        lora_dropout=RECIPE["dropout"],
        target_modules=list(TARGETS),
        bias=RECIPE["bias"],
    )
    model = get_peft_model(base, config).train()
    model.peft_config["default"].base_model_name_or_path = iv.parent_model_id
    initial = digest(
        array_identity(
            {
                k: v.detach().numpy()
                for k, v in get_peft_model_state_dict(model, save_embedding_layers=False).items()
            }
        )
    )
    names, losses, labels, used = _fit(model, rows, iv, torch)
    learned = get_peft_model_state_dict(model, save_embedding_layers=False)
    require(all(torch.isfinite(v).all().item() for v in learned.values()), "Nonfinite adapter")
    after = digest(array_identity({k: v.detach().numpy() for k, v in learned.items()}))
    require(after != initial, "No learned adapter change")
    partial = destination / ".candidate"
    model.save_pretrained(partial, safe_serialization=True, save_embedding_layers=False)
    files = reader.artifact_files(partial, "adapter")
    from safetensors.torch import load_file

    saved = load_file(partial / "adapter_model.safetensors")
    require(
        saved.keys() == learned.keys()
        and all(torch.equal(v, saved[k]) and v.dtype == saved[k].dtype for k, v in learned.items()),
        "Serialized adapter differs from trained weights",
    )
    tensor_digest = digest(array_identity({k: v.detach().numpy() for k, v in model.state_dict().items()}))
    require(parent_files == reader.artifact_files(parent, "parent"), "Parent changed during training")
    child = ModelArtifact(
        backend=BACKEND,
        parents=(iv.parent_model_id,),
        tensor_digest=tensor_digest,
        runtime_digest=iv.runtime_digest,
        trainable_scope=tuple(names),
        payload=None,
        backend_reference={
            "format": "peft-lora-safetensors/1",
            "parent_sha256": selection["parent_sha256"],
            "adapter_sha256": digest(files),
            "files": files,
        },
        provenance=(iv.id, iv.training_data.sha256, selection["execution_id"]),
        verified_load_receipt=None,
    )
    require(
        _rss_bytes() <= iv.resources.memory_mib * 1024**2, "Measured process memory exceeded allocation"
    )
    receipt = dict(
        schema="catechism-local-learn-candidate/2",
        selection_sha256=pin,
        intervention_id=iv.id,
        episode=selection["episode"],
        responds_to_sha256=selection["responds_to_sha256"],
        author_id=packet["author_id"],
        owner_id=selection["owner_id"],
        execution_id=selection["execution_id"],
        parent_model_id=iv.parent_model_id,
        parent_sha256=selection["parent_sha256"],
        grants=packet["sources"],
        training_data_sha256=iv.training_data.sha256,
        protocol_sha256=iv.evaluation_spec_id[5:],
        adapter_sha256=digest(files),
        initial_adapter_tensor_sha256=initial,
        adapter_tensor_sha256=after,
        model_id=child.id,
        candidate=asdict(child),
        updates=len(losses),
        loss_by_update=losses,
        examples=len(rows),
        trained_examples=len(used),
        training_loss_contexts=write_loss_contexts(destination, rows, used, packet["tokenizer_sha256"]),
        selected_completion_tokens_seen=labels,
        wall_seconds=time.monotonic() - start,
        process_cpu_seconds=time.process_time(),
        peak_rss_bytes=_rss_bytes(),
        runtime=runtime(),
    )
    os.rename(partial, destination / "adapter")
    _record(destination / ".worker-result.json", receipt)
    return receipt


def _publish(path, raw):
    # Link only a complete fsynced original. A repeated execution cannot replace it.
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        temp.write(raw)
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _record(path, data):
    _publish(path, canonical_json(data))


def learn(parent, inputs, destination, *, selection_sha256):
    """Claim a fresh local run directory, run once in a separate interpreter, and return the checked candidate."""
    parent, inputs, destination = (
        Path(parent).resolve(),
        Path(inputs).resolve(),
        Path(destination).absolute(),
    )
    selection, iv = selected(inputs, selection_sha256)
    require(
        destination.parent.is_dir()
        and destination.parent.resolve() == destination.parent
        and not destination.is_relative_to(parent)
        and not destination.is_relative_to(inputs)
        and destination.name == selection["execution_id"],
        "Select a fresh output outside input snapshots",
    )
    destination.mkdir(mode=0o700)
    _record(
        destination / "intent.json",
        {"selection_sha256": selection_sha256, "execution_id": selection["execution_id"]},
    )
    source = str(Path(__file__).resolve().parents[2])
    script = (
        "import sys; sys.path.insert(0, sys.argv.pop(1)); from research_lab.backends.catechism_adapter_learn "
        "import _worker; from pathlib import Path; _worker(*(Path(x) for x in sys.argv[1:4]),sys.argv[4])"
    )
    # -I ignores user site and PYTHONPATH. Package identity is checked again inside the child.
    command = [
        sys.executable,
        "-I",
        "-B",
        "-c",
        script,
        source,
        str(parent),
        str(inputs),
        str(destination),
        selection_sha256,
    ]
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="catechism-local-worker-") as home:
            subprocess.run(
                command,
                check=True,
                timeout=iv.resources.timeout_seconds,
                env={
                    "PATH": os.defpath,
                    "HOME": home,
                    "HF_HOME": home,
                    "HF_HUB_OFFLINE": "1",
                    "TRANSFORMERS_OFFLINE": "1",
                    "TOKENIZERS_PARALLELISM": "false",
                    "HF_HUB_DISABLE_PROGRESS_BARS": "1",
                },
            )
    except (subprocess.SubprocessError, OSError) as exc:
        _record(
            destination / "failure.json",
            {
                "selection_sha256": selection_sha256,
                "reason": type(exc).__name__,
                "returncode": getattr(exc, "returncode", None),
                "wall_seconds": time.monotonic() - started,
            },
        )
        raise
    receipt = json.loads(read_original(destination / ".worker-result.json", 2 * 1024**2))
    require(
        receipt["selection_sha256"] == selection_sha256
        and receipt["execution_id"] == selection["execution_id"]
        and receipt["adapter_sha256"] == digest(reader.artifact_files(destination / "adapter", "adapter")),
        "Published candidate differs",
    )
    reader.check_loss_contexts(destination, receipt["training_loss_contexts"], set())
    _record(destination / "candidate.json", receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("parent", "inputs", "destination"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--selection-sha256", required=True)
    args = parser.parse_args()
    print(
        canonical_json(
            learn(args.parent, args.inputs, args.destination, selection_sha256=args.selection_sha256)
        ).decode()
    )


if __name__ == "__main__":
    main()
