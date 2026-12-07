"""tiny_revision_v1: numerical primitives, with no campaign or provider driver.

Pure ports of FreshOperator (exp006) and rollout/loss (exp005). Historical
modules are never imported. The only historical read is verified parent bytes.
Persistence returns bytes for the runtime's private artifact publisher.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import platform
from typing import Mapping

import numpy as np
import torch
from torch import nn
from torch.nn import functional as F

from research_lab.contracts import digest, require, require_digest
from .tiny_data import EvaluationSplit, TrainingSplit, array_identity

BACKEND = "tiny_revision_v1"
PARENT_MANIFEST_SHA = "629875cdb2f82d8221af1dab396bc1600a05ad2204f58b05427590db2c6f5d74"
PARENT_CHECKPOINT_SHA = "92ff35cb345c4655652a1bc6062669cd8e26d76a8290578346cb7d586c034ebd"
PARENT_SEED = 24092421
HEAD_SEED, SAMPLER_SEED = 26100811, 26100812
MAX_UPDATES, BATCH_SIZE, THREADS = 4096, 64, 2
CHECKPOINT_BOUNDARIES = (0, 2048, 4096)
OBJECTIVE = {"addressed_mse": .5, "unrelated_mse": .5, "detached_encoder_teacher_mse": 1.}
PROSPECTIVE_CRITERION = {"metric": "post_edit_mse", "split": "confirmation_short",
                         "arm": "residual", "comparison": "unchanged_parent",
                         "maximum_ratio": .75, "fixed_before_confirmation": True}


class FreshOperator(nn.Module):
    def __init__(self, arm: str):
        super().__init__()
        require(arm in {"dense", "residual"}, "Unknown tiny arm")
        self.arm = arm
        self.updater = (nn.Sequential(nn.Linear(26, 64), nn.Tanh(), nn.Linear(64, 16))
                        if arm == "dense" else
                        nn.Sequential(nn.Linear(24, 48), nn.Tanh(), nn.Linear(48, 32)))
        nn.init.zeros_(self.updater[2].weight)
        nn.init.zeros_(self.updater[2].bias)
        self.encoder = nn.Sequential(nn.Linear(16, 32), nn.Tanh(), nn.Linear(32, 16))
        self.reader = nn.Sequential(nn.Linear(16, 32), nn.Tanh(), nn.Linear(32, 16))

    def encode(self, snapshot):
        return self.encoder(snapshot.flatten(start_dim=-2))

    def read(self, state):
        return self.reader(state)

    def directions(self, state, source):
        require(self.arm == "residual", "Only residual has corrective matrices")
        address = F.one_hot(source, num_classes=8).to(state.dtype)
        return self.updater(torch.cat((state, address), dim=-1)).reshape(-1, 16, 2)

    def update(self, state, source, value):
        if self.arm == "dense":
            address = F.one_hot(source, num_classes=8).to(state.dtype)
            return state + self.updater(torch.cat((state, address, value), dim=-1))
        current = self.read(state).reshape(-1, 8, 2)[torch.arange(len(source)), source]
        # Frozen reader parameters intentionally retain the derivative wrt state.
        residual = value - current
        return state + torch.einsum("bij,bj->bi", self.directions(state, source), residual)


def freeze_representation(model: FreshOperator, training=True):
    for name, parameter in model.named_parameters():
        parameter.requires_grad_(training and name.startswith("updater."))
    return model.float().train() if training else model.double().eval()


def tensor_identity(state: Mapping[str, torch.Tensor]) -> str:
    return digest(array_identity({k: v.detach().cpu().numpy() for k, v in state.items()}))


def layout_identity(model: nn.Module) -> str:
    return digest({name: {"shape": list(p.shape), "dtype": str(p.dtype), "trainable": p.requires_grad}
                   for name, p in model.named_parameters()})


def frozen_identity(model: nn.Module) -> str:
    return tensor_identity({k: v for k, v in model.state_dict().items() if k.startswith(("encoder.", "reader."))})


def runtime_identity() -> dict:
    return {"python": platform.python_version(), "torch": str(torch.__version__), "numpy": np.__version__,
            "platform": platform.platform(), "machine": platform.machine(), "device": "cpu",
            "training_dtype": "float32", "evaluation_dtype": "float64", "threads": torch.get_num_threads(),
            "deterministic_algorithms": torch.are_deterministic_algorithms_enabled(),
            "torch_build_sha256": hashlib.sha256(torch.__config__.show().encode()).hexdigest(),
            "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in
                              (Path(__file__), Path(__file__).with_name("tiny_data.py"))}}


@dataclass(frozen=True)
class ParentTensors:
    state_dict: Mapping[str, torch.Tensor]
    checkpoint_sha256: str
    manifest_sha256: str
    tensor_digest: str

    def validate(self):
        require(self.checkpoint_sha256 == PARENT_CHECKPOINT_SHA and self.manifest_sha256 == PARENT_MANIFEST_SHA,
                "Unverified historical parent")
        require(self.tensor_digest == tensor_identity(self.state_dict), "Parent tensors changed")


def load_parent(manifest_path: str | Path) -> ParentTensors:
    """Read/hash manifest and checkpoint before any torch tensor extraction."""
    manifest_path = Path(manifest_path)
    manifest_bytes = manifest_path.read_bytes()
    require(hashlib.sha256(manifest_bytes).hexdigest() == PARENT_MANIFEST_SHA, "Parent manifest hash mismatch")
    manifest = json.loads(manifest_bytes)
    records = [r for r in manifest["models"] if r["seed"] == PARENT_SEED]
    require(len(records) == 1, "Parent seed must identify exactly one model")
    record = records[0]
    require(record["checkpoint"] == f"seed-{PARENT_SEED}-checkpoint.pt", "Unexpected parent filename")
    require(record["checkpoint_sha256"] == PARENT_CHECKPOINT_SHA, "Parent checkpoint binding mismatch")
    blob = (manifest_path.parent / record["checkpoint"]).read_bytes()
    require(hashlib.sha256(blob).hexdigest() == PARENT_CHECKPOINT_SHA, "Parent checkpoint hash mismatch")
    stored = torch.load(io.BytesIO(blob), map_location="cpu", weights_only=True)
    require(stored["seed"] == PARENT_SEED and stored["updates_completed"] == 2000, "Incomplete parent")
    state = {key: value.detach().clone() for key, value in stored["state_dict"].items()}
    require(all(v.dtype == torch.float32 and torch.isfinite(v).all() for v in state.values()), "Invalid parent tensors")
    return ParentTensors(state, PARENT_CHECKPOINT_SHA, PARENT_MANIFEST_SHA, tensor_identity(state))


def _construct(arm):
    # No ambient RNG is used or changed; both arms reset to the same head seed.
    with torch.random.fork_rng(devices=[]):
        torch.manual_seed(HEAD_SEED)
        model = FreshOperator(arm)
        used_rng = torch.get_rng_state().clone()
    return freeze_representation(model), used_rng


def _optimizer(model, lr):
    return torch.optim.Adam(model.updater.parameters(), lr=lr, betas=(.9, .999), eps=1e-8,
                            weight_decay=0., amsgrad=False, foreach=False, fused=False)


def _inputs(data, dtype=torch.float32):
    return {key: torch.from_numpy(value.copy()).to(dtype=dtype) if value.dtype.kind == "f"
            else torch.from_numpy(value.copy()) for key, value in data.items()}


def rollout(model, initial_state, ids, values, valid):
    state = initial_state
    states, reads = [state], [model.read(state)]
    for step in range(ids.shape[1]):
        candidate = model.update(state, ids[:, step].clamp(min=0), values[:, step])
        state = torch.where(valid[:, step + 1, None], candidate, state)
        states.append(state); reads.append(model.read(state))
    return torch.stack(states, dim=1), torch.stack(reads, dim=1)


def losses(states, reads, data, teacher):
    require(not teacher.requires_grad, "Teacher must be detached")
    valid, source = data["valid"][:, 1:], data["ids"][:, :, None]
    same = torch.arange(16)[None, None, :] // 2 == source
    addressed, unrelated = same & valid[:, :, None], (~same) & valid[:, :, None]
    require(bool(addressed.any() and unrelated.any()), "Missing loss denominators")
    gold = data["gold"][:, 1:].flatten(start_dim=2)
    target_loss = (reads[:, 1:][addressed] - gold[addressed]).square().mean()
    unrelated_loss = (reads[:, 1:][unrelated] - gold[unrelated]).square().mean()
    latent_loss = (states[:, 1:][valid] - teacher[:, 1:][valid]).square().mean()
    total = .5 * target_loss + .5 * unrelated_loss + latent_loss
    return total, {"addressed_mse": target_loss, "unrelated_mse": unrelated_loss, "latent_mse": latent_loss}


@dataclass
class TinySession:
    model: FreshOperator
    optimizer: torch.optim.Optimizer
    sampler: torch.Generator
    initialization_rng_state: torch.Tensor
    training_split: TrainingSplit
    binding: dict
    frozen_digest: str
    completed_updates: int = 0
    sampler_cursor: int = 0
    batch_chain_digest: str = "0" * 64
    last_batch: tuple[int, ...] = ()

    @property
    def binding_digest(self):
        return digest(self.binding)


def initialize(parent: ParentTensors, training_split: TrainingSplit, *, arm: str,
               plan_digest: str, intervention_id: str, parent_model_id: str) -> TinySession:
    require(isinstance(training_split, TrainingSplit), "Trainer requires TrainingSplit capability")
    training_split.validate(); parent.validate(); require_digest(plan_digest)
    require(bool(intervention_id and parent_model_id), "Plan and parent model identities required")
    torch.set_num_threads(THREADS)
    model, used_rng = _construct(arm)
    for name in ("encoder", "reader"):
        getattr(model, name).load_state_dict({k[len(name) + 1:]: v for k, v in parent.state_dict.items()
                                             if k.startswith(name + ".")})
    require(sum(p.numel() for p in model.parameters()) == 4912, "Wrong total parameter count")
    require(sum(p.numel() for p in model.parameters() if p.requires_grad) == 2768, "Wrong trainable parameter count")
    binding = {"backend": BACKEND, "schema_version": 1, "arm": arm, "plan_digest": plan_digest,
               "intervention_id": intervention_id, "parent_model_id": parent_model_id,
               "parent_checkpoint_sha256": parent.checkpoint_sha256, "parent_tensor_digest": parent.tensor_digest,
               "parent_manifest_sha256": parent.manifest_sha256, "training_data_digest": training_split.identity,
               "frozen_representation_digest": frozen_identity(model),
               "layout_digest": layout_identity(model), "runtime_digest": digest(runtime_identity()),
               "head_seed": HEAD_SEED, "sampler_seed": SAMPLER_SEED, "batch_size": BATCH_SIZE,
               "objective": deepcopy(OBJECTIVE), "optimizer_policy": "continue", "learning_rate": .001,
               "max_updates": MAX_UPDATES, "sampler_start_cursor": 0,
               "optimizer": {"type": "Adam", "betas": [.9, .999], "eps": 1e-8, "weight_decay": 0.,
                             "amsgrad": False, "foreach": False, "fused": False}}
    return TinySession(model, _optimizer(model, .001), torch.Generator().manual_seed(SAMPLER_SEED),
                       used_rng, training_split, binding, frozen_identity(model))


def validate(session: TinySession, *, validate_data=True):
    require(isinstance(session.training_split, TrainingSplit), "Training capability required")
    if validate_data:
        session.training_split.validate()
    binding = session.binding
    require(binding["backend"] == BACKEND and binding["schema_version"] == 1, "Unknown checkpoint backend/schema")
    require(binding["runtime_digest"] == digest(runtime_identity()), "Runtime binding changed")
    require(binding["layout_digest"] == layout_identity(session.model), "Tensor layout/trainable scope changed")
    require(binding["training_data_digest"] == session.training_split.identity, "Training split changed")
    require(binding["arm"] == session.model.arm, "Arm binding changed")
    require(binding["objective"] == OBJECTIVE, "Objective changed")
    require(binding["optimizer"] == {"type": "Adam", "betas": [.9, .999], "eps": 1e-8, "weight_decay": 0.,
                                     "amsgrad": False, "foreach": False, "fused": False}, "Optimizer binding changed")
    if binding["optimizer_policy"] == "continue":
        require(binding["learning_rate"] == .001 and binding["max_updates"] == MAX_UPDATES
                and binding["sampler_start_cursor"] == 0, "Continuation plan changed")
    else:
        require(binding["optimizer_policy"] == "reset_for_new_intervention"
                and binding["learning_rate"] in {.001, .0005} and binding["max_updates"] == 8
                and binding["parent_completed_updates"] == 2048
                and binding["sampler_start_cursor"] == 2048 * BATCH_SIZE, "Reset intervention plan changed")
    require(0 <= session.completed_updates <= binding["max_updates"], "Invalid update boundary")
    require(session.sampler_cursor == binding["sampler_start_cursor"] + session.completed_updates * BATCH_SIZE,
            "Sampler cursor does not match completed updates")
    require(binding["batch_size"] == BATCH_SIZE and binding["head_seed"] == HEAD_SEED and binding["sampler_seed"] == SAMPLER_SEED,
            "Randomization or batch plan changed")
    replay = torch.Generator().manual_seed(SAMPLER_SEED)
    replay_chain, last_batch = "0" * 64, ()
    for _ in range(session.sampler_cursor // BATCH_SIZE):
        rows = torch.randint(len(session.training_split.arrays["snapshots"]), (BATCH_SIZE,), generator=replay)
        replay_chain = hashlib.sha256(bytes.fromhex(replay_chain) + rows.numpy().astype("<i8").tobytes()).hexdigest()
        last_batch = tuple(rows.tolist())
    require(torch.equal(replay.get_state(), session.sampler.get_state()), "Sampler RNG disagrees with completed cursor")
    require(replay_chain == session.batch_chain_digest, "Batch sequence disagrees with completed cursor")
    require(session.last_batch == (last_batch if session.completed_updates else ()), "Last batch disagrees with completed cursor")
    require(binding["frozen_representation_digest"] == session.frozen_digest == frozen_identity(session.model),
            "Frozen representation changed from authorized parent binding")
    require(all(p.device.type == "cpu" and p.dtype == torch.float32 and torch.isfinite(p).all()
                for p in session.model.parameters()), "Model must be finite CPU FP32")
    groups = session.optimizer.param_groups
    require(len(groups) == 1, "Unexpected optimizer groups")
    group = groups[0]
    require([id(p) for p in group["params"]] == [id(p) for p in session.model.updater.parameters()],
            "Optimizer trainable scope changed")
    require(group["lr"] == binding["learning_rate"] and group["betas"] == (.9, .999) and group["eps"] == 1e-8
            and group["weight_decay"] == 0. and not group["amsgrad"] and group["foreach"] is False
            and group["fused"] is False, "Optimizer configuration changed")
    for parameter in group["params"]:
        state = session.optimizer.state.get(parameter, {})
        if session.completed_updates == 0:
            require(not state, "Initial optimizer must be empty")
        else:
            require(set(state) == {"step", "exp_avg", "exp_avg_sq"}, "Incomplete Adam state")
            require(state["step"].item() == session.completed_updates, "Adam step disagrees with checkpoint boundary")
            require(state["exp_avg"].shape == parameter.shape and state["exp_avg_sq"].shape == parameter.shape,
                    "Adam moment layout mismatch")
            require(all(v.dtype == torch.float32 and v.device.type == "cpu" for v in state.values()),
                    "Adam state must be CPU FP32")
            require(all(torch.isfinite(v).all() for v in state.values()), "Nonfinite Adam state")


def peek_next_batch(session: TinySession) -> torch.Tensor:
    generator = torch.Generator()
    generator.set_state(session.sampler.get_state())
    return torch.randint(len(session.training_split.arrays["snapshots"]), (BATCH_SIZE,), generator=generator)


def train_slice(session: TinySession, updates: int) -> dict:
    validate(session)
    require(type(updates) is int and 0 < updates <= session.binding["max_updates"] - session.completed_updates,
            "Training slice exceeds intervention bound")
    if session.binding["optimizer_policy"] == "continue":
        next_boundary = next(n for n in CHECKPOINT_BOUNDARIES if n > session.completed_updates)
        require(session.completed_updates + updates <= next_boundary, "Slice must stop at checkpoint boundary")
    inputs = _inputs(session.training_split.arrays)
    with torch.no_grad():
        teacher = session.model.encode(inputs["gold"]).detach()
    history = []
    for _ in range(updates):
        rows = torch.randint(len(inputs["snapshots"]), (BATCH_SIZE,), generator=session.sampler)
        batch = {key: value[rows] for key, value in inputs.items()}
        session.optimizer.zero_grad(set_to_none=True)
        states, reads = rollout(session.model, session.model.encode(batch["snapshots"]),
                                batch["ids"], batch["values"], batch["valid"])
        loss, parts = losses(states, reads, batch, teacher[rows])
        require(bool(torch.isfinite(loss)), "Nonfinite training loss")
        loss.backward()
        require(all(p.grad is None or torch.isfinite(p.grad).all() for p in session.model.parameters()),
                "Nonfinite training gradient")
        require(all(p.grad is None for p in (*session.model.encoder.parameters(), *session.model.reader.parameters())),
                "Gradient entered frozen representation")
        session.optimizer.step()
        session.completed_updates += 1; session.sampler_cursor += BATCH_SIZE
        session.last_batch = tuple(rows.tolist())
        session.batch_chain_digest = hashlib.sha256(bytes.fromhex(session.batch_chain_digest) +
                                                   rows.numpy().astype("<i8").tobytes()).hexdigest()
        history.append({"total": loss.item(), **{k: v.item() for k, v in parts.items()}})
    validate(session, validate_data=False)
    return {"completed_updates": session.completed_updates, "sampler_cursor": session.sampler_cursor,
            "batch_chain_digest": session.batch_chain_digest, "losses": history}


def save(session: TinySession) -> bytes:
    """Serialize complete private state; runtime publishes it atomically by hash."""
    validate(session)
    payload = {"binding": deepcopy(session.binding), "binding_digest": session.binding_digest,
               "model_state": session.model.state_dict(), "optimizer_state": session.optimizer.state_dict(),
               "initialization_rng_state": session.initialization_rng_state,
               "sampler_rng_state": session.sampler.get_state(), "sampler_cursor": session.sampler_cursor,
               "completed_updates": session.completed_updates, "frozen_digest": session.frozen_digest,
               "batch_chain_digest": session.batch_chain_digest, "last_batch": list(session.last_batch),
               "model_tensor_digest": tensor_identity(session.model.state_dict()),
               "used_rngs": ["torch_cpu_head_initialization", "torch_cpu_dedicated_sampler"],
               "unused_rngs": ["python_random", "numpy_training", "cuda"]}
    stream = io.BytesIO(); torch.save(payload, stream)
    return stream.getvalue()


def restore(blob: bytes, *, expected_sha256: str, expected_binding: Mapping,
            training_split: TrainingSplit) -> TinySession:
    require_digest(expected_sha256)
    require(hashlib.sha256(blob).hexdigest() == expected_sha256, "Checkpoint bytes hash mismatch")
    require(isinstance(training_split, TrainingSplit), "Trainer requires TrainingSplit capability")
    training_split.validate()
    payload = torch.load(io.BytesIO(blob), map_location="cpu", weights_only=True)
    require(payload["binding"] == dict(expected_binding), "Checkpoint binding mismatch")
    require(payload["binding_digest"] == digest(expected_binding), "Checkpoint binding digest mismatch")
    require(payload["used_rngs"] == ["torch_cpu_head_initialization", "torch_cpu_dedicated_sampler"], "Unknown used RNGs")
    torch.set_num_threads(THREADS)
    require(expected_binding["runtime_digest"] == digest(runtime_identity()), "Restore runtime differs")
    model, used_rng = _construct(expected_binding["arm"])
    require(torch.equal(used_rng, payload["initialization_rng_state"]), "Initialization RNG binding changed")
    model.load_state_dict(payload["model_state"], strict=True)
    require(payload["model_tensor_digest"] == tensor_identity(model.state_dict()), "Model tensor digest mismatch")
    optimizer = _optimizer(model, expected_binding["learning_rate"])
    optimizer.load_state_dict(payload["optimizer_state"])
    sampler = torch.Generator(); sampler.set_state(payload["sampler_rng_state"])
    session = TinySession(model, optimizer, sampler, used_rng, training_split, deepcopy(payload["binding"]),
                          payload["frozen_digest"], payload["completed_updates"], payload["sampler_cursor"],
                          payload["batch_chain_digest"], tuple(payload["last_batch"]))
    validate(session)
    return session


def fork_reset_optimizer(source: TinySession, *, checkpoint_sha256: str, plan_digest: str,
                         intervention_id: str, parent_model_id: str, learning_rate: float) -> TinySession:
    """New 8-update intervention from 2048; never labeled continuation."""
    validate(source); require_digest(checkpoint_sha256); require_digest(plan_digest)
    require(source.completed_updates == 2048 and source.binding["optimizer_policy"] == "continue",
            "Reset forks require the update-2048 continuation checkpoint")
    require(learning_rate in {.001, .0005}, "Unbound reset learning rate")
    require(intervention_id != source.binding["intervention_id"] and bool(intervention_id and parent_model_id)
            and parent_model_id != source.binding["parent_model_id"],
            "Reset requires a new intervention and parent model")
    require(plan_digest != source.binding["plan_digest"], "Reset requires a new bound plan")
    require(hashlib.sha256(save(source)).hexdigest() == checkpoint_sha256, "Reset source checkpoint hash mismatch")
    binding = deepcopy(source.binding)
    binding.update(plan_digest=plan_digest, intervention_id=intervention_id, parent_model_id=parent_model_id,
                   parent_checkpoint_sha256=checkpoint_sha256, parent_tensor_digest=tensor_identity(source.model.state_dict()),
                   optimizer_policy="reset_for_new_intervention", learning_rate=learning_rate, max_updates=8,
                   sampler_start_cursor=source.sampler_cursor, parent_completed_updates=2048)
    model = deepcopy(source.model)
    for p in model.parameters():
        p.grad = None
    generator = torch.Generator(); generator.set_state(source.sampler.get_state())
    fork = TinySession(model, _optimizer(model, learning_rate), generator, source.initialization_rng_state.clone(),
                       source.training_split, binding, source.frozen_digest, sampler_cursor=source.sampler_cursor,
                       batch_chain_digest=source.batch_chain_digest)
    validate(fork)
    return fork


def evaluate(model: TinySession | ParentTensors, split: EvaluationSplit) -> dict:
    """FP64 evaluator only; receives a coordinator-scoped evaluation split."""
    require(isinstance(split, EvaluationSplit), "Evaluator requires EvaluationSplit capability")
    split.validate(); torch.set_num_threads(THREADS)
    if isinstance(model, TinySession):
        validate(model)
        evaluated = freeze_representation(deepcopy(model.model), False)
        model_digest = tensor_identity(model.model.state_dict())
    else:
        require(isinstance(model, ParentTensors), "Unknown model source")
        model.validate()
        evaluated, _ = _construct("dense")
        evaluated.load_state_dict(model.state_dict)
        freeze_representation(evaluated, False)
        model_digest = model.tensor_digest
    inputs = _inputs(split.arrays, torch.float64)
    with torch.no_grad():
        _, reads = rollout(evaluated, evaluated.encode(inputs["snapshots"]), inputs["ids"], inputs["values"], inputs["valid"])
    require(bool(torch.isfinite(reads).all()), "Nonfinite evaluation predictions")
    errors = reads.reshape(*reads.shape[:2], 8, 2) - inputs["gold"]
    valid = inputs["valid"][:, 1:]
    post = errors[:, 1:]
    addressed = (torch.arange(8)[None, None, :] == inputs["ids"][:, :, None]) & valid[:, :, None]
    unrelated = (~(torch.arange(8)[None, None, :] == inputs["ids"][:, :, None])) & valid[:, :, None]
    metrics = {"post_edit_mse": post[valid].square().mean().item(),
               "addressed_mse": post[addressed].square().mean().item(),
               "unrelated_mse": post[unrelated].square().mean().item(),
               "overall_mse": errors[inputs["valid"]].square().mean().item()}
    if split.name == "composition":
        from .tiny_data import GROUPS
        for index, name in enumerate(GROUPS):
            mask = valid & (inputs["groups"][:, None] == index)
            metrics[f"{name}_post_edit_mse"] = post[mask].square().mean().item()
    return {"backend": BACKEND, "model_tensor_digest": model_digest, "data_digest": split.identity,
            "split": split.name, "dtype": "float64", "metrics": metrics,
            "raw_predictions": reads.numpy(), "world_count": len(reads),
            "valid_post_edit_scalars": int(valid.sum()) * 16,
            "limitations": ["Synthetic bounded source-overwrite worlds; no general capability claim.",
                            "Confirmation isolation requires coordinator-scoped workers; Python types are not a sandbox."]}
