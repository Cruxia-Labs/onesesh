"""Whole-episode DDP with actual global target-token normalization.

Only partitioning and finite-check helpers are reused from the historical leg.
Its three objective names/weights are NOT used. An update is one complete global
episode batch on either one or two processes, never padded or duplicated. The
default DDP reducer averages gradients, so each rank differentiates
``world_size * local_loss_sum / global_target_tokens``.

Initialize the caller's process group with a finite timeout. Launch processes
under a supervisor such as torchrun that aborts peers if a rank exits. An RPC or
collective failure must abort this update/job, not trigger a local retry.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass

import torch
import torch.distributed as dist
from torch import nn
from torch.nn.parallel import DistributedDataParallel

from .experience import Episode
from .training import compile_episode, episode_loss, make_optimizer


from .distributed_helpers import partition_update, assert_finite_collective


def _active() -> bool:
    return dist.is_available() and dist.is_initialized()


def _collective_error(error, *, phase: str, device, group=None):
    flag = torch.tensor([int(error is not None)], dtype=torch.int64, device=device)
    if _active():
        dist.all_reduce(flag, op=dist.ReduceOp.MAX, group=group)
    if flag.item():
        raise ValueError(f"{phase} failed on at least one rank; abort update") from error


@dataclass(frozen=True)
class GlobalTokens:
    target_tokens: int
    world_size: int

    def normalize(self, local_loss_sum: torch.Tensor) -> torch.Tensor:
        if not isinstance(local_loss_sum, torch.Tensor) or local_loss_sum.ndim != 0:
            raise ValueError("scalar local summed loss required")
        return local_loss_sum * (self.world_size / self.target_tokens)


def global_token_count(local_target_tokens: int, *, device="cpu", group=None) -> GlobalTokens:
    valid = type(local_target_tokens) is int and 0 <= local_target_tokens <= 10**12
    _collective_error(None if valid else ValueError("invalid local target count"),
                      phase="target count validation", device=device, group=group)
    value = torch.tensor([local_target_tokens], dtype=torch.int64, device=device)
    if _active():
        dist.all_reduce(value, op=dist.ReduceOp.SUM, group=group)
    if value.item() <= 0:
        raise ValueError("global update has no target tokens")
    return GlobalTokens(int(value.item()), dist.get_world_size(group) if _active() else 1)


class EpisodeBatchModule(nn.Module):
    """One DDP forward encloses every conditional call in local trajectories."""

    def __init__(self, model, adapter, *, arm, eos_id, max_output_tokens):
        super().__init__()
        self.model, self.adapter = model, adapter
        self.arm, self.eos_id, self.max_output_tokens = arm, eos_id, max_output_tokens
        self.last_receipts = []

    def forward(self, episodes):
        if not episodes:
            raise ValueError("global partition must supply an episode to each rank")
        self.last_receipts = []
        losses = []
        for episode in episodes:
            result = episode_loss(self.model, self.adapter, episode, arm=self.arm,
                                  eos_id=self.eos_id, max_output_tokens=self.max_output_tokens)
            losses.append(result.loss_sum)
            self.last_receipts.append(result.receipt)
        # Return only the loss graph, not retained states. That lets DDP discover
        # unused parameters from the actual objective, not diagnostic tensors.
        return torch.stack(losses).sum()


class DistributedEpisodeTrainer:
    def __init__(self, model, adapter, *, arm, eos_id, max_output_tokens=64,
                 bf16=True, group=None):
        if arm not in {"native", "experience_text"}:
            raise ValueError("whole-episode DDP supports the two experience-supervised arms")
        self.model, self.adapter, self.group = model, adapter, group
        self.arm, self.eos_id, self.max_output_tokens, self.bf16 = arm, eos_id, max_output_tokens, bf16
        self.rank = dist.get_rank(group) if _active() else 0
        self.world_size = dist.get_world_size(group) if _active() else 1
        if self.world_size not in (1, 2):
            raise ValueError("only measured one/two-process configurations are supported")
        self.batch_module = EpisodeBatchModule(model, adapter, arm=arm, eos_id=eos_id,
                                               max_output_tokens=max_output_tokens)
        self.runner = self.batch_module
        if _active():
            device_ids = [model.device.index] if model.device.type == "cuda" else None
            self.runner = DistributedDataParallel(self.batch_module, device_ids=device_ids,
                                                  process_group=group, find_unused_parameters=True,
                                                  broadcast_buffers=False)
        self.optimizer = make_optimizer(model, arm=arm)
        self.step = 0
        self._ready_to_step = False

    def _preflight(self, global_episodes):
        error = None
        local_episodes, ids, local_tokens = (), (), 0
        try:
            if (not isinstance(global_episodes, (list, tuple)) or not global_episodes
                    or any(type(episode) is not Episode for episode in global_episodes)):
                raise ValueError("explicit complete global episode batch required")
            ids = tuple(episode.episode_id for episode in global_episodes)
            if len(set(ids)) != len(ids):
                raise ValueError("duplicate global episode identities")
            partitions = partition_update(ids, self.world_size)
            by_id = dict(zip(ids, global_episodes))
            local_episodes = tuple(by_id[identity] for identity in partitions[self.rank])
            for episode in local_episodes:
                queries = compile_episode(self.adapter, episode, eos_id=self.eos_id,
                                          max_output_tokens=self.max_output_tokens)
                for query in queries:
                    self.adapter._model_contract(self.model, query.inputs)
                    local_tokens += len(query.target_tokens)
        except Exception as exc:
            error = exc
        _collective_error(error, phase="global episode preflight", device=self.model.device, group=self.group)
        if _active():
            # Every rank must start from the same immutable global work list.
            identities = [None] * self.world_size
            dist.all_gather_object(identities, (ids, self.arm, self.adapter.policy_identity,
                                               self.eos_id, self.max_output_tokens, self.bf16), group=self.group)
            if any(value != identities[0] for value in identities):
                raise ValueError("rank work/config identities disagree; abort update")
        counts = global_token_count(local_tokens, device=self.model.device, group=self.group)
        return local_episodes, ids, local_tokens, counts

    def accumulate_gradients(self, global_episodes):
        """One global batch; caller calls apply_step only after successful return."""
        _collective_error(ValueError("previous global update awaits apply_step") if self._ready_to_step else None,
                          phase="episode optimizer boundary", device=self.model.device, group=self.group)
        self.optimizer.zero_grad(set_to_none=True)
        local_episodes, ids, local_tokens, counts = self._preflight(global_episodes)
        self.model.train()
        context = torch.autocast(self.model.device.type, dtype=torch.bfloat16) if self.bf16 else nullcontext()
        error = None
        local_sum = None
        try:
            with context:
                local_sum = self.runner(local_episodes)
        except Exception as exc:
            error = exc
        _collective_error(error, phase="episode forward", device=self.model.device, group=self.group)
        assert_finite_collective(local_sum, group=self.group)
        counts.normalize(local_sum).backward()
        # Backward failures are fatal; supervisor/process-group timeout handles
        # lost ranks. Do not retry this DDP reducer after a partial backward.
        total_loss = local_sum.detach().float().clone()
        if _active():
            dist.all_reduce(total_loss, op=dist.ReduceOp.SUM, group=self.group)
        assert_finite_collective(total_loss, group=self.group)
        self._ready_to_step = True
        return dict(world_size=self.world_size, rank=self.rank, global_episodes=len(ids),
                    global_episode_ids=list(ids), local_episode_ids=[e.episode_id for e in local_episodes],
                    local_supervised_tokens=local_tokens, global_supervised_tokens=counts.target_tokens,
                    local_loss_sum=float(local_sum.detach()), global_loss_sum=float(total_loss),
                    global_loss_mean=float(total_loss / counts.target_tokens),
                    gradient_normalization="default DDP mean: world_size * local_sum / global_actual_target_tokens",
                    padding_duplicates=0, ddp_outer_forward_calls=1,
                    episode_receipts=list(self.batch_module.last_receipts),
                    optimizer_steps_within_unroll=0, gradient_truncation="none_within_episode")

    def apply_step(self):
        _collective_error(None if self._ready_to_step else ValueError("no complete accumulated update"),
                          phase="optimizer boundary", device=self.model.device, group=self.group)
        parameters = [parameter for group in self.optimizer.param_groups for parameter in group["params"]]
        norm = torch.nn.utils.clip_grad_norm_(parameters, 1.0, error_if_nonfinite=False)
        assert_finite_collective(norm, group=self.group)
        error = None
        try:
            self.optimizer.step()
        except Exception as exc:
            error = exc
        self._ready_to_step = False
        _collective_error(error, phase="optimizer step", device=self.model.device, group=self.group)
        self.step += 1
        return dict(optimizer_steps=self.step, gradient_clip=1.0,
                    gradient_norm_before_clip=float(norm), retained_state="invalidated")

    def training_step(self, global_episodes):
        receipt = self.accumulate_gradients(global_episodes)
        receipt.update(self.apply_step())
        return receipt
