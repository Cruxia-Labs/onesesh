"""Thin full-vocabulary experience objective and episode-boundary optimizer step.

Targets remain outside preparation/update inputs. Teacher forcing appends only
previous target tokens to the complete permitted decoder prefix; causal logits
at the final prefix position predict the FIRST target token. No generated output
or withheld label is silently promoted to an observation for later questions.

This is a local learning-path implementation, not a frozen research mixture,
distributed trainer, dataset admission certificate, or performance result.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any

import torch
from torch.nn import functional as F

from .experience import Episode
from .input_adapter import AdaptedInput, InputAdapter, RetainedState


OBJECTIVE_VERSION = "full-vocabulary-experience-continuation-v1"
ANSWER_SEPARATOR = "\nAnswer:"  # Frozen adapter policy; compile fails if it changes.
TARGET_PREFIX = " "
QUERY_ORDER = "stable_after_event_then_original_order"
ARMS = {"native", "experience_text", "source_continuation"}


@dataclass(frozen=True)
class SupervisedQuestion:
    request_id: str
    after_event: int
    original_index: int
    inputs: AdaptedInput
    target_tokens: tuple[int, ...]  # Includes one explicit EOS.

    @property
    def decoder_input_tokens(self) -> tuple[int, ...]:
        return self.inputs.decoder_tokens + self.target_tokens[:-1]

    @property
    def first_prediction_position(self) -> int:
        return len(self.inputs.decoder_tokens) - 1


@dataclass
class LossResult:
    loss_sum: torch.Tensor
    supervised_tokens: int
    receipt: dict[str, Any]
    retained_state: RetainedState | None = None

    @property
    def loss_mean(self) -> torch.Tensor:
        return self.loss_sum / self.supervised_tokens


def _token_tuple(tokens, vocab_size: int, *, minimum: int = 1) -> tuple[int, ...]:
    if (not isinstance(tokens, (list, tuple)) or len(tokens) < minimum
            or any(type(token) is not int or not 0 <= token < vocab_size for token in tokens)):
        raise ValueError("complete valid token sequence required")
    return tuple(tokens)


def compile_episode(adapter: InputAdapter, episode: Episode, *, eos_id: int,
                    max_output_tokens: int = 64) -> tuple[SupervisedQuestion, ...]:
    """Admission is performed for ALL queries before neural computation begins.

    Output allowance is a fixed policy, not inferred from the gold answer length.
    Targets are separately tokenized continuations with one leading space; input
    tokens are never retokenized together with the target. EOS counts as a target.
    """
    if type(episode) is not Episode or not episode.questions:
        raise ValueError("a supervised episode requires at least one question")
    if type(eos_id) is not int or not 0 <= eos_id < adapter.limits.vocab_size:
        raise ValueError("explicit valid EOS token ID required")
    if type(max_output_tokens) is not int or max_output_tokens < 2:
        raise ValueError("reserve room for a nonempty answer and EOS")
    outcomes = {outcome.request_id: outcome for outcome in episode.outcomes}
    result = []
    for original_index, question in sorted(enumerate(episode.questions), key=lambda item: item[1].after_event):
        packet = episode.inference_view(question.request_id)
        inputs = adapter.compile(packet, reserved_output_tokens=max_output_tokens)
        if inputs.decoder_text != packet.serialize() + ANSWER_SEPARATOR:
            raise ValueError("answer separator/input policy changed without an objective revision")
        answer_tokens = _token_tuple(adapter.tokenizer.encode(TARGET_PREFIX + outcomes[question.request_id].value,
                                                              add_special_tokens=False, truncation=False),
                                    adapter.limits.vocab_size)
        if eos_id in answer_tokens:
            raise ValueError("answer must not contain an internal EOS token")
        targets = answer_tokens + (eos_id,)
        if len(targets) > max_output_tokens:
            raise ValueError("complete answer plus EOS exceeds frozen output allowance")
        if len(inputs.decoder_tokens) + len(targets) > adapter.limits.max_context:
            raise ValueError("complete decoder prefix plus targets exceeds context")
        result.append(SupervisedQuestion(question.request_id, question.after_event, original_index, inputs, targets))
    return tuple(result)


def _teacher_loss(logits: torch.Tensor, query: SupervisedQuestion, vocab_size: int) -> torch.Tensor:
    expected = (1, len(query.decoder_input_tokens), vocab_size)
    if tuple(logits.shape) != expected:
        raise ValueError(f"decoder logits {tuple(logits.shape)} do not match expected {expected}")
    start = query.first_prediction_position
    selected = logits[0, start:start + len(query.target_tokens), :]
    labels = torch.tensor(query.target_tokens, dtype=torch.long, device=selected.device)
    return F.cross_entropy(selected.float(), labels, reduction="sum")


def episode_loss(model, adapter: InputAdapter, episode: Episode, *, arm: str,
                 eos_id: int, max_output_tokens: int = 64, access: str = "both") -> LossResult:
    """One full differentiable trajectory, no detach and no optimizer updates.

    The caller backpropagates once after the episode (or accumulates across whole
    episodes). Cached features must be rebuilt after any weight update. Text uses
    the exact same complete decoder input but incurs no native-state encoding.
    """
    if arm not in {"native", "experience_text"}:
        raise ValueError("use source_continuation_loss for the distinct source-only objective")
    if access not in {"both", "source", "dynamic", "disabled"}:
        raise ValueError("unknown state access mode")
    queries = compile_episode(adapter, episode, eos_id=eos_id, max_output_tokens=max_output_tokens)
    for query in queries:
        adapter._model_contract(model, query.inputs)
    retained = None
    losses = []
    versions_before = model.versions()
    for query in queries:
        if model.versions() != versions_before:
            raise ValueError("weights changed within an unrolled episode")
        tokens = query.decoder_input_tokens
        if arm == "native":
            retained = (adapter.prepare(model, query.inputs) if retained is None
                        else adapter.advance(model, retained, query.inputs))
            logits = model.logits(retained.state, tokens, access=access)
        else:
            ids = torch.tensor([tokens], dtype=torch.long, device=model.device)
            logits = model.backbone(input_ids=ids, use_cache=False).logits
        losses.append(_teacher_loss(logits, query, adapter.limits.vocab_size))
    if model.versions() != versions_before:
        raise ValueError("weights changed within an unrolled episode")
    target_tokens = sum(len(query.target_tokens) for query in queries)
    receipt = dict(objective=OBJECTIVE_VERSION, arm=arm, access=access if arm == "native" else "no_native_state",
                   normalization="sum_full_vocabulary_cross_entropy / actual_target_tokens_including_eos",
                   decisions=len(queries), supervised_target_tokens=target_tokens,
                   supervised_answer_tokens=target_tokens - len(queries), supervised_eos_tokens=len(queries),
                   decoder_forward_calls=len(queries),
                   decoder_input_tokens=sum(len(query.decoder_input_tokens) for query in queries),
                   permitted_prefix_tokens=sum(len(query.inputs.decoder_tokens) for query in queries),
                   teacher_forced_previous_target_tokens=sum(len(query.target_tokens) - 1 for query in queries),
                   max_output_tokens=max_output_tokens, query_order_policy=QUERY_ORDER,
                   original_request_order=[question.request_id for question in episode.questions],
                   executed_request_order=[query.request_id for query in queries],
                   executed_cutoffs=[query.after_event for query in queries],
                   query_order_changed=[query.original_index for query in queries] != list(range(len(queries))),
                   prepared_states=1 if arm == "native" else 0,
                   unrolled_observations=queries[-1].after_event if arm == "native" else 0,
                   maximum_observed_cutoff=queries[-1].after_event, gradient_truncation="none_within_episode",
                   optimizer_steps_within_episode=0, input_policy_identity=adapter.policy_identity,
                   episode_id=episode.episode_id, world_id=episode.world.world_id,
                   source_encoding_forward_calls=0, relational_forward_calls=0,
                   source_encoding_real_tokens=0, source_encoding_padded_tokens=0)
    if retained is not None:
        receipt["state_receipt"] = model.receipt(retained.state)
        receipt["source_encoding_forward_calls"] = retained.state.source_calls
        receipt["relational_forward_calls"] = retained.state.relational_calls
        final_inputs = queries[-1].inputs
        node_lengths = [len(node.tokens) for node in final_inputs.nodes]
        event_tokens = sum(len(event.tokens) for event in final_inputs.observations)
        receipt["source_encoding_real_tokens"] = sum(node_lengths) + event_tokens
        receipt["source_encoding_padded_tokens"] = len(node_lengths) * max(node_lengths) + event_tokens
    return LossResult(torch.stack(losses).sum(), target_tokens, receipt, retained)


def source_continuation_loss(model, source_tokens) -> LossResult:
    """Ordinary full-vocabulary source next-token loss, with no task-answer labels.

    The data-treatment control uses its separately frozen ordinary source stream;
    do not pass question/answer trajectories here and rename them continuation.
    """
    tokens = _token_tuple(source_tokens, model.backbone.config.vocab_size, minimum=2)
    if len(tokens) > model.settings.max_context:
        raise ValueError("complete source continuation sequence exceeds context")
    ids = torch.tensor([tokens[:-1]], dtype=torch.long, device=model.device)
    logits = model.backbone(input_ids=ids, use_cache=False).logits
    labels = torch.tensor(tokens[1:], dtype=torch.long, device=model.device)
    loss = F.cross_entropy(logits[0].float(), labels, reduction="sum")
    count = len(tokens) - 1
    return LossResult(loss, count, dict(objective="ordinary-source-continuation-v1", arm="source_continuation",
                                      normalization="sum_full_vocabulary_cross_entropy / actual_source_target_tokens",
                                      decisions=0, supervised_source_tokens=count, decoder_forward_calls=1,
                                      decoder_input_tokens=count, source_encoding_forward_calls=0,
                                      relational_forward_calls=0, optimizer_steps_within_episode=0))


def _parameter_groups(model, arm: str):
    if arm not in ARMS:
        raise ValueError("unknown training arm")
    backbone = list(model.backbone.parameters())
    backbone_ids = {id(parameter) for parameter in backbone}
    interface = [parameter for parameter in model.parameters() if id(parameter) not in backbone_ids]
    selected = backbone + (interface if arm == "native" else [])
    if not selected or any(not parameter.requires_grad or parameter.dtype != torch.float32 for parameter in selected):
        raise ValueError("full applicable trainability and FP32 master parameters required")
    groups = [{"name": "backbone", "params": backbone, "lr": 1e-5}]
    if arm == "native":
        groups.append({"name": "interface", "params": interface, "lr": 3e-4})
    return groups


def make_optimizer(model, *, arm: str):
    return torch.optim.AdamW(_parameter_groups(model, arm), betas=(0.9, 0.95), weight_decay=0.01)


def train_episode(model, adapter: InputAdapter, episode: Episode, optimizer, *, arm: str,
                  eos_id: int, max_output_tokens: int = 64, bf16: bool = True) -> dict[str, Any]:
    """Exactly one optimizer step after the complete observed training trajectory.

    Returns detached receipts only; resulting pre-step retained state is stale and
    is deliberately not returned for reuse. Multi-episode/distributed accumulation
    should instead compose loss_sum/token counts before its boundary update.
    """
    expected = {id(parameter) for group in _parameter_groups(model, arm) for parameter in group["params"]}
    owned = [id(parameter) for group in optimizer.param_groups for parameter in group["params"]]
    if len(owned) != len(set(owned)) or set(owned) != expected:
        raise ValueError("optimizer must own exactly this arm's applicable parameters")
    if arm == "source_continuation":
        raise ValueError("source continuation requires its separate ordinary-source sequence")
    model.train()
    optimizer.zero_grad(set_to_none=True)
    context = torch.autocast(model.device.type, dtype=torch.bfloat16) if bf16 else nullcontext()
    with context:
        result = episode_loss(model, adapter, episode, arm=arm, eos_id=eos_id, max_output_tokens=max_output_tokens)
    if not torch.isfinite(result.loss_mean):
        raise ValueError("nonfinite episode loss; optimizer step refused")
    result.loss_mean.backward()
    parameters = [parameter for group in optimizer.param_groups for parameter in group["params"]]
    gradient_norm = torch.nn.utils.clip_grad_norm_(parameters, 1.0, error_if_nonfinite=True)
    optimizer.step()
    return {**result.receipt, "loss_sum": float(result.loss_sum.detach()),
            "loss_mean": float(result.loss_mean.detach()), "gradient_norm_before_clip": float(gradient_norm),
            "gradient_clip": 1.0, "optimizer_steps_at_episode_boundary": 1,
            "compute_dtype": "bfloat16" if bf16 else "float32", "master_parameters": "float32",
            "retained_state_after_update": "invalidated; rebuild next episode"}
