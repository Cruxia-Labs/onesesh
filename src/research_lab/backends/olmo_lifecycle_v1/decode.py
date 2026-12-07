"""Bounded free-running decoder shared by all campaign arms.

Caller installs a reviewed text or latent adapter and supplies only visible
prefix tokens. There is deliberately no label, reference patch, or test API.
This primitive is not an executable-task evaluator or a measured capability.
"""
from dataclasses import dataclass
import time
import torch


@dataclass(frozen=True)
class DecodeLimits:
    max_new_tokens: int = 512
    max_total_tokens: int = 4096
    max_seconds: float = 120
    temperature: float = 0.0
    seed: int = 160915

    def __post_init__(self):
        import math
        if type(self.max_new_tokens) is not int or not 1 <= self.max_new_tokens <= 4096:
            raise ValueError('invalid output bound')
        if type(self.max_total_tokens) is not int or not 2 <= self.max_total_tokens <= 131072:
            raise ValueError('invalid total token bound')
        if not math.isfinite(self.max_seconds) or not 0 < self.max_seconds <= 600:
            raise ValueError('invalid wall-clock bound')
        if not math.isfinite(self.temperature) or not 0 <= self.temperature <= 2:
            raise ValueError('invalid temperature')


def generate_tokens(model, prefix_ids, *, eos_id, limits=DecodeLimits(), cancelled=lambda: False):
    if not prefix_ids or any(type(x) is not int or x < 0 for x in prefix_ids):
        raise ValueError('explicit nonempty visible token prefix required')
    if len(prefix_ids) + limits.max_new_tokens > limits.max_total_tokens:
        raise ValueError('prefix plus output reservation exceeds context; no silent truncation')
    device = next(model.parameters()).device
    generator = torch.Generator(device=device).manual_seed(limits.seed)
    start = time.monotonic()
    output, past, calls, processed = [], None, 0, 0
    reason = 'token_limit'
    was_training = model.training
    model.eval()
    try:
        with torch.no_grad():
            for _ in range(limits.max_new_tokens):
                if cancelled():
                    reason = 'cancelled'
                    break
                if time.monotonic()-start >= limits.max_seconds:
                    reason = 'time_limit'
                    break
                # If the backend does not provide a cache, recompute explicitly
                # and account for the cost; never pretend it was incremental.
                ids = prefix_ids + output if past is None else [output[-1]]
                kwargs = {'input_ids': torch.tensor([ids], device=device), 'use_cache': True}
                if past is not None: kwargs['past_key_values'] = past
                result = model(**kwargs)
                logits = result.logits[0, -1].float()
                calls += 1
                processed += len(ids)
                if not torch.isfinite(logits).all():
                    raise ValueError('non-finite generation logits')
                if limits.temperature:
                    token = int(torch.multinomial(torch.softmax(logits/limits.temperature, -1),
                                                  1, generator=generator).item())
                else:
                    token = int(logits.argmax().item())
                output.append(token)
                past = getattr(result, 'past_key_values', None)
                if token == eos_id:
                    reason = 'eos'
                    break
    finally:
        model.train(was_training)
    return {'token_ids': output, 'stop_reason': reason, 'model_calls': calls,
            'prefix_tokens': len(prefix_ids), 'processed_tokens': processed,
            'generated_tokens': len(output), 'elapsed_seconds': time.monotonic()-start,
            'temperature': limits.temperature, 'seed': limits.seed,
            'timeout_scope': 'checked between forwards; job runner bounds an individual forward'}
