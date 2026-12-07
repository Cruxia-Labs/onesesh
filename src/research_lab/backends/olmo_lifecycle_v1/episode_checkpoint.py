"""Complete-episode checkpoint adapter over the typed packaged full envelope.

No live autograd graph is serialized. Resume reconstructs the next episode.
The required expected cursor is checked inside the shared loader's single
manifest pass, before any destination tensor, optimizer, mode or RNG mutation.
Native read_layers alone converts tuple to list. Backbone configuration uses
the installed HF config's explicit JSON serializer; caller metadata is strict.
"""
from dataclasses import asdict
import hashlib
import importlib.metadata
from pathlib import Path

import torch
from torch import nn


ROOT = Path(__file__).resolve().parent
SHARED_SHA = '09a8c0789e36a0d3450c2553a0c94ee74a56a5b38bf66eefc6539cd4c6000cff'
NATIVE_SHA = 'cbf2736c0eca288a36807f56cff91eb68cb3074c380711da66cb041c3192aaad'
IMPLEMENTATION_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _source_identity():
    if (hashlib.sha256((ROOT / 'full_checkpoint_v2.py').read_bytes()).hexdigest() != SHARED_SHA
            or hashlib.sha256((ROOT / 'native_model.py').read_bytes()).hexdigest() != NATIVE_SHA
            or hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != IMPLEMENTATION_SHA256):
        raise RuntimeError('episode checkpoint package source changed; explicit review required')


_source_identity()
from . import full_checkpoint_v2 as shared
from . import native_model as native


def _module(model, arm):
    if type(model) is not native.NativeModel:
        raise ValueError('exact packaged NativeModel required')
    if arm == 'native':
        return model
    if arm in ('experience_text', 'source_continuation'):
        return model.backbone
    raise ValueError('unknown checkpoint arm')


def _config(model, arm, training_config):
    _source_identity()
    _module(model, arm)
    if type(training_config) is not dict:
        raise ValueError('explicit strict JSON training configuration required')
    # Only this known native configuration field has a tuple-to-JSON contract.
    settings = asdict(model.settings)
    if type(settings['read_layers']) is not tuple or any(type(x) is not int for x in settings['read_layers']):
        raise ValueError('native read_layers must be an exact tuple of integers')
    settings['read_layers'] = list(settings['read_layers'])
    # This is HF's own declared serialization, not generic coercion of user data.
    # For example, id2label integer keys and torch dtypes become JSON strings.
    backbone_config = shared._parse_json(model.backbone.config.to_json_string(use_diff=False).encode())
    if type(backbone_config) is not dict:
        raise ValueError('backbone configuration must serialize as a JSON object')
    return dict(schema='foundation-episode-boundary-checkpoint-v2', arm=arm,
                state_reconstruction_required_on_training_resume=True,
                gradient_boundary='complete_episode', native=shared._json(settings),
                training=shared._json(training_config), shared_checkpoint_sha256=SHARED_SHA,
                episode_checkpoint_sha256=IMPLEMENTATION_SHA256,
                backbone_config=backbone_config,
                backbone_config_serialization='hf.to_json_string(use_diff=False)',
                backbone_class=[type(model.backbone).__module__, type(model.backbone).__qualname__],
                native_implementation_sha256=native._implementation_identity(),
                torch_version=str(torch.__version__), transformers_version=importlib.metadata.version('transformers'))


def _boundary(cursor):
    if (type(cursor) is not dict or type(cursor.get('within_episode')) is not int
            or cursor['within_episode'] != 0):
        raise ValueError('training checkpoint requires an explicit completed episode boundary')
    return shared._cursor(cursor)


def save(path, *, model, optimizer, arm, bindings, training_config, step, cursor,
         expected_torch_version):
    cursor = _boundary(cursor)
    return shared.save_checkpoint(path, backbone=_module(model, arm), memory=nn.Identity(),
                                  optimizer=optimizer, bindings=bindings,
                                  config=_config(model, arm, training_config), step=step,
                                  cursor=cursor, generation=step,
                                  expected_torch_version=expected_torch_version)


def load(path, *, model, optimizer, arm, bindings, training_config, expected_cursor,
         expected_torch_version, expected_manifest_sha256=None, expected_step=None,
         expected_generation=None):
    expected_cursor = _boundary(expected_cursor)
    return shared.load_checkpoint(path, backbone=_module(model, arm), memory=nn.Identity(),
                                  optimizer=optimizer, expected_bindings=bindings,
                                  expected_config=_config(model, arm, training_config),
                                  expected_torch_version=expected_torch_version,
                                  expected_cursor=expected_cursor,
                                  expected_manifest_sha256=expected_manifest_sha256,
                                  expected_step=expected_step, expected_generation=expected_generation)
