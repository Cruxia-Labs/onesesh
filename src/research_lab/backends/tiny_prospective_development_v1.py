"""Prospectively specified Tiny development draws, separate from the fixed V1 dev split.

The caller must freeze the descriptor digest at its decision boundary before
scoring. A numerical result cannot attest that this sequencing happened.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
from pathlib import Path
import zipfile

import numpy as np

from ..contracts import ContractError, digest, require, require_digest
from . import tiny_data, tiny_revision
from .tiny_evaluation_check_v1 import _bounded_npz

PROFILE = 'tiny_prospective_development_v1'
GENERATOR_SHA256 = 'f79c11055784d52e4b79e0359ec14d47eff4bd22814d13c66dc266d4fcdf2e8a'
WORLD_COUNT = 256
# Canonical identities in rust-lineage-2865/full-numerical-summary.json.
KNOWN_SPLIT_IDENTITIES = {
    'train': '1bc64586e8a26f972812097b64d57e740b3c6e8e4a3ac920c9b046e1d99b4988',
    'dev': '556f51554a9c5992732e70e748295fc7471b461b92d29e02d7f6193d3f08fe85',
}
FIXTURE_SEEDS = frozenset({940000001, 940000002})
LAYOUT = {
    'snapshots': ((WORLD_COUNT, 8, 2), np.float64), 'ids': ((WORLD_COUNT, 2), np.int64),
    'values': ((WORLD_COUNT, 2, 2), np.float64), 'valid': ((WORLD_COUNT, 3), np.bool_),
    'gold': ((WORLD_COUNT, 3, 8, 2), np.float64),
}


@dataclass(frozen=True)
class DevelopmentDraw:
    """The serializable pre-result selection. The boundary is an external record."""
    profile: str
    purpose: str
    seed: int
    boundary_sha256: str
    generator_sha256: str
    numpy_version: str
    world_count: int
    primary_metric: str

    def validate(self):
        require_digest(self.boundary_sha256)
        require(self.profile == PROFILE and self.purpose in ('fixture', 'episode'), 'Unknown draw profile or purpose')
        require(type(self.seed) is int and 0 <= self.seed < 2**32, 'Invalid draw seed')
        require(self.seed not in {row[0] for row in tiny_data.SPLITS.values()}, 'Historical split seed is ineligible')
        require((self.seed in FIXTURE_SEEDS) == (self.purpose == 'fixture'), 'Fixture seeds are reserved')
        require(self.generator_sha256 == GENERATOR_SHA256 and self.numpy_version == np.__version__,
                'Development generator or NumPy version differs')
        require(hashlib.sha256(Path(tiny_data.__file__).read_bytes()).hexdigest() == GENERATOR_SHA256,
                'Development generator source differs')
        require(type(self.world_count) is int and self.world_count == WORLD_COUNT
                and self.primary_metric == 'post_edit_mse', 'Development layout or primary metric differs')


def describe_draw(*, seed: int, purpose: str, boundary_sha256: str) -> DevelopmentDraw:
    descriptor = DevelopmentDraw(PROFILE, purpose, seed, boundary_sha256, GENERATOR_SHA256,
                                 np.__version__, WORLD_COUNT, 'post_edit_mse')
    descriptor.validate()
    return descriptor


def _require_selected(descriptor, expected_descriptor_sha256):
    require(type(descriptor) is DevelopmentDraw, 'A versioned development descriptor is required')
    require_digest(expected_descriptor_sha256)
    descriptor.validate()
    require(digest(descriptor) == expected_descriptor_sha256, 'Development descriptor differs from selection')


def generate_draw(descriptor: DevelopmentDraw, *, expected_descriptor_sha256: str) -> bytes:
    _require_selected(descriptor, expected_descriptor_sha256)
    arrays = tiny_data.short_data(descriptor.seed, WORLD_COUNT)
    stream = io.BytesIO()
    np.savez_compressed(stream, **arrays)
    return stream.getvalue()


@dataclass(frozen=True)
class _DevelopmentSplit(tiny_data.EvaluationSplit):
    descriptor_sha256: str

    def validate(self):
        # The V1 EvaluationSplit.validate() registry deliberately fixes dev's original seed.
        require(self.name == 'dev' and self.arrays.keys() == LAYOUT.keys(), 'Unexpected development split')
        for key, (shape, dtype) in LAYOUT.items():
            value = self.arrays[key]
            require(value.shape == shape and value.dtype == np.dtype(dtype), 'Invalid draw layout')
        tiny_data.validate_arrays(self.arrays)
        require(self.identity == digest({'profile': PROFILE, 'descriptor_sha256': self.descriptor_sha256,
                                         'arrays': tiny_data.array_identity(self.arrays)}), 'Draw content identity differs')


def verify_draw(descriptor: DevelopmentDraw, data_blob: bytes, *, expected_descriptor_sha256: str,
                expected_data_sha256: str):
    """Authenticate exact owned bytes, regenerate generator output and compare known nonsecret sets."""
    _require_selected(descriptor, expected_descriptor_sha256)
    require_digest(expected_data_sha256)
    _bounded_npz(data_blob, LAYOUT)
    require(hashlib.sha256(data_blob).hexdigest() == expected_data_sha256, 'Development artifact digest differs')
    try:
        with np.load(io.BytesIO(data_blob), allow_pickle=False) as archive:
            arrays = {key: archive[key] for key in LAYOUT}
    except (zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError) as exc:
        raise ContractError('Malformed development draw payload') from exc
    actual = tiny_data.array_identity(arrays)
    expected = tiny_data.short_data(descriptor.seed, WORLD_COUNT)
    require(actual == tiny_data.array_identity(expected), 'Development bytes differ from generator at the selected seed')
    for value in arrays.values():
        value.flags.writeable = False
    identity = digest({'profile': PROFILE, 'descriptor_sha256': expected_descriptor_sha256, 'arrays': actual})
    split = _DevelopmentSplit('dev', descriptor.seed, arrays, identity, expected_descriptor_sha256)
    # This checks canonical world and active-episode content, including intra-draw duplicates.
    train = tiny_data.generate_split('train')
    published_dev = tiny_data.generate_split('dev')
    require(train.identity == KNOWN_SPLIT_IDENTITIES['train'] and published_dev.identity == KNOWN_SPLIT_IDENTITIES['dev'],
            'Overlap references differ from the published training or development split')
    overlap = tiny_data.exact_content_disjoint({'train': train, 'published_dev': published_dev, 'draw': split})
    verification = {'profile': PROFILE, 'purpose': descriptor.purpose, 'descriptor_sha256': expected_descriptor_sha256,
                    'data_artifact_sha256': expected_data_sha256, 'data_identity': identity,
                    'known_content_comparison': overlap, 'confirmation_comparison': 'unknown',
                    'other_prior_draws_comparison': 'unknown'}
    return split, verification


def evaluate_draw(model, descriptor: DevelopmentDraw, data_blob: bytes, *, expected_descriptor_sha256: str,
                  expected_data_sha256: str):
    """Run the unchanged FP64 evaluator on this verified draw. No Store acceptance is implied."""
    split, verification = verify_draw(descriptor, data_blob, expected_descriptor_sha256=expected_descriptor_sha256,
                                      expected_data_sha256=expected_data_sha256)
    result = tiny_revision.evaluate(model, split)
    require(result['data_digest'] == verification['data_identity'] and result['split'] == 'dev'
            and result['dtype'] == 'float64' and result['world_count'] == WORLD_COUNT, 'Evaluation binding differs')
    return {'profile': PROFILE, 'draw_verification': verification, 'evaluation': result}
