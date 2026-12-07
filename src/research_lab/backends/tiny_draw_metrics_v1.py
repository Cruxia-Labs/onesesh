"""Independent NumPy score check for a prospectively selected Tiny development draw.

The inputs are the exact prediction archive, verified draw arrays, and a model
identity obtained by the checker from a fresh load. No model inference occurs here.
"""
import io
import math

import numpy as np

from ..contracts import canonical_json, require, require_digest
from . import tiny_evaluation_check_v1 as fixed
from .tiny_prospective_development_v1 import WORLD_COUNT


CHECKER_PROFILE = 'tiny_local_prospective_metrics_v1'


def verify(report, summary, predictions_blob, *, split, tensor_digest):
    require_digest(tensor_digest)
    require(type(report) is dict and set(report) == fixed.REPORT_FIELDS
            and type(summary) is dict and set(summary) == fixed.SUMMARY_FIELDS, 'Invalid evaluation report or summary')
    require(report['backend'] == fixed.BACKEND and report['limitations'] == list(fixed.LIMITATIONS)
            and report['model_tensor_digest'] == tensor_digest and report['data_digest'] == split.identity
            and report['dtype'] == 'float64' and report['split'] == 'dev', 'Evaluation bindings differ')
    require(canonical_json(summary) == canonical_json({key: report[key] for key in fixed.SUMMARY_FIELDS}),
            'Summary differs from the evaluation')
    require(type(report['metrics']) is dict and set(report['metrics']) == fixed.METRIC_NAMES, 'Metric set differs')
    fixed._bounded_npz(predictions_blob, {'raw_predictions': ((WORLD_COUNT, 3, 16), np.float64)})
    with np.load(io.BytesIO(predictions_blob), allow_pickle=False) as archive:
        predictions = archive['raw_predictions'].reshape(WORLD_COUNT, 3, 8, 2)
    require(np.isfinite(predictions).all(), 'Predictions must be finite')
    valid = split.arrays['valid']
    post_valid = valid[:, 1:]
    require(type(report['world_count']) is int and report['world_count'] == WORLD_COUNT
            and type(report['valid_post_edit_scalars']) is int
            and report['valid_post_edit_scalars'] == int(post_valid.sum()) * 16, 'Evaluation denominator differs')
    addressed = np.arange(8) == split.arrays['ids'][:, :, None]
    with np.errstate(over='ignore', invalid='ignore'):
        squared = np.square(predictions - split.arrays['gold'])
        post = squared[:, 1:]
        scores = {'overall_mse': float(squared[valid].mean()), 'post_edit_mse': float(post[post_valid].mean()),
                  'addressed_mse': float(post[post_valid[:, :, None] & addressed].mean()),
                  'unrelated_mse': float(post[post_valid[:, :, None] & ~addressed].mean())}
    for name, score in scores.items():
        actual = report['metrics'][name]
        require(type(actual) in (int, float) and 0 <= actual <= np.finfo(np.float64).max and math.isfinite(score)
                and math.isclose(score, actual, rel_tol=1e-12, abs_tol=1e-15), 'Independent metric mismatch')
    return scores
