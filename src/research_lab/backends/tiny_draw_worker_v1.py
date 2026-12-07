"""One numerical operation or an independent check on an owned Tiny draw request.

Use separate processes for `worker` and `check`. Both fresh-load the selected
model. The caller owns isolation, process limits, grants and durable publication.
"""
from __future__ import annotations

import argparse
from dataclasses import fields
import hashlib
import io
import os
from pathlib import Path

import numpy as np
import torch

from .. import rust_tiny_package_v1 as packages
from ..contracts import canonical_json, require, require_digest
from . import tiny_draw_metrics_v1 as scores
from . import tiny_prospective_development_v1 as draws
from . import tiny_revision as tiny, tiny_worker as fixed
from .tiny_evaluation_check_v1 import SUMMARY_FIELDS

EXTENSION = {'evaluation_profile', 'draw_descriptor', 'draw_descriptor_sha256'}
OUTPUTS = {'evaluation': ('evaluation.json', 'application/json'), 'predictions': ('predictions.npz', 'application/x-npz')}
ISOLATION = 'The caller supplies a private workspace, OS limits and credential isolation.'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_request(request):
    require(type(request) is dict and request.get('operation') == 'evaluate', 'Expected an evaluation request')
    params = request.get('parameters')
    require(type(params) is dict and EXTENSION <= params.keys() and params['evaluation_profile'] == draws.PROFILE
            and params.get('evaluation_name') == 'dev', 'Expected the prospective development profile')
    # V1 verifies the common request envelope, role closure and binding types.
    # The actual request digest includes the extension; no V1 request is issued.
    refs = fixed._validate_envelope(dict(request, parameters={k: v for k, v in params.items() if k not in EXTENSION}))
    require(all(ref['path'] == role + '.artifact' for role, ref in refs.items()), 'Input path differs from role')
    document = params['draw_descriptor']
    require(type(document) is dict and set(document) == {f.name for f in fields(draws.DevelopmentDraw)},
            'Invalid draw descriptor fields')
    descriptor = draws.DevelopmentDraw(**document)
    draws._require_selected(descriptor, params['draw_descriptor_sha256'])
    return refs, descriptor


def read_inputs(request_path, request_sha256):
    require_digest(request_sha256)
    fixed._absolute_no_symlinks(request_path)
    raw = fixed._read_scoped(request_path.parent, request_path.name, limit=packages.MAX_REQUEST_BYTES)
    require(sha(raw) == request_sha256, 'Request digest differs')
    request = fixed._json(raw)
    require(canonical_json(request) == raw, 'Noncanonical request')
    refs, descriptor = validate_request(request)
    inputs = {}
    remaining = packages.MAX_INPUT_BYTES - len(raw)
    for role, ref in refs.items():
        blob = fixed._read_scoped(request_path.parent, ref['path'], limit=remaining)
        require(blob and sha(blob) == ref['sha'], 'Input digest differs')
        remaining -= len(blob)
        if role != 'parent_manifest':
            fixed._check_archive(blob)
        inputs[role] = blob
    return request, descriptor, inputs


def _model(inputs, params):
    torch.set_num_threads(tiny.THREADS)
    torch.use_deterministic_algorithms(False)
    if 'checkpoint' not in inputs:
        return fixed._parent(inputs)
    require(params['training_identity'] == draws.KNOWN_SPLIT_IDENTITIES['train'], 'Unrecognized training corpus')
    train = packages._split(inputs['training_data'], 'train', params['training_identity'])
    blob = inputs['checkpoint']
    return tiny.restore(blob, expected_sha256=sha(blob), expected_binding=params['expected_binding'], training_split=train)


def _manifest(request_sha256, summary, outputs):
    return {'schema_version': 1, 'backend': tiny.BACKEND, 'operation': 'evaluate', 'complete': True,
            'request_sha256': request_sha256, 'outputs': outputs, 'summary': summary, 'error': None,
            'worker_source_sha256': sha(Path(__file__).read_bytes()), 'isolation': ISOLATION}


def _output_row(name, blob):
    path, media = OUTPUTS[name]
    return {'name': name, 'path': path, 'media_type': media, 'visibility': 'development',
            'size_bytes': len(blob), 'sha256': sha(blob)}


def _selection(request, descriptor, inputs):
    params = request['parameters']
    split, verification = draws.verify_draw(descriptor, inputs['evaluation_data'],
        expected_descriptor_sha256=params['draw_descriptor_sha256'], expected_data_sha256=sha(inputs['evaluation_data']))
    require(split.identity == params['evaluation_identity'], 'Draw differs from the selected evaluation identity')
    return split, verification


def run_worker(request_path, directory, *, request_sha256):
    request_path, directory = Path(request_path), Path(directory)
    require(directory != request_path.parent and request_path.parent not in directory.parents, 'Keep outputs outside inputs')
    request, descriptor, inputs = read_inputs(request_path, request_sha256)
    split, _ = _selection(request, descriptor, inputs)
    model = _model(inputs, request['parameters'])
    result = tiny.evaluate(model, split)
    predictions = result.pop('raw_predictions')
    stream = io.BytesIO()
    np.savez_compressed(stream, raw_predictions=predictions)
    blobs = {'evaluation': canonical_json(result), 'predictions': stream.getvalue()}
    summary = {key: result[key] for key in SUMMARY_FIELDS}
    out = fixed._Output(directory)
    for name, blob in blobs.items():
        path, media = OUTPUTS[name]
        out.write(name, path, blob, media, 'development')
    manifest = canonical_json(_manifest(request_sha256, summary, list(out.records)))
    out.write('manifest', 'manifest.json', manifest, 'application/json', 'evidence')
    out.write('manifest_hash', 'manifest.sha256', (sha(manifest) + '\n').encode(), 'text/plain', 'evidence')
    out.sync()
    return {'schema_version': 1, 'complete': True, 'manifest_sha256': sha(manifest)}


def check_worker(request_path, directory, *, request_sha256, manifest_sha256):
    require_digest(manifest_sha256)
    request_path, directory = Path(request_path), Path(directory)
    request, descriptor, inputs = read_inputs(request_path, request_sha256)
    fixed._absolute_no_symlinks(directory)
    expected_names = {path for path, _ in OUTPUTS.values()} | {'manifest.json', 'manifest.sha256'}
    require(set(os.listdir(directory)) == expected_names, 'Unexpected output member')
    manifest = fixed._read_scoped(directory, 'manifest.json', limit=packages.MAX_REQUEST_BYTES)
    require(sha(manifest) == manifest_sha256 and fixed._read_scoped(directory, 'manifest.sha256', limit=65)
            == (manifest_sha256 + '\n').encode(), 'Manifest digest differs')
    outputs = {name: fixed._read_scoped(directory, path, limit=packages.MAX_SLOT_BYTES)
               for name, (path, _) in OUTPUTS.items()}
    report = fixed._json(outputs['evaluation'])
    summary = {key: report[key] for key in SUMMARY_FIELDS}
    expected = _manifest(request_sha256, summary, [_output_row(name, blob) for name, blob in outputs.items()])
    require(canonical_json(expected) == manifest, 'Manifest, output identity or summary differs')
    split, verification = _selection(request, descriptor, inputs)
    model = _model(inputs, request['parameters'])
    tensor = tiny.tensor_identity(model.model.state_dict()) if isinstance(model, tiny.TinySession) else model.tensor_digest
    scores.verify(report, summary, outputs['predictions'], split=split, tensor_digest=tensor)
    return {'schema_version': 3, 'kind': scores.CHECKER_PROFILE, 'request_sha256': request_sha256,
            'manifest_sha256': manifest_sha256, 'input_sha256': {name: sha(blob) for name, blob in inputs.items()},
            'output_sha256': {name: sha(blob) for name, blob in outputs.items()}, 'draw_verification': verification,
            'structural_load_verified': False, 'evaluation_binding_verified': True, 'metrics_consistency_verified': True,
            'model_accepted': False, 'scientific_validity_established': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['worker', 'check'])
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--request-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest-sha256')
    args = parser.parse_args(argv)
    try:
        require((args.mode == 'check') == (args.manifest_sha256 is not None), 'Invalid mode arguments')
        if args.mode == 'check':
            result = check_worker(args.request, args.output, request_sha256=args.request_sha256,
                                  manifest_sha256=args.manifest_sha256)
        else:
            result = run_worker(args.request, args.output, request_sha256=args.request_sha256)
        print(canonical_json(result).decode(), flush=True)
    except Exception:
        print('{"complete":false,"diagnostic_code":"tiny_draw_refused"}', flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
