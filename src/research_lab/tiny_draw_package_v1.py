"""Prospective Tiny worker request and existing Rust instrument/specification envelopes."""
from dataclasses import asdict

from . import rust_tiny_package_v1 as packages
from .backends import tiny_prospective_development_v1 as draws


def _package(inputs, source, binding, *, descriptor, descriptor_sha256, evaluation_data, data_sha256,
             adapter_release_sha256, grant_ids, timeout_seconds):
    split, _ = draws.verify_draw(descriptor, evaluation_data, expected_descriptor_sha256=descriptor_sha256,
                                 expected_data_sha256=data_sha256)
    params = {'evaluation_name': 'dev', 'evaluation_identity': split.identity, 'evaluation_profile': draws.PROFILE,
              'draw_descriptor': asdict(descriptor), 'draw_descriptor_sha256': descriptor_sha256}
    if binding is not None:
        params.update(training_identity=binding['training_data_digest'], expected_binding=binding)
    return packages._package('evaluate', dict(inputs, evaluation_data=evaluation_data), params,
                             source_model=source, adapter_release_sha256=adapter_release_sha256,
                             grant_ids=grant_ids, timeout_seconds=timeout_seconds)


def parent(*, parent_checkpoint, parent_manifest, descriptor, descriptor_sha256, evaluation_data,
           data_sha256, adapter_release_sha256, grant_ids, timeout_seconds=3600):
    packages._parent(parent_checkpoint, parent_manifest)
    return _package({'parent_checkpoint': parent_checkpoint, 'parent_manifest': parent_manifest}, None, None,
                    descriptor=descriptor, descriptor_sha256=descriptor_sha256, evaluation_data=evaluation_data,
                    data_sha256=data_sha256, adapter_release_sha256=adapter_release_sha256,
                    grant_ids=grant_ids, timeout_seconds=timeout_seconds)


def child(*, source_model, checkpoint, binding_bytes, training_data, descriptor, descriptor_sha256,
          evaluation_data, data_sha256, adapter_release_sha256, grant_ids, timeout_seconds=3600):
    model, binding = packages._source(source_model, checkpoint, binding_bytes, training_data)
    return _package({'checkpoint': checkpoint, 'training_data': training_data}, model, binding,
                    descriptor=descriptor, descriptor_sha256=descriptor_sha256, evaluation_data=evaluation_data,
                    data_sha256=data_sha256, adapter_release_sha256=adapter_release_sha256,
                    grant_ids=grant_ids, timeout_seconds=timeout_seconds)
