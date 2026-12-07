"""Read/load-only parent identity probe; no training, dispatch or acceptance.

Must execute in a qualified isolated process with authenticated constructor and
immutable assets. This receipt is an observation, not its own provenance proof.
"""
from .contracts import digest, require
from .remote_worker_contracts import _plain


def probe_parent(asset_root, *, route, construction, expected_construction_sha256):
    construction = _plain(construction)
    require(digest(construction) == expected_construction_sha256, 'Constructor pin differs')
    require(route in ('generated_cpu_fixture','pinned_pretrained'), 'Explicit parent route required')
    from .backends.olmo_lifecycle_v1 import pretrained, lifecycle
    kwargs = dict(construction)
    kwargs['manifest_bytes'] = kwargs.pop('manifest_json').encode()
    if route == 'generated_cpu_fixture':
        from .backends.olmo_lifecycle_v1.native_model import Config
        config = dict(kwargs['native_config']); config['read_layers'] = tuple(config['read_layers'])
        kwargs['native_config'] = Config(**config)
        built = pretrained.construct_tiny_fixture(asset_root, **kwargs)
    else:
        built = pretrained.construct_pretrained(asset_root, **kwargs)
    runtime = lifecycle._runtime(built.model, built.evidence['bf16'])
    return dict(schema='language-parent-probe/1', route=route,
        construction_sha256=expected_construction_sha256,
        asset_manifest_sha256=built.evidence['manifest_sha256'],
        parent_tensor_sha256=built.model.content_identity(), tokenizer_sha256=built.adapter.tokenizer_identity,
        runtime=runtime, runtime_sha256=digest(runtime), construction=built.evidence,
        trained=False, provider_verified=False, accepted=False, capability_confirmed=False)
