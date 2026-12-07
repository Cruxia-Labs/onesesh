"""Fresh-reader local checkpoint verification, never coordinator acceptance.

Invoke in a new isolated process with authenticated expectations and immutable,
private single-writer asset/publication storage. No volume commit/reload, provider
call, training update, fallback, retry, credential lookup or arbitrary code input.
Byte verification and successful semantic model loading are separate observations.
Construction/loading changes process RNG; exceptional allocation failures are not
transactional rollback. A visible marker (including a background snapshot) alone
is not sufficient. Incomplete materialized roots remain for caller reconciliation.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys
import time

from .backend_checkpoint_restore import materialize_joint_checkpoint
from .contracts import canonical_json, digest, require, require_digest
from .large_model_reference import validate_reference

_ROOT = Path(__file__).resolve().parent
_NUMERICAL = ('lifecycle.py', 'episode_checkpoint.py', 'full_checkpoint_v2.py',
    'native_model.py', 'encoder.py', 'decode.py', 'history_identity.py',
    'input_adapter.py', 'experience.py', 'training.py', 'distributed.py',
    'distributed_helpers.py', 'pretrained.py')
SOURCE_FILES = ('language_checkpoint_reader.py', 'backend_checkpoint_restore.py',
    'backend_checkpoint_bytes.py', 'large_model_reference.py', 'contracts.py',
    *('backends/olmo_lifecycle_v1/' + name for name in _NUMERICAL))
MAX_REQUEST_BYTES = 1024 * 1024


def source_fingerprints():
    """Local source identity, not proof of installed provenance or authenticity."""
    return {name: hashlib.sha256((_ROOT / name).read_bytes()).hexdigest() for name in SOURCE_FILES}


def _expectations(request):
    from .backends.olmo_lifecycle_v1 import full_checkpoint_v2 as shared, lifecycle as life
    # Detach caller metadata, preserving strict bool/int and tuple/list distinctions.
    request = shared._json(request)
    fields = {'schema', 'route', 'publication_root', 'materialized_root', 'asset_root',
        'reference', 'expected_context', 'bindings', 'lifecycle_config', 'tensor_sha256',
        'construction', 'max_total_bytes', 'source_sha256'}
    require(type(request) is dict and set(request) == fields and
            request['schema'] == 'language-checkpoint-reader/1', 'Exact reader request required')
    require(request['route'] in {'generated_cpu_fixture', 'pinned_pretrained'}, 'Explicit construction route required')
    require(request['source_sha256'] == source_fingerprints(), 'Reader source identity differs')
    for key in ('publication_root', 'materialized_root', 'asset_root'):
        value = request[key]
        require(type(value) is str and Path(value).is_absolute() and '..' not in Path(value).parts,
                'Explicit absolute storage roots required')
    target = Path(request['materialized_root'])
    require(target.parent.is_dir() and not target.exists() and not target.is_symlink(),
            'Exclusive materialized checkpoint root required')
    reference = validate_reference(request['reference'], expected_context=request['expected_context'],
                                   max_total_bytes=request['max_total_bytes'])
    require(reference.checkpoint_format == 'backend-checkpoint-joint/1' and
            reference.completed_updates in (2, 3), 'Supported complete lifecycle boundary required')
    require_digest(request['tensor_sha256'])
    bindings = request['bindings']
    require(type(bindings) is dict and set(bindings) == {'model_id', 'data_id', 'plan_id',
        'tokenizer_sha256', 'initial_model_sha256'}, 'Exact original identity bindings required')
    for key in ('model_id', 'data_id', 'plan_id'):
        require(type(bindings[key]) is str and life._ID.fullmatch(bindings[key]), 'Invalid model/data/plan identity')
    for key in ('tokenizer_sha256', 'initial_model_sha256'): require_digest(bindings[key])
    config = request['lifecycle_config']
    config_fields = {'schema', 'arm', 'eos_id', 'global_updates', 'global_episode_batch',
        'queries_per_episode', 'training_config', 'workload_sha256', 'episode_ids',
        'admitted_tokens_sha256', 'adapter_policy_sha256', 'runtime', 'sources',
        'diagnostic_max_new_tokens', 'capability_confirmed'}
    require(type(config) is dict and set(config) == config_fields and config['schema'] == life.FORMAT
            and config['arm'] in {'native', 'experience_text'}, 'Exact lifecycle configuration required')
    for name, count in (('global_updates', 3), ('global_episode_batch', 2), ('queries_per_episode', 4),
                        ('diagnostic_max_new_tokens', 8)):
        require(type(config[name]) is int and config[name] == count, 'Lifecycle boundary configuration differs')
    require(config['capability_confirmed'] is False and type(config['eos_id']) is int,
            'Explicit lifecycle semantics required')
    train = config['training_config']
    require(type(train) is dict and set(train) == {'bf16', 'max_output_tokens'} and
            type(train['bf16']) is bool and type(train['max_output_tokens']) is int and
            8 <= train['max_output_tokens'] <= 256, 'Explicit bounded training precision required')
    require(canonical_json(config['sources']) == canonical_json(life._sources()), 'Numerical source identity differs')
    context = request['expected_context']
    require(context['runtime_sha256'] == digest(config['runtime']) and
            context['plan_sha256'] == digest(config) and context['data_sha256'] == config['workload_sha256'] and
            context['parent_sha256'] == bindings['initial_model_sha256'], 'Reference scientific context differs')
    construction = request['construction']
    common = {'manifest_json', 'expected_manifest_sha256', 'expected_torch_version', 'seed'}
    extra = {'native_config'} if request['route'] == 'generated_cpu_fixture' else {'device', 'bf16'}
    require(type(construction) is dict and set(construction) == common | extra and
            type(construction['manifest_json']) is str, 'Exact offline constructor declaration required')
    manifest = construction['manifest_json'].encode('utf-8')
    require(0 < len(manifest) <= 64*1024, 'Asset manifest text exceeds bound')
    require_digest(construction['expected_manifest_sha256'])
    require(hashlib.sha256(manifest).hexdigest() == construction['expected_manifest_sha256'], 'Asset manifest pin differs')
    shared._torch_runtime(construction['expected_torch_version'])
    options = {key: value for key, value in construction.items() if key != 'manifest_json'}
    options['manifest_bytes'] = manifest
    if request['route'] == 'generated_cpu_fixture':
        from .backends.olmo_lifecycle_v1.native_model import Config
        native = options['native_config']
        require(type(native) is dict and type(native.get('read_layers')) is list and
                all(type(x) is int for x in native['read_layers']), 'Declared generated native configuration required')
        native = dict(native, read_layers=tuple(native['read_layers']))
        options['native_config'] = Config(**native)
        require(train['bf16'] is False, 'Generated reader is CPU FP32 only')
    else:
        require(construction['bf16'] is True and train['bf16'] is True and
                type(construction['device']) is str and construction['device'].startswith('cuda:'),
                'Pinned pretrained reader requires explicit CUDA BF16; no fallback')
    return request, reference, options


def verify_checkpoint(request, *, publication_fd=None):
    """Read exact published bytes and load real tensors/optimizer/RNG once.

    Expectations must come from an authenticated execution/result, not from the
    publication being examined. A caller that holds the enrolled reference
    directory may pass it separately as publication_fd. Returns metadata only.
    On any error no model-loaded receipt is returned or written. No provider
    freshness, volume durability, CUDA qualification or acceptance is inferred.
    """
    request, reference, options = _expectations(request)
    from .backends.olmo_lifecycle_v1 import pretrained, lifecycle as life, episode_checkpoint
    from .backends.olmo_lifecycle_v1.training import make_optimizer
    start = time.monotonic()
    materialized = materialize_joint_checkpoint(request['publication_root'], request['materialized_root'],
        reference.document, expected_context=request['expected_context'], max_total_bytes=request['max_total_bytes'],
        publication_fd=publication_fd)
    byte_seconds = time.monotonic() - start
    # The safe materializer independently hashes every copied object and verifies
    # the exact marker. Its receipt explicitly says model_loaded=False.
    start = time.monotonic()
    constructor = (pretrained.construct_tiny_fixture if request['route'] == 'generated_cpu_fixture'
                   else pretrained.construct_pretrained)
    built = constructor(request['asset_root'], **options)
    config, bindings = request['lifecycle_config'], request['bindings']
    require(built.adapter.tokenizer_identity == bindings['tokenizer_sha256'] and
            built.model.content_identity() == bindings['initial_model_sha256'] and
            built.adapter.policy_identity == config['adapter_policy_sha256'] and
            built.eos_id == config['eos_id'], 'Constructed parent/tokenizer/adapter identity differs')
    bf16 = config['training_config']['bf16']
    profile = life._admit_compute(built.model, bf16)
    runtime = life._runtime(built.model, bf16)
    require(canonical_json(runtime) == canonical_json(config['runtime']), 'Actual reader runtime differs')
    optimizer = make_optimizer(built.model, arm=config['arm'])
    step = reference.completed_updates
    cursor = dict(global_update=step, global_batches_completed=step, within_episode=0)
    metadata = episode_checkpoint.load(materialized['path'], model=built.model, optimizer=optimizer,
        arm=config['arm'], bindings=dict(bindings, selected_model_sha256=request['tensor_sha256']),
        training_config=config, expected_cursor=cursor, expected_torch_version=options['expected_torch_version'],
        expected_manifest_sha256=materialized['manifest_sha256'], expected_step=step, expected_generation=step)
    require(metadata['tensor_sha256'] == request['tensor_sha256'] == life._selected_sha(built.model, config['arm']),
            'Loaded checkpoint tensor identity differs')
    require(canonical_json(life._runtime(built.model, bf16)) == canonical_json(runtime) and
            request['source_sha256'] == source_fingerprints(), 'Reader runtime/source changed during loading')
    receipt = dict(schema='language-checkpoint-load-observation/1', request_sha256=digest(request),
        reference_id=reference.id, context=request['expected_context'], route=request['route'],
        byte_verified=True, model_loaded=True, materialization=materialized,
        verified_objects=[dict(role=o.role, sha256=o.sha256, size_bytes=o.size_bytes) for o in reference.objects],
        verified_bytes=sum(o.size_bytes for o in reference.objects), completed_updates=step, cursor=cursor,
        tensor_sha256=metadata['tensor_sha256'], runtime_sha256=digest(runtime),
        model_scope='complete NativeModel' if config['arm'] == 'native' else 'backbone only; native memory not checkpointed',
        optimizer_loaded=True, retained_rng_loaded=True, construction=built.evidence,
        source_sha256=request['source_sha256'], execution_profile=profile, reader_pid=os.getpid(),
        timing_seconds=dict(materialize_and_verify=byte_seconds, construct_and_load=time.monotonic()-start),
        coordinator_accepted=False, provider_qualified=False, remote_durability_verified=False,
        capability_confirmed=False, authorization=False,
        limitations=['caller authenticates expectations, source, mount and immutable storage custody',
            'fresh process and writer termination are caller/supervisor obligations',
            'no training or next-update/generation test is performed by this reader',
            'asset path and exact HF config must remain compatible; no implicit relocation',
            'retained RNG scope is the existing loader scope, not every external generator'])
    require(len(canonical_json(receipt)) <= 128*1024, 'Reader result exceeds metadata bound')
    return receipt


def main(argv=None):
    """Fixed file-to-file CLI for a supervised fresh interpreter, no dynamic code."""
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        raise ValueError('expected explicit request JSON and exclusive result path')
    request_path, result_path = (Path(x) for x in argv)
    require(all(path.is_absolute() and '..' not in path.parts for path in (request_path, result_path)) and
            result_path.parent.is_dir() and not result_path.exists() and not result_path.is_symlink(),
            'Explicit request and exclusive result paths required')
    fd = os.open(request_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= MAX_REQUEST_BYTES,
                'Invalid reader request file')
        with os.fdopen(fd, 'rb', closefd=False) as stream: raw = stream.read(MAX_REQUEST_BYTES+1)
        after = os.fstat(fd)
        require((info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) ==
                (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) and len(raw) == info.st_size,
                'Reader request changed')
    finally:
        os.close(fd)
    from .backends.olmo_lifecycle_v1.full_checkpoint_v2 import _parse_json
    receipt = verify_checkpoint(_parse_json(raw))
    with result_path.open('xb') as stream:
        stream.write(canonical_json(receipt)); stream.flush(); os.fsync(stream.fileno())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
