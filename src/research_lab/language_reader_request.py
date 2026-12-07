"""Pure join from a pinned writer result to a separately admitted reader request.

Caller authenticates the result pin, producer context, release and storage roots.
This does not grant dispatch or establish writer termination or model acceptance.
"""
import json
from pathlib import Path

from .contracts import canonical_json, digest, require, require_digest
from .large_model_reference import validate_reference


def prepare_reader_request(result, *, expected_result_sha256, expected_context,
                           label, route, construction, source_sha256,
                           publication_root, materialized_root, asset_root,
                           max_total_bytes):
    require_digest(expected_result_sha256)
    raw = canonical_json(result)
    require(len(raw) <= 2 * 1024**2 and digest(result) == expected_result_sha256,
            "Writer result differs from authenticated pin")
    result = json.loads(raw)
    require(result.get('schema') == 'language-worker-local-result/1', 'Unknown writer result')
    require(label in ('boundary2', 'final3'), 'Explicit checkpoint boundary required')
    lifecycle, handoff = result['lifecycle'], result['checkpoint_handoff']
    require(handoff['lifecycle_result_sha256'] == digest(lifecycle)
            and canonical_json(handoff['context']) == canonical_json(expected_context),
            'Writer lifecycle or producer context differs')
    config, bindings = lifecycle['config'], lifecycle['bindings']
    require(lifecycle['status'] == 'completed-local-engineering'
            and type(lifecycle['final_trainer_step']) is int and lifecycle['final_trainer_step'] == 3,
            'Completed lifecycle required')
    require(expected_context['runtime_sha256'] == digest(config['runtime'])
            and expected_context['plan_sha256'] == digest(config)
            and expected_context['parent_sha256'] == bindings['initial_model_sha256']
            and expected_context['data_sha256'] == config['workload_sha256'],
            'Scientific context differs')
    require(label in handoff['published'], 'Inherited or unpublished checkpoint needs its original producer')
    published, checkpoint = handoff['published'][label], lifecycle['checkpoints'][label]
    ref = validate_reference(published['reference'], expected_context=expected_context,
                             max_total_bytes=max_total_bytes)
    step = 2 if label == 'boundary2' else 3
    require(ref.id == published['reference_id'] and ref.completed_updates == step
            and checkpoint['origin'] == 'this-run' and type(checkpoint['step']) is int
            and checkpoint['step'] == step, 'Checkpoint production boundary differs')
    objects = {item.role: item for item in ref.objects}
    require(set(objects) == {'payload', 'manifest'}
            and objects['manifest'].sha256 == checkpoint['manifest_sha256']
            and objects['payload'].sha256 == checkpoint['payload_sha256']
            and objects['payload'].size_bytes == checkpoint['payload_bytes'],
            'Checkpoint inventory differs')
    require_digest(checkpoint['tensor_sha256'])
    for root in (publication_root, materialized_root, asset_root):
        require(type(root) is str and Path(root).is_absolute() and '..' not in Path(root).parts,
                'Enrolled absolute storage roots required')
    require(route in ('generated_cpu_fixture', 'pinned_pretrained'), 'Explicit reader route required')
    evidence = result['construction']
    require(construction['expected_manifest_sha256'] == evidence['manifest_sha256']
            and construction['expected_torch_version'] == evidence['torch_version']
            and type(construction['seed']) is int and construction['seed'] == evidence['seed']
            and evidence['generated_fixture_only'] is (route == 'generated_cpu_fixture')
            and evidence['pinned_pretrained_bytes_loaded'] is (route == 'pinned_pretrained'),
            'Reader constructor differs from producer')
    if route == 'generated_cpu_fixture':
        require(canonical_json(construction['native_config']) == canonical_json(evidence['native_config']),
                'Reader native configuration differs')
    # Never trust paths supplied by the producer; reader roots come from its enrollment.
    request = dict(schema='language-checkpoint-reader/1', route=route,
        publication_root=str(Path(publication_root) / ref.id), materialized_root=materialized_root,
        asset_root=asset_root, reference=ref.document, expected_context=expected_context,
        bindings=bindings, lifecycle_config=config, tensor_sha256=checkpoint['tensor_sha256'],
        construction=construction, source_sha256=source_sha256, max_total_bytes=max_total_bytes)
    encoded = canonical_json(request)
    require(len(encoded) <= 1024**2, 'Reader request exceeds envelope')
    return json.loads(encoded)
