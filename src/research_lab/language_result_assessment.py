"""Consistency of a writer assertion with trusted experiment inputs, not truth.

Provider terminal proof and an independent reader are still required. The
expected parent tensor identity must be independently qualified, not copied
from this report by production callers. No model registration or settlement.
"""
from .contracts import digest, require, require_digest
from .remote_worker_contracts import _plain
from .language_remote_contracts import validate_request
from .language_writer_command import validate_writer_command
from .language_reader_request import prepare_reader_request
from .backends.olmo_lifecycle_v1.experience import Episode


def assess_writer_result(result, *, request, release, command, enrollment, expected_parent_sha256):
    result = _plain(result)
    request = validate_request(request, release=release, command=command)
    resolved = validate_writer_command(command, enrollment=enrollment, binding=request['binding'])
    require(request['operation'] == 'write_lifecycle' and request['route'] == command['route'], 'Wrong writer operation')
    require_digest(expected_parent_sha256)
    lifecycle = result['lifecycle']; config = lifecycle['config']; bindings = lifecycle['bindings']
    require(all(type(lifecycle[k]) is int for k in ('initial_trainer_step','final_trainer_step','updates_completed_here'))
            and all(type(config[k]) is int for k in ('global_updates','global_episode_batch',
                                                     'queries_per_episode','diagnostic_max_new_tokens')),
            'Exact integer counters required')
    require(result['schema'] == 'language-worker-local-result/1'
            and all(result[k] is False for k in ('provider_qualified','remote_commit_verified','capability_confirmed')),
            'Unsupported worker authority claim')
    require(lifecycle['arm'] == config['arm'] == command['arm']
            and lifecycle['initial_trainer_step'] == 0 and lifecycle['final_trainer_step'] == 3
            and type(lifecycle['updates_completed_here']) is int and lifecycle['updates_completed_here'] == 3,
            'Training scope differs')
    require(config['global_updates'] == 3 and config['global_episode_batch'] == 2
            and config['queries_per_episode'] == 4 and config['diagnostic_max_new_tokens'] == 8
            and config['training_config'] == {'bf16': command['route']=='pinned_pretrained', 'max_output_tokens':8},
            'Fixed objective differs')
    require(digest(config['runtime']) == release['runtime_sha256']
            and config['workload_sha256'] == enrollment['workload_sha256']
            and bindings['initial_model_sha256'] == expected_parent_sha256,
            'Runtime/data/parent differs')
    episodes = [Episode.from_dict(row) for row in command['episodes']]
    require(config['episode_ids'] == [ep.episode_id for ep in episodes], 'History identity differs')
    expected = {(ep.episode_id, q.request_id, q.after_event) for ep in episodes for q in ep.questions}
    outputs = lifecycle['diagnostics']['outputs']
    require(type(outputs) is list and len(outputs) == 8
            and {(o['episode_id'],o['request_id'],o['cutoff']) for o in outputs} == expected,
            'Diagnostic coverage differs')
    expected_sources = {name+'.py' for name in ('decode','distributed','distributed_helpers','encoder',
        'episode_checkpoint','experience','full_checkpoint_v2','history_identity','input_adapter',
        'lifecycle','native_model','training')}
    require(set(config['sources']) == expected_sources, 'Lifecycle source closure incomplete')
    for name, sha in config['sources'].items():
        require(release['source_sha256'].get('backends/olmo_lifecycle_v1/'+name) == sha,
                'Reported implementation differs')
    context = dict(volume=enrollment['volume'], execution_id=request['binding']['execution_id'],
        attempt_id=request['binding']['attempt_id'], runtime_sha256=release['runtime_sha256'],
        plan_sha256=digest(config), parent_sha256=expected_parent_sha256, data_sha256=enrollment['workload_sha256'])
    require(set(result['checkpoint_handoff']['published']) == {'boundary2','final3'}, 'Checkpoint set differs')
    references = {}
    for label in ('boundary2','final3'):
        checked = prepare_reader_request(result, expected_result_sha256=digest(result), expected_context=context,
            label=label, route=command['route'], construction=command['construction'], source_sha256={},
            publication_root=resolved['publication_root'], materialized_root='/not-enrolled-reader',
            asset_root=resolved['asset_root'], max_total_bytes=resolved['max_checkpoint_bytes'])
        references[label] = checked['reference']
    return dict(schema='language-writer-consistency/1', result_sha256=digest(result), context=context,
                references=references, internally_consistent=True, provider_verified=False,
                bytes_verified=False, model_loaded=False, accepted=False, settlement_authorized=False)
