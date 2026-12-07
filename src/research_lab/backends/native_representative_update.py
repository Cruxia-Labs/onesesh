"""Measure one full training history on a disposable branch from a verified native parent.

The caller restores a fresh model and its AdamW together from the read-only
update-24 checkpoint. It owns the execution ticket, progress journal, immutable
artifact publication and verification of the parent file after the measurement.
No historical sequence or checkpoint is written by this module.
"""
from copy import deepcopy
import math

from ..contracts import require, require_digest
from .native_representative import _representative_row, _selected, _source
from .native_representative_resources import ResourceProfile


def _verify_training(result, *, row, registry_identity, tokenizer_id, condition, before, after, progress):
    from mission_practice_transport_v2 import build
    from procedure_training_adapter import weights

    bounds = row['receipt']['result']
    stages = build(row['history'])
    decisions = [(s.stage, d) for s in stages for d in s.decisions]
    count = len(decisions)
    factors, categories = weights(stages)
    native = condition == 'native'
    expected_schema = 'native-streamed-shared-forks-step-v1' if native else 'streamed-mixed-reference-step-observed-v3'
    require(result['schema'] == expected_schema and result['condition'] == condition
            and result['objective'] == 'mission_whole_cycle_v2'
            and result['normalization'] == 'behavior90_equal_category_means_language10_mean_token_nll'
            and result['registry_identity'] == registry_identity and result['tokenizer_id'] == tokenizer_id
            and result['receipt_binding'] == row['receipt_binding'] and result['history_identity'] == bounds['history_identity']
            and result['passage_sha256'] == row['passage_sha256'] and result['answer_limit'] == bounds['answer_limit']
            and result['decisions'] == count + 1 and len(bounds['decisions']) == count == 52
            and result['objective_counts'] == categories and result['language_scale'] == .1 * (count + 1)
            and result['behavior_scales'] == [.9 * (count + 1) * factor / count for factor in factors],
            'Training receipt differs from the selected history or mixed objective')
    require(result['producer_before'] == before and result['producer_after'] == after and before != after
            and type(result['optimizer_steps']) is int and result['optimizer_steps'] == 1
            and all(type(result[k]) in (float, int) and math.isfinite(result[k]) and result[k] >= 0
                    for k in ('loss', 'gradient_norm_before_clip')), 'Optimizer or producer transition differs')
    trace = result['experience_trace']
    phase = 'teaching_fork' if native else 'reference_teaching'
    teaching = [r for r in trace if r['phase'] == phase]
    language = trace[-1]
    require([(r['stage'], r['capability']) for r in teaching] == [(s, d.capability) for s, d in decisions]
            and all(r['committed_target_tokens'] == 0 for r in teaching)
            and sum(r['phase'] == 'language_preservation' for r in trace) == 1
            and language['phase'] == 'language_preservation' and language['producer_id'] == before
            and language['passage_id'] == row['passage_sha256'] and language['initial_position'] == 0
            and language['committed_target_tokens'] == language['optimizer_steps'] == 0
            and result['supervised_tokens'] == language['supervised_tokens'] + sum(r['supervised_tokens'] for r in teaching),
            'Behavior or language teaching trace is incomplete')
    if native:
        guard = result['offload_guard']
        require(result['native_update_route'] == 'observed_storage_sharing_route_142'
                and result['shared_graph_detached'] is False and guard['attempted_steps'] == guard['completed_steps'] == 1
                and guard['context_completed'] is guard['pre_step_verified'] is True
                and result['offload']['live_host_tensor_bytes'] == result['offload']['live_logical_view_bytes'] == 0
                and sum(r['input_tokens'] for r in trace if r['phase'] in ('acquisition', 'preparation')) == bounds['acquisition_tokens']
                and sum(r['input_tokens'] for r in trace if r['phase'] == 'replay') == bounds['replay_tokens'],
                'Native acquisition, replay or one-step offload guard differs')
        names = ('native_decision_started', 'native_decision_backward_completed')
        require(progress[-1]['event'] == 'mission_native_offload_terminal' and progress[-1]['completed'] is True
                and progress[-1]['guard'] == guard and progress[-1]['offload'] == result['offload'],
                'Missing matching native offload completion')
        decision_events = progress[:-1]
    else:
        require(result['execution_variant'] == 'reference_recomputation_observed_v3'
                and len(trace) == count + 1
                and [r['request_id'] for r in teaching] == [d.request_id for _, d in decisions]
                and all(r['producer_id'] == before and r['retained_state'] is False for r in teaching)
                and [r['decision_index'] for r in result['decision_memory']] == list(range(count + 1)),
                'Complete-evidence recomputation or decision coverage differs')
        names = ('reference_decision_started', 'reference_decision_completed')
        decision_events = progress
    require([(r['event'], r['decision_index']) for r in decision_events] ==
            [(name, i) for i in range(count + 1) for name in names]
            and all(r['decisions'] == count + 1 and r['optimizer_step_completed'] is False for r in decision_events),
            'Progress differs from the complete ordered backward passes')


def run_representative_update(selection, *, expected_selection_sha256, arm, comparison, history, registry,
                              receipt, owner, optimizer, execution_id, emit, profile=None):
    """Consume one restored model/optimizer pair; stop and discard it on any execution failure.

    Return the complete historical trainer output and scoped progress for an
    accepted update. Failures after start publish bounded diagnostics and raise
    the original exception. An abrupt process exit leaves the external journal
    at its last observation.
    """
    import checkpoint_owner
    import matched_training_binding as binding_api
    import mission_update_sequence_shared_143 as sequence
    from full_shared_evaluation_driver_332 import optimizer_identity
    from native_failure_evidence_141 import bounded_failure

    _source(checkpoint_owner)
    _source(binding_api)
    require(type(execution_id) is str and execution_id.strip() and len(execution_id) <= 256
            and callable(emit), 'A fresh execution identity and progress sink are required')
    selected, saved = _selected(selection, expected_selection_sha256, arm)
    digest = binding_api.digest
    require(comparison['schema'] == 'full-measured-shared-comparison-binding-v1' and comparison['condition'] == arm
            and comparison['identity'] == saved.comparison_identity == digest({k: v for k, v in comparison.items() if k != 'identity'})
            and comparison['tokenizer_id'] == comparison['assets_identity'] == saved.base_identity
            and comparison['max_new_tokens'] == 1024 and comparison['registry_identity'] == digest(registry)
            and comparison['training_implementation_identity'] == sequence.execution_identity(),
            'Training comparison, registry, implementation or asset identity differs')
    comparison_identity = comparison['identity']
    registry_identity = comparison['registry_identity']
    implementation = comparison['training_implementation_identity']
    host_limit = comparison['native_host_limit_bytes']
    require(type(host_limit) is int and host_limit > 0, 'Missing native host memory bound')
    row = _representative_row(comparison, 'training', selected['history_selection']['training'])
    member = registry['histories'][history['history_id']]
    require(history == row['history'] and row['receipt'] == receipt and row['receipt_binding'] == receipt['binding']
            and member['split'] == history['split'] == 'training' and registry['schema'] == 'mission-training-registry-v1'
            and digest(history) == member['identity'] == receipt['result']['history_identity']
            and sequence.validate(receipt['result'], history, tokenizer_id=saved.base_identity) == 52,
            'Expected the exact full training history and its bounds')
    require_digest(row['passage_sha256'])
    # Progress publishing hands control back to the caller while training. Keep
    # the admitted numerical inputs independent of the caller's mutable records.
    row = deepcopy(row)
    history, receipt, registry = row['history'], row['receipt'], deepcopy(registry)
    require(type(owner) is checkpoint_owner.CheckpointOwner and owner.completed_updates == 24
            and owner.producer_id == saved.producer_identity and owner.checkpoint_sha256 == saved.sha256
            and owner.tokenizer_id == owner.binding.recipe['base_asset_sha256'] == saved.base_identity
            and owner.binding.recipe['candidate'] is (arm == 'native_candidate'), 'Restored parent branch differs')
    restored = getattr(owner, 'restore_report', None)
    require(type(restored) is dict and restored['schema'] == 'mission-checkpoint-reload-v1'
            and restored['checkpoint_sha256'] == saved.sha256 and restored['producer_identity'] == saved.producer_identity
            and restored['completed_updates'] == 24 and restored['optimizer_equal'] is True,
            'Exact restored parent and optimizer are required')
    owner.check()
    def verify_optimizer(step):
        binding_api.check_optimizer(owner.model, owner.binding, optimizer)
        binding_api.validate_optimizer_state(optimizer.state_dict(), optimizer, step,
                                             step_dtype=owner.binding.recipe['optimizer_step_dtype'])
    verify_optimizer(24)
    optimizer_before = optimizer_identity(optimizer)
    device = str(owner.model.get_input_embeddings().weight.device)
    profile = ResourceProfile(device) if profile is None else profile
    require(profile.device == device, 'Resource profile belongs to another device')
    condition = 'complete_evidence' if arm == 'complete_evidence' else 'native'
    scope = dict(execution_id=execution_id, arm=arm, parent_checkpoint_sha256=saved.sha256,
                 producer_before=saved.producer_identity, history_id=history['history_id'],
                 history_identity=member['identity'], parent_completed_updates=24, branch_update=1)
    branch_identity = digest(dict(scope, scope='fresh-representative-resource-update-v1',
                                  selection_sha256=expected_selection_sha256, comparison_identity=comparison_identity))
    scope['branch_identity'] = branch_identity
    progress = []
    def publish(event):
        require(type(event) is dict and type(event['event']) is str and scope.keys().isdisjoint(event),
                'Training adapter supplied a malformed or conflicting progress event')
        bound = deepcopy(event | scope)
        emit(deepcopy(bound))
        progress.append(bound)

    # The saved owner identifies the parent. Its live tensors now belong solely
    # to this one-off child; parent-state reads and repeat execution must fail.
    owner.failed = True
    phase = 'start_publication'
    trainer_returned = False
    verified_optimizer_step = None
    try:
        publish({'event': 'representative_update_started'})
        phase = 'training'
        peak_options = {'historical_peak_owner': 'historical_training_segments'} if condition == 'complete_evidence' else {}
        with profile.stage('update', **peak_options):
            result = sequence.train_history(owner.model, owner.binding, optimizer, history, registry, receipt, owner.tokenizer,
                registry_identity=registry_identity, receipt_binding=row['receipt_binding'],
                tokenizer_id=saved.base_identity, passage_sha256=row['passage_sha256'], condition=condition,
                emit=publish, host_limit_bytes=host_limit)
            trainer_returned = True
        phase = 'verification'
        verify_optimizer(25)
        verified_optimizer_step = 25
        optimizer_after = optimizer_identity(optimizer)
        require(optimizer_after != optimizer_before, 'Optimizer state did not change')
        after = owner.binding.producer_id(owner.model)
        _verify_training(result, row=row, registry_identity=registry_identity, tokenizer_id=saved.base_identity,
                         condition=condition, before=saved.producer_identity, after=after, progress=progress[1:])
        report = dict(schema='alpha-native-representative-update/1', status='completed', completed=True, **scope,
                      packet_sha256=selected['packet_sha256'], selection_sha256=expected_selection_sha256,
                      model_binding_sha256=saved.binding_sha256, comparison_identity=saved.comparison_identity,
                      registry_identity=registry_identity, recipe_identity=owner.recipe_identity,
                      training_implementation_identity=implementation,
                      producer_after=after, branch_completed_updates=1, optimizer_step_before=24, optimizer_step_after=25,
                      optimizer_identity_before=optimizer_before, optimizer_identity_after=optimizer_after,
                      restore=restored, training=result, progress=progress, resources=profile.report(), automatic_retries=0,
                      capability_evidence=False, child_checkpoint_published=False)
        phase = 'completion_publication'
        publish(dict(event='representative_update_completed', producer_after=after, branch_completed_updates=1,
                     scope='verified_in_memory_numerical_update', child_checkpoint_published=False))
        return report
    except BaseException as error:
        diagnostics = dict(trainer_returned=trainer_returned, verified_optimizer_step_after=verified_optimizer_step)
        try:
            diagnostics['observed_producer_after_failure'] = owner.binding.producer_id(owner.model)
        except Exception as metric_error:
            diagnostics['producer_measurement_error'] = type(metric_error).__name__
        try:
            diagnostics['resources'] = profile.report()
        except Exception as metric_error:
            diagnostics['resource_measurement_error'] = type(metric_error).__name__
        try:
            publish(dict(event='representative_update_failed', phase=phase, failure_type=type(error).__name__,
                         failure=bounded_failure(error), partial_weights_resumable=False, automatic_retries=0,
                         **diagnostics))
        except BaseException as diagnostic:
            error.add_note('Could not publish the representative failure: ' + type(diagnostic).__name__)
        raise
