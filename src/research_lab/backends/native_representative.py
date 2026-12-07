"""Representative fixed-weight development readout on one restored native checkpoint.

The trusted numerical worker supplies the original scientific modules and an
owner from CheckpointOwner.restore_comparison after verifying its base assets.
This adapter opens no network connection, checkpoint, or historical job. Its
caller owns admission, immutable result publication and settlement.
"""
import hashlib
import json
import math
from pathlib import Path

from ..contracts import require, require_digest
from ..native_checkpoint_catalog import ARMS, SavedNativeModel


_SOURCE_PINS = {
    'checkpoint_owner': '57313ce66a8cb622cb9be0c26d27ad18a82f870171f85adc2f76eb11556e028a',
    'matched_training_binding': '3f2619867fcd0a1f010186c2c22597b7e2699007c778ac12d36ac94356bfd85a',
    'mission_evaluation': 'be37eb24deb319ac40e77dbbbd2cf370932a0f82933ab7236593e8f1c1e2a7b8',
    'mission_readout_work': '0f86c35fc181d520bd69138a3942cd7fe34c589badc4163d07cbe416df3e4109',
    'mission_practice_transport_v2': 'c5daf549f3cda18c370d12c34936ea87bf77dda5842278125215a6bd4c4b45bd',
    'procedure_answer_readout': '89425e199915468d33359be66110ef8480a11574064338c2afd0e07d57dc6513',
    'procedure_teaching_token_boundary': '52c5f735c722eafb51ce448c96c467a08fb37315b671906c08cd8d5a00600815',
}


def _source(module):
    observed = hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
    require(observed == _SOURCE_PINS[module.__name__], 'Selected native scientific source differs')


def _selected(original, expected, arm):
    require_digest(expected)
    require(type(original) is bytes and 0 < len(original) <= 128 * 1024 and
            hashlib.sha256(original).hexdigest() == expected, 'Workload selection bytes differ from their pin')
    selection = json.loads(original)
    require(arm in ARMS and selection['schema'] == 'alpha-native-workload-selection-v1' and
            selection['selection_rule'] == 'lower median of maximum_position, ties by history_identity, per split',
            'Unrecognized native workload selection')
    require_digest(selection['inventory_sha256'])
    rows = selection['arms']
    require(len(rows) == len(ARMS) and {r['model']['arm'] for r in rows} == set(ARMS),
            'Expected one binding for each native arm')
    require(all(r['history_selection'] == rows[0]['history_selection'] for r in rows),
            'Native arms have differing representative histories')
    require(len({r['model']['base_identity'] for r in rows}) == 1 and
            all(len({r['model'][k] for r in rows}) == len(rows)
                for k in ('producer_identity', 'comparison_identity', 'sha256')),
            'Representative arms must share a base and have distinct checkpoint bindings')
    [selected] = [r for r in rows if r['model']['arm'] == arm]
    model = SavedNativeModel(**selected['model'])
    for sha in (model.binding_sha256, model.base_identity, model.comparison_identity, model.sha256, selected['packet_sha256']):
        require_digest(sha)
    require(model.producer_identity.startswith('native-trained-producer-v1:'), 'Unknown producer identity')
    require_digest(model.producer_identity.split(':', 1)[1])
    return selected, model


def _representative_row(comparison, split, summary):
    rows = comparison['development' if split == 'development' else 'schedule']
    require(len(rows) == (32 if split == 'development' else 24), 'Original comparison population is incomplete')
    def key(row):
        bounds = row['receipt']['result']
        return bounds['maximum_position'], bounds['history_identity']
    require(len({key(r)[1] for r in rows}) == len(rows), 'History population repeats an identity')
    row = sorted(rows, key=key)[(len(rows) - 1) // 2]
    bounds = row['receipt']['result']
    detail = {k: bounds[k] for k in ('acquisition_tokens', 'replay_tokens', 'maximum_position',
                                      'history_identity', 'generation_allowance')}
    require(detail | {'decisions': len(bounds['decisions'])} == summary and
            bounds['schema'] == 'mission-training-bounds-v2' and bounds['complete_fit'] is True and
            bounds['limit'] == 8192 and bounds['generation_allowance'] == 1024 and row['history']['split'] == split,
            'Selected workload differs from the lower-median full history')
    return row


def _expected_decisions(history, native, last_stage):
    """Reconstruct identities from the selected history without a model or any scoring."""
    from experience_cycle import Cycle
    from mission_practice_transport_v2 import build
    stages = build(history)
    current = Cycle(stages[0].cycle.world)
    decisions, trace = [], []
    if native:
        trace.append(('preparation', None))
    for stage in stages:
        if native:
            for event in stage.cycle.events[len(current.events):]:
                current = current.commit(event)
                trace.append(('acquisition', stage.stage))
            if current.events:
                current = current.replay(tuple(e.event_id for e in current.events))
                trace.append(('replay', stage.stage))
            current = current.new_session()
            trace.append(('session_reset', stage.stage))
        decisions.extend((stage.stage, d.request_id, d.capability, current.fork(d.question).branch_id if native else None)
                         for d in stage.decisions)
        if stage.stage == last_stage:
            break
    return decisions, trace


def _seconds(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def assess_predictions(result, *, row, model: SavedNativeModel, registry_identity, recipe_identity, tokenizer=None):
    """Check a full or explicitly failed readout. With a tokenizer, reparse the original tokens."""
    from matched_training_binding import digest
    import mission_practice_transport_v2
    import mission_readout_work
    import procedure_answer_readout
    import procedure_teaching_token_boundary
    from teaching_answer_readout import EOS_ID
    for module in (mission_practice_transport_v2, mission_readout_work, procedure_answer_readout,
                   procedure_teaching_token_boundary):
        _source(module)
    require(model.arm in ARMS, 'Unknown saved-model arm')
    condition = 'complete_evidence' if model.arm == 'complete_evidence' else 'native'
    bounds = row['receipt']['result']
    require(result['schema'] == 'mission-predictions-v1' and result['history_identity'] == bounds['history_identity']
            == digest(row['history']) and row['receipt']['binding'] == row['receipt_binding']
            and row['history']['split'] == 'development' and result['condition'] == condition
            and result['producer_identity'] == model.producer_identity and result['split'] == 'development'
            and result['tokenizer_id'] == model.base_identity and result['registry_identity'] == registry_identity
            and result['receipt_binding'] == row['receipt_binding'] and result['recipe_identity'] == recipe_identity
            and result['max_new_tokens'] == 1024 and result['full_generation_allowance'] is True
            and result['schedule'] == bounds['schedule'], 'Evaluation returned a different scientific operation')
    predictions = result['predictions']
    planned = bounds['decisions']
    failed = result['aborted_on_runtime_failure']
    require(type(failed) is bool and 0 < len(predictions) <= len(planned)
            and (failed or len(predictions) == len(planned)), 'Prediction output is incomplete without an explicit failure')
    decisions, trace_order = _expected_decisions(row['history'], condition == 'native', predictions[-1]['stage'])
    require(len(decisions) >= len(predictions), 'Decision sequence extends past the last observed stage')
    totals = dict.fromkeys(('query_input_tokens', 'forced_format_tokens', 'continuation_input_tokens', 'output_tokens'), 0)
    for index, (prediction, expected, meta) in enumerate(zip(predictions, planned, decisions)):
        stage, request, capability, branch = meta
        require((stage, request) == (expected['stage'], expected['request_id']) and
                (stage, request, capability) == (prediction['stage'], prediction['request_id'], prediction['capability'])
                and _seconds(prediction['seconds']), 'Prediction differs from the registered decision or timing')
        fields = {'stage', 'request_id', 'capability', 'answer', 'status', 'seconds'}
        if failed and index == len(predictions) - 1:
            require(set(prediction) == fields | {'failure_type'} and prediction['status'] == 'readout_failure'
                    and type(prediction['failure_type']) is str and prediction['failure_type'] and prediction['answer'] is None,
                    'Missing original terminal readout failure')
            continue
        require(set(prediction) == fields | {'readout'}, 'Inconsistent fields on completed readout')
        readout = prediction['readout']
        answer = readout['answer']
        support = answer in ('supported', 'unsupported')
        procedure = procedure_teaching_token_boundary.route_syntax(answer)
        valid = procedure if capability.endswith('_procedure') else support
        require(answer == prediction['answer'] and (answer is None or procedure or support)
                and prediction['status'] == ('predicted' if valid else 'malformed')
                and readout['protocol'] == procedure_answer_readout.PROTOCOL,
                'Answer, protocol or status differs from the registered decision')
        require((readout.get('branch_id') == branch if branch is not None else 'branch_id' not in readout),
                'Readout belongs to a different query branch')
        ids = readout['generated_ids']
        require(type(ids) in (tuple, list) and all(type(t) is int and t >= 0 for t in ids),
                'Missing original output tokens')
        mission_readout_work.verify(readout, expected, condition=condition, prefix_tokens=result['forced_prefix_tokens'],
                                    max_new_tokens=1024, producer=model.producer_identity)
        # The original decoder appends the stopping token and exits at its first EOS.
        # A syntactically malformed answer is still subject to this sampling rule.
        if readout['stop_reason'] == 'eos':
            require(ids[-1] == EOS_ID and ids.count(EOS_ID) == 1, 'Generated IDs disagree with decoder stop at EOS')
        else:
            require(EOS_ID not in ids, 'Generated IDs disagree with decoder stop at the token limit')
        if tokenizer is not None:
            require(procedure_answer_readout.parse_answer(tokenizer, ids, readout['stop_reason']) == answer,
                    'Original tokenizer parses a different answer from the generated IDs')
        for key in totals:
            totals[key] += readout[key]
    work = result['token_work']
    trace = result['experience_trace']
    require([(e['phase'], e['stage']) for e in trace] == trace_order and all(
        type(e['input_tokens']) is int and e['input_tokens'] >= 0 and _seconds(e['seconds']) and
        (e['phase'] != 'session_reset' or e['input_tokens'] == 0) for e in trace),
        'Experience trace differs from the reached history stages')
    if condition == 'native' and not failed:
        acquired = sum(e['input_tokens'] for e in trace if e['phase'] in ('preparation', 'acquisition'))
        replayed = sum(e['input_tokens'] for e in trace if e['phase'] == 'replay')
        require(acquired == bounds['acquisition_tokens'] and replayed == bounds['replay_tokens'],
                'Experience token counts differ from admitted bounds')
    experience = sum(event['input_tokens'] for event in trace)
    require(work['readouts_intended'] == len(planned) and work['readouts_accounted'] == len(predictions) - int(failed)
            and work['complete'] is (not failed) and work['experience_input_tokens'] == experience
            and work['readout_tokens'] == totals and work['known_forward_input_tokens'] == experience
            + sum(totals.values()) - totals['output_tokens'], 'Reported numerical work differs from the original decisions')
    return {'completed': not failed, 'decisions_intended': len(planned), 'decisions_accounted': work['readouts_accounted'],
            'answers_reparsed_with_tokenizer': tokenizer is not None}


def run_representative(selection, *, expected_selection_sha256, arm, comparison, history, registry, receipt, owner, profile=None):
    """Return the complete numerical original, including any explicitly failed prefix.

    Supply the exact selection file bytes and independently selected SHA256. The
    historical comparison and registry use their original JSON digest convention.
    No answer labels or earlier predictions enter a model request through this API.
    """
    from .native_representative_resources import ResourceProfile
    import checkpoint_owner
    import matched_training_binding
    import mission_evaluation
    import mission_readout_work

    for module in (checkpoint_owner, matched_training_binding, mission_evaluation, mission_readout_work):
        _source(module)
    digest = matched_training_binding.digest
    selected, model = _selected(selection, expected_selection_sha256, arm)
    require(comparison['schema'] == 'full-measured-shared-comparison-binding-v1' and
            model.comparison_identity == comparison['identity'] == digest({k: v for k, v in comparison.items() if k != 'identity'})
            and comparison['condition'] == arm and comparison['max_new_tokens'] == 1024
            and comparison['tokenizer_id'] == comparison['assets_identity'] == model.base_identity,
            'Comparison identity, arm, base or horizon differs from the selected binding')
    _representative_row(comparison, 'training', selected['history_selection']['training'])
    row = _representative_row(comparison, 'development', selected['history_selection']['development'])
    require(digest(history) == row['receipt']['result']['history_identity'] and history == row['history']
            and receipt == row['receipt'] and receipt['binding'] == row['receipt_binding']
            and digest(registry) == comparison['registry_identity'], 'Selected history, bounds or registry differs')
    require(type(owner) is checkpoint_owner.CheckpointOwner and owner.completed_updates == 24
            and owner.checkpoint_sha256 == model.sha256 and owner.producer_id == model.producer_identity
            and owner.tokenizer_id == model.base_identity and owner.binding.recipe['base_asset_sha256'] == model.base_identity
            and owner.binding.recipe['candidate'] is (arm == 'native_candidate'), 'Restored checkpoint, tokenizer or updater differs')
    restored = getattr(owner, 'restore_report', None)
    require(type(restored) is dict and restored['schema'] == 'mission-checkpoint-reload-v1'
            and restored['checkpoint_sha256'] == model.sha256 and restored['producer_identity'] == model.producer_identity
            and restored['completed_updates'] == 24 and restored['optimizer_equal'] is True,
            'Missing the full comparison checkpoint restoration observation')
    owner.check()
    condition = 'complete_evidence' if arm == 'complete_evidence' else 'native'
    device = str(owner.model.get_input_embeddings().weight.device)
    if profile is None:
        profile = ResourceProfile(device=device)
    require(profile.device == device, 'Resource profile belongs to another device')
    with profile.stage('evaluate'):
        result = mission_evaluation.evaluate(owner.model, owner.binding, history, registry, receipt, owner.tokenizer,
            registry_identity=comparison['registry_identity'], receipt_binding=row['receipt_binding'],
            tokenizer_id=model.base_identity, condition=condition, max_new_tokens=1024)
    owner.check()
    assess_predictions(result, row=row, model=model, registry_identity=comparison['registry_identity'],
                       recipe_identity=digest(owner.binding.recipe), tokenizer=owner.tokenizer)
    generated_text = [
        owner.tokenizer.decode(list(p['readout']['generated_ids']), skip_special_tokens=False,
                               clean_up_tokenization_spaces=False)
        for p in result['predictions'] if 'readout' in p
    ]
    return dict(schema='alpha-native-representative-development/1', arm=arm, model_binding_sha256=model.binding_sha256,
                selection_sha256=expected_selection_sha256, packet_sha256=selected['packet_sha256'],
                checkpoint_sha256=model.sha256, comparison_identity=model.comparison_identity,
                completed=result['token_work']['complete'], restore=restored, resource_profile=profile.report(),
                predictions=result, raw_generated_text=generated_text, sources=dict(_SOURCE_PINS))
