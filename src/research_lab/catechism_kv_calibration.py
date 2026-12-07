"""Source-pinned KV-cache calibration. Stage sequencing uses the original journal and instrument."""
from pathlib import Path

from . import catechism_local_investigation as legacy
from . import catechism_prompt_format as formatting
from .backends import catechism_proposal as numerical
from . import local_lookup_journal as journal
from .backends import catechism_kv_turn as local_turn
from .catechism_local_investigation import PHASES, _SCOPE, _limits, _sha, _source
from .contracts import canonical_json, digest, require, require_digest
from .instruments import catechism_local_lookup as calibration
from .rust_client_v1 import Conflict


def _implementation():
    base = legacy._implementation()
    return {**base, "base_supervisor_sha256": base["supervisor_sha256"],
            "supervisor_sha256": _sha(Path(__file__).read_bytes())}


def make_plan(handle, parent, source, *, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib, prompt_format="raw"):
    plan = legacy.make_plan(handle, parent, source, max_new_tokens=max_new_tokens,
                            stop_token_ids=stop_token_ids, timeout_seconds=timeout_seconds,
                            memory_mib=memory_mib, prompt_format=prompt_format)
    return {**plan, "model": local_turn.from_parent_selection(plan["model"]),
            "implementation": {**plan["implementation"], **_implementation()}}


def check_plan(episode, handle, plan, expected_plan_sha256, *, verify_executable=False):
    """Verify the locator and the submitted bytes. The caller separately checks active grants."""
    pin = expected_plan_sha256
    require_digest(pin)
    episode._check_handle(handle)
    fields = {'schema', *_SCOPE, 'source', 'tool', 'limits', 'model', 'implementation'}
    chat = plan.get('schema') == 'catechism-local-investigation-plan/2'
    if chat:
        fields.add('chat_renderer')
    require(digest(plan) == pin and (chat or plan['schema'] == 'catechism-local-investigation-plan/1') and
            set(plan) == fields and
            all(plan[k] == handle[k] for k in _SCOPE) and plan['tool'] == calibration.TOOL,
            'Plan differs from the pinned investigation')
    _source(plan['source'])
    _limits(**plan['limits'])
    require(plan['model']['schema'] == local_turn.SCHEMA and plan['model']['decoder'] == local_turn.DECODER and
            plan['model']['renderer'] == local_turn.RENDERER, 'Unknown local model selection')
    if chat:
        formatting.validate(plan)
    if verify_executable:
        local_turn.verify_selection(plan["model"])
        implementation = formatting.implementation(_implementation()) if chat else _implementation()
        require(plan['implementation'] == implementation, 'Executable release differs from the accepted plan')


def _check_turn(turn, plan, prompt, opening):
    pins, limits = plan['model'], plan['limits']
    r = turn['receipt']
    generation = {**legacy._generation(limits), 'use_cache': True}
    decode_id = digest(['catechism-local-decode/2', digest(pins), generation,
                        limits['timeout_seconds'], limits['memory_mib']])
    require(turn['schema'] == 'catechism-local-turn/2' and turn['renderer'] == pins['renderer'] and
            turn['selection_sha256'] == digest(pins) and turn['decode_sha256'] == decode_id and
            turn['receipt_sha256'] == digest(r), 'Local turn receipt or decoding identity differs')
    require(r['schema'] == 'catechism-local-proposal/2' and r['role'] == 'parent' and
            r['prompt'].encode() == prompt and r['prompt_sha256'] == _sha(prompt) and
            r['decoded_text_sha256'] == _sha(r['decoded_text'].encode()) and
            r['model_id'] == pins['parent_model_id'] and r['parent_sha256'] == pins['parent_sha256'] and
            r['tokenizer_sha256'] == pins['tokenizer_sha256'] and r['runtime'] == pins['reader_runtime'] and
            r['candidate_sha256'] is None and r['adapter_sha256'] is None and
            r['source_sha256'] == pins['decoder_source_sha256'] and canonical_json(r['generation']) == canonical_json(generation) and
            all(r[k] == limits[k] for k in ('timeout_seconds', 'memory_mib')),
            'Numerical turn differs from its complete prompt, checkpoint or settings')
    require_digest(r['tensor_sha256'])
    generated = r['generated_token_ids']
    require(type(generated) is list and len(generated) == r['generated_length'] and
            type(r['generated_length']) is int and 1 <= len(generated) <= limits['max_new_tokens'] and type(r['prompt_token_ids']) is list and
            len(r['prompt_token_ids']) > 0 and all(type(t) is int and t >= 0 for tokens in
            (r['prompt_token_ids'], generated) for t in tokens), 'Missing complete numerical token trace')
    stops = generation['stop_token_ids']
    require(not any(t in stops for t in generated[:-1]) and
            ((generated[-1] in stops and r['stop_reason'] == 'stop_token') or
             (generated[-1] not in stops and r['stop_reason'] == 'max_new_tokens' and
              len(generated) == generation['max_new_tokens'])), 'Invalid local cache termination')
    require(type(r['model_context_tokens']) is int and
            len(r['prompt_token_ids']) + generation['max_new_tokens'] <= min(r['model_context_tokens'], 16384),
            'Cached turn exceeds its model context')
    if opening is not None:
        require(r['tensor_sha256'] == opening['turn']['receipt']['tensor_sha256'],
                'Effective tensors changed between investigator turns')
    protocol = local_turn.protocol_content(r, pins)
    require(turn['protocol_content'] == protocol, 'Protocol view differs from the recorded decode')
    return protocol['text']


class _Stages(legacy._Stages):
    """Verified predecessor originals for one supervised request, cached only for this call."""
    def __init__(self, episode, handle, plan, pin, *, verify_executable=False):
        check_plan(episode, handle, plan, pin, verify_executable=verify_executable)
        self.episode, self.handle, self.plan, self.pin = episode, handle, plan, pin
        self.source = plan['source']
        self.model = plan['model']['parent_model_id']
        self.originals = {}

    def payload(self, phase, *, parent=None, original=None):
        """Construct or verify one stage. With original supplied, no decoding is possible."""
        if phase == 'measurement':
            return super().payload(phase, parent=parent, original=original)
        opening = self.previous(phase)
        base = dict(schema='catechism-local-investigation-stage/1', phase=phase, plan_sha256=self.pin,
                    model_id=self.model, opening_sha256=digest(opening) if opening else None)
        result = self.originals['measurement']['result'].encode() if phase == 'revision' else None
        if 'chat_renderer' in self.plan:
            followup = calibration.followup_content(result) if opening is not None else None
            prompt, base['prompt_format'] = formatting.render_turn(self.plan, calibration.start_content(), opening, followup)
        else:
            prompt = (calibration.start_prompt() if phase == 'request' else calibration.continuation_prompt(
                opening['turn']['protocol_content']['text'], result,
                recorded_request_text=opening['turn']['receipt']['decoded_text']))
        turn = (local_turn.decode(parent, self.plan['model'], prompt, **self.plan['limits'])
                if original is None else original['turn'])
        text = _check_turn(turn, self.plan, prompt, opening)
        if 'prompt_format' in base:
            formatting.verify_token_framing(self.plan, base['prompt_format'], turn)
        assessment = calibration.parse_request(text) if phase == 'request' else calibration.judge(text, result)
        return {**base, 'turn': turn, 'assessment': assessment,
                'delivered_sha256': _sha(result) if result is not None else None}


def run_stage(episode, handle, *, plan, expected_plan_sha256, phase, parent, workdir):
    stages = _Stages(episode, handle, plan, expected_plan_sha256, verify_executable=True)
    args = stages.args(phase)
    def check_numerical_capacity():
        if phase != "measurement":
            numerical.check_worker_memory(plan["limits"]["memory_mib"])

    if phase != 'measurement':
        formatting.verify_parent(plan, parent)
    stages.previous(phase)
    return journal.run_once(episode, handle, **args, workdir=workdir,
                            operation=lambda: canonical_json(stages.payload(phase, parent=parent)),
                            validate=lambda raw: stages.verify(phase, raw),
                            before_new_work=check_numerical_capacity)


def collect_stage(episode, handle, *, plan, expected_plan_sha256, phase, workdir):
    stages = _Stages(episode, handle, plan, expected_plan_sha256)
    return journal.collect_once(episode, handle, **stages.args(phase), workdir=workdir,
                                validate=lambda raw: stages.verify(phase, raw))


def read_stage(episode, handle, *, plan, expected_plan_sha256, phase):
    stages = _Stages(episode, handle, plan, expected_plan_sha256)
    return canonical_json(stages.read(phase))


def lookup(episode, handle, *, plan, expected_plan_sha256):
    stages = _Stages(episode, handle, plan, expected_plan_sha256)
    head = episode.lab.info()['head']
    view = {}
    for phase in PHASES:
        row = journal.status(episode, handle, **stages.args(phase))
        view[phase] = {'status': row['status'] if row else 'not_started'}
        if row and row['status'] == 'returned':
            result = stages.read(phase)
            view[phase].update(sha256=row['result']['sha256'], size_bytes=row['result']['size_bytes'])
            if 'assessment' in result:
                view[phase]['assessment'] = result['assessment']
    opening = stages.originals.get('request')
    if not opening:
        outcome = 'not_started' if view['request']['status'] == 'not_started' else 'incomplete'
    elif opening['assessment']['status'] != 'requested':
        outcome = 'request_' + opening['assessment']['status']
    elif 'measurement' not in stages.originals:
        outcome = 'awaiting_measurement'
    elif 'withheld' not in stages.originals:
        outcome = 'awaiting_control'
    elif 'revision' not in stages.originals:
        outcome = 'awaiting_revision'
    else:
        outcome = 'passed' if all(stages.originals[p]['assessment']['passed'] for p in ('withheld','revision')) else 'failed'
    if episode.lab.info()['head'] != head:
        raise Conflict('Investigation view changed during lookup; reopen for the current status')
    return {'schema': 'catechism-local-investigation-view/1', 'model_id': stages.model,
            'plan_sha256': expected_plan_sha256, 'stages': view, 'outcome': outcome}
