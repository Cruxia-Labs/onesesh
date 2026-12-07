"""A supervised, four-stage local calibration on one pinned writable checkpoint.

The numerical calls run in fresh processes. The complete prior turn and the
selected tool response provide visible continuity. Only an authenticated operator
can admit a stage, and a read never starts or collects one.
"""
import hashlib
import json
from pathlib import Path

from . import catechism_prompt_format as formatting
from .backends import catechism_proposal as numerical
from . import local_lookup_journal as journal
from .backends import catechism_local_turn as local_turn
from .catechism_codex import _name
from .contracts import canonical_json, digest, require, require_digest
from .instruments import catechism_local_lookup as calibration
from .rust_client_v1 import Conflict


PHASES = {"request": (), "measurement": ("request",), "withheld": ("request",),
          "revision": ("measurement", "withheld")}
_SCOPE = ("generation", "session_id", "investigation_id")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _implementation():
    return {label: _sha(Path(path).read_bytes()) for label, path in (
        ("supervisor_sha256", __file__), ("instrument_sha256", calibration.__file__),
        ("journal_sha256", journal.__file__))}


def _source(source):
    require(type(source) is dict and set(source) == {"grant_id", "grant_version", "sha256"},
            "Expected a single versioned calibration source")
    _name(source['grant_id'])
    require_digest(source['sha256'])
    require(type(source['grant_version']) is int and source['grant_version'] >= 1, "Invalid grant version")
    return dict(source)


def _limits(max_new_tokens, stop_token_ids, timeout_seconds, memory_mib):
    require(type(max_new_tokens) is int and 1 <= max_new_tokens <= 1024 and
            type(stop_token_ids) in (list, tuple) and len(stop_token_ids) <= 64 and
            all(type(i) is int and 0 <= i < 2**32 for i in stop_token_ids) and
            len(set(stop_token_ids)) == len(stop_token_ids), "Invalid local generation limits")
    require(type(timeout_seconds) is int and 1 <= timeout_seconds <= 600 and
            type(memory_mib) is int and 128 <= memory_mib <= numerical.MAX_WORKER_MEMORY_MIB, "Invalid local resource limits")
    return dict(max_new_tokens=max_new_tokens, stop_token_ids=list(stop_token_ids),
                timeout_seconds=timeout_seconds, memory_mib=memory_mib)


def make_plan(handle, parent, source, *, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib, prompt_format="raw"):
    """Inspect local files and construct an immutable proposal. Issues no command."""
    limits = _limits(max_new_tokens, stop_token_ids, timeout_seconds, memory_mib)
    plan = {"schema": "catechism-local-investigation-plan/1", **{k: handle[k] for k in _SCOPE},
            "source": _source(source), "tool": calibration.TOOL, "limits": limits,
            "model": local_turn.prepare_parent(parent), "implementation": _implementation()}
    return formatting.select(plan, parent, prompt_format)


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
    require(plan['model']['schema'] == 'catechism-local-parent-selection/1' and
            plan['model']['renderer'] == local_turn.RENDERER, 'Unknown local model selection')
    if chat:
        formatting.validate(plan)
    if verify_executable:
        implementation = formatting.implementation(_implementation()) if chat else _implementation()
        require(plan['implementation'] == implementation, 'Executable release differs from the accepted plan')


def _source_bytes(episode, handle, source):
    return episode.read_evidence(handle, source['grant_id'], grant_version=source['grant_version'],
                                 expected_sha256=source['sha256'])


def _generation(limits):
    return dict(method='greedy_argmax', max_new_tokens=limits['max_new_tokens'],
                stop_token_ids=limits['stop_token_ids'], add_special_tokens=False,
                skip_special_tokens=False, chat_template=None, truncation=False, padding=False,
                use_cache=False, device='cpu', dtype='float32', threads=1)


def _check_turn(turn, plan, prompt, opening):
    pins, limits = plan['model'], plan['limits']
    r = turn['receipt']
    generation = _generation(limits)
    decode_id = digest(['catechism-local-decode/1', digest(pins), generation,
                        limits['timeout_seconds'], limits['memory_mib']])
    require(turn['schema'] == 'catechism-local-turn/1' and turn['renderer'] == pins['renderer'] and
            turn['selection_sha256'] == digest(pins) and turn['decode_sha256'] == decode_id and
            turn['receipt_sha256'] == digest(r), 'Local turn receipt or decoding identity differs')
    require(r['schema'] == 'catechism-local-proposal/1' and r['role'] == 'parent' and
            r['prompt'].encode() == prompt and r['prompt_sha256'] == _sha(prompt) and
            r['decoded_text_sha256'] == _sha(r['decoded_text'].encode()) and
            r['model_id'] == pins['parent_model_id'] and r['parent_sha256'] == pins['parent_sha256'] and
            r['tokenizer_sha256'] == pins['tokenizer_sha256'] and r['runtime'] == pins['reader_runtime'] and
            r['source_sha256'] == pins['decoder_source_sha256'] and r['generation'] == generation and
            all(r[k] == limits[k] for k in ('timeout_seconds', 'memory_mib')),
            'Numerical turn differs from its complete prompt, checkpoint or settings')
    require_digest(r['tensor_sha256'])
    generated = r['generated_token_ids']
    require(type(generated) is list and len(generated) == r['generated_length'] and
            1 <= len(generated) <= limits['max_new_tokens'] and type(r['prompt_token_ids']) is list and
            len(r['prompt_token_ids']) > 0 and all(type(t) is int and t >= 0 for tokens in
            (r['prompt_token_ids'], generated) for t in tokens), 'Missing complete numerical token trace')
    if opening is not None:
        require(r['tensor_sha256'] == opening['turn']['receipt']['tensor_sha256'],
                'Effective tensors changed between investigator turns')
    protocol = local_turn.protocol_content(r, pins)
    require(turn['protocol_content'] == protocol, 'Protocol view differs from the recorded decode')
    return protocol['text']


class _Stages:
    """Verified predecessor originals for one supervised request, cached only for this call."""
    def __init__(self, episode, handle, plan, pin, *, verify_executable=False):
        check_plan(episode, handle, plan, pin, verify_executable=verify_executable)
        self.episode, self.handle, self.plan, self.pin = episode, handle, plan, pin
        self.source = plan['source']
        self.model = plan['model']['parent_model_id']
        self.originals = {}

    def args(self, phase):
        require(phase in PHASES, 'Unknown local investigation phase')
        return dict(plan_sha=self.pin, phase=phase, after=PHASES[phase], source=self.source)

    def previous(self, phase):
        for previous in PHASES[phase]:
            self.read(previous)
        opening = self.originals.get('request') if phase != 'request' else None
        if opening is not None:
            require(opening['assessment']['status'] == 'requested', 'The model did not request a measurement')
        return opening

    def payload(self, phase, *, parent=None, original=None):
        """Construct or verify one stage. With original supplied, no decoding is possible."""
        opening = self.previous(phase)
        base = dict(schema='catechism-local-investigation-stage/1', phase=phase, plan_sha256=self.pin,
                    model_id=self.model, opening_sha256=digest(opening) if opening else None)
        if phase == 'measurement':
            source_bytes = _source_bytes(self.episode, self.handle, self.source)
            result = calibration.measure(source_bytes, expected_source_sha256=self.source['sha256'])
            return {**base, 'tool': calibration.TOOL, 'result': result.decode(), 'result_sha256': _sha(result),
                    'source': self.source, 'requested_by': self.model, 'executed_by': 'supervised_local_instrument'}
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

    def verify(self, phase, raw):
        data = json.loads(raw)
        require(type(data) is dict and canonical_json(self.payload(phase, original=data)) == raw,
                'Returned stage differs from its purpose, inputs or assessment')
        return data

    def read(self, phase):
        self.args(phase)
        if phase not in self.originals:
            raw = journal.read_original(self.episode, self.handle, **self.args(phase))
            self.originals[phase] = self.verify(phase, raw)
        return self.originals[phase]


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
