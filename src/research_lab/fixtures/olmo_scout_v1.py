"""Three deterministic engineering episodes, NOT an admitted research corpus.

Two mechanisms only: positive Horn conjunction/alternatives and an event ledger
with a historical overdraft flag. Labels are computed here by executable rules;
verify_episode independently recomputes them using a different formulation.
Neither evaluator is available in model inference. Counterfactual ledger siblings
share the same semantic group; these fixtures cannot establish held-out transfer.
"""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from research_lab.backends.olmo_lifecycle_v1.experience import (Declaration, Episode, ObservedEvent, ProposedAction,
                        Question, SourceNode, VerifiedOutcome, World)

HORN_GROUP = 'engineering-only:positive-horn-and-or-depth-two-v1'
LEDGER_GROUP = 'engineering-only:ordered-deltas-sticky-overdraft-local-floor-v1'
ANSWER_SUFFIX = ' Answer True or False.'
HORN_SEMANTICS = (
    'A premise is supported when its available field is True. Each route supports '
    'its conclusion only when every member of all_of is supported. Different '
    'routes to the same conclusion are alternatives: any satisfied route suffices. '
    'Apply these rules repeatedly; anything not derivable is unsupported, not '
    'negated. A source_change overrides the named primitive field for subsequent '
    'questions; all other premises and routes retain their values.'
)
LEDGER_RULES = (
    'Start with balance 0, overdraft_floor 0, and ever_overdrawn False. '
    'A delta transaction adds its value to balance, then sets ever_overdrawn to '
    'True if the new balance is strictly below the active overdraft_floor. '
    'Otherwise retain the flag. A source change replaces overdraft_floor for '
    'future transactions only; it never changes balance or reevaluates history. '
    'Annotations have no effect. A proposed transaction is hypothetical and '
    'does not alter the observed state.'
)
HISTORY_QUESTION = 'Has any observed transaction caused an overdraft?' + ANSWER_SUFFIX
BALANCE_QUESTION = 'Is the current balance nonnegative?' + ANSWER_SUFFIX
PROPOSED_QUESTION = 'Would the proposed transaction leave balance below the active overdraft floor?' + ANSWER_SUFFIX


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def _checker_id(name):
    # Provenance binds this exact checker/generator implementation, not a promise
    # that an externally selected corpus has been independently admitted.
    return name + ':sha256:' + hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _outcomes(questions, values, checker):
    return tuple(VerifiedOutcome('outcome-' + question.request_id, question.request_id,
                                 str(bool(value)), checker)
                 for question, value in zip(questions, values, strict=True))


def _event(index, kind, source, operation):
    return ObservedEvent(index, kind, _json(operation), (source,))


def _horn_initial(world):
    """Validate source/declaration agreement and return only primitive facts."""
    available, routes = {}, {}
    sources = {s.source_id: s for s in world.sources}
    if (sources.get('horn-semantics') != SourceNode('horn-semantics', 'v1', HORN_SEMANTICS)
            or set(sources) != {'horn-semantics', 'premise-A', 'premise-B', 'premise-D',
                                'premise-E', 'premise-N', 'r-joint', 'r-alternative', 'r-next'}):
        raise ValueError('complete explicit Horn semantics and sources required')
    for declaration in world.declarations:
        if declaration.kind == 'premise':
            if declaration.conclusion in available:
                raise ValueError('duplicate Horn premise')
            available[declaration.conclusion] = declaration.available
            expected = {'premise': declaration.conclusion, 'available': declaration.available}
        else:
            routes[declaration.declaration_id] = (declaration.conclusion, declaration.prerequisites)
            expected = {'supports': declaration.conclusion, 'all_of': list(declaration.prerequisites)}
        if json.loads(sources[declaration.source_id].text) != expected:
            raise ValueError('Horn source/declaration disagreement')
    if set(available) != {'A', 'B', 'D', 'E', 'N'} or routes != {
            'r-joint': ('C', ('A', 'B')), 'r-alternative': ('C', ('D',)), 'r-next': ('F', ('C', 'E'))}:
        raise ValueError('not the bounded engineering Horn mechanism')
    return available, routes


def _horn_apply(available, routes, event):
    operation = json.loads(event.text)
    if event.kind != 'source_change':
        raise ValueError('Horn fixture edits must be explicit source changes')
    if set(operation) == {'operation', 'premise', 'available'} and operation['operation'] == 'set_availability':
        atom = operation['premise']
        if atom not in available or type(operation['available']) is not bool or event.source_ids != ('premise-' + atom,):
            raise ValueError('invalid source-bound premise update')
        available[atom] = operation['available']
    elif set(operation) == {'operation', 'route', 'all_of'} and operation['operation'] == 'replace_route':
        if operation['route'] != 'r-next' or operation['all_of'] not in (['C', 'E'], ['C', 'E', 'D']) or event.source_ids != ('r-next',):
            raise ValueError('invalid bounded route update')
        routes['r-next'] = ('F', tuple(operation['all_of']))
    else:
        raise ValueError('unknown Horn update')


def _horn_forward(available, routes):
    support = {atom for atom, active in available.items() if active}
    for _ in range(8):
        new = support | {target for target, prerequisites in routes.values() if set(prerequisites) <= support}
        if new == support:
            return support
        support = new
    raise ValueError('fixture closure did not terminate')


def _horn_backward(atom, available, routes, trail=()):
    # Independent query-directed formulation, rather than cached forward labels.
    if atom in trail:
        raise ValueError('cyclic fixture')
    return available.get(atom, False) or any(
        target == atom and all(_horn_backward(p, available, routes, trail + (atom,)) for p in prerequisites)
        for target, prerequisites in routes.values())


def horn_episode():
    premises = {'A': True, 'B': True, 'D': False, 'E': True, 'N': True}
    rules = {'r-joint': ('C', ('A', 'B')), 'r-alternative': ('C', ('D',)), 'r-next': ('F', ('C', 'E'))}
    declarations = tuple(Declaration('p-' + atom, 'premise-' + atom, 'premise', atom, available=active)
                         for atom, active in premises.items()) + tuple(
        Declaration(name, name, 'route', target, prerequisites) for name, (target, prerequisites) in rules.items())
    sources = (SourceNode('horn-semantics', 'v1', HORN_SEMANTICS),) + tuple(SourceNode('premise-' + atom, 'v1', _json({'premise': atom, 'available': active}))
                    for atom, active in premises.items()) + tuple(
        SourceNode(name, 'v1', _json({'supports': target, 'all_of': list(prerequisites)}))
        for name, (target, prerequisites) in rules.items())
    world = World(sources, declarations, HORN_GROUP)
    events = (
        _event(1, 'source_change', 'premise-A', {'operation': 'set_availability', 'premise': 'A', 'available': False}),
        _event(2, 'source_change', 'premise-N', {'operation': 'set_availability', 'premise': 'N', 'available': False}),
        _event(3, 'source_change', 'premise-A', {'operation': 'set_availability', 'premise': 'A', 'available': True}),
        _event(4, 'source_change', 'r-next', {'operation': 'replace_route', 'route': 'r-next', 'all_of': ['C', 'E', 'D']}),
        _event(5, 'source_change', 'r-next', {'operation': 'replace_route', 'route': 'r-next', 'all_of': ['C', 'E']}),
    )
    questions, values = [], []
    available, routes = _horn_initial(world)
    for index in range(len(events) + 1):
        if index:
            _horn_apply(available, routes, events[index - 1])
        support = _horn_forward(available, routes)
        for atom in ('C', 'F', 'D', 'N'):
            questions.append(Question(f'horn-{index}-{atom}', index, f'Is {atom} supported?' + ANSWER_SUFFIX))
            values.append(atom in support)
    episode = Episode(world, events, tuple(questions), _outcomes(questions, values, _checker_id('scout-forward-horn-v1')))
    verify_episode(episode)
    return episode


@dataclass
class _Ledger:
    balance: int = 0
    floor: int = 0
    ever: bool = False

    def apply(self, event):
        operation, value = _ledger_operation(event)
        if operation == 'delta':
            self.balance += value
            self.ever |= self.balance < self.floor
        elif operation == 'set_overdraft_floor':
            self.floor = value


def _ledger_operation(event):
    operation = json.loads(event.text)
    if type(operation) is not dict or set(operation) != {'operation', 'value'} or event.source_ids != ('ledger',):
        raise ValueError('invalid ledger event')
    name, value = operation['operation'], operation['value']
    if name == 'delta' and event.kind == 'action' and type(value) is int and abs(value) <= 2:
        return name, value
    if name == 'set_overdraft_floor' and event.kind == 'source_change' and type(value) is int and value in (-1, 0):
        return name, value
    if name == 'annotation' and event.kind == 'observation' and value == 'blue':
        return name, value
    raise ValueError('unadmitted ledger operation')


def _ledger_reference(events):
    """Independent reference: prefix sums + the latest policy before each delta."""
    parsed = [_ledger_operation(event) for event in events]
    deltas = [(i, value) for i, (operation, value) in enumerate(parsed) if operation == 'delta']
    floors = [(i, value) for i, (operation, value) in enumerate(parsed) if operation == 'set_overdraft_floor']
    balance = sum(value for _, value in deltas)
    floor = floors[-1][1] if floors else 0
    ever = any(sum(v for j, v in deltas if j <= index) <
               next((v for j, v in reversed(floors) if j < index), 0)
               for index, _ in deltas)
    return balance, floor, ever


def ledger_episode(with_prior_overdraft=False):
    if type(with_prior_overdraft) is not bool:
        raise ValueError('ledger variant must be boolean')
    world = World((SourceNode('ledger', 'v1', LEDGER_RULES),), (), LEDGER_GROUP)
    first = -2 if with_prior_overdraft else 2
    operations = [('action', 'delta', first), ('action', 'delta', -first),
                  ('observation', 'annotation', 'blue'), ('source_change', 'set_overdraft_floor', -1),
                  ('action', 'delta', -1), ('action', 'delta', 1),
                  ('source_change', 'set_overdraft_floor', 0)]
    events = tuple(_event(i, kind, 'ledger', {'operation': operation, 'value': value})
                   for i, (kind, operation, value) in enumerate(operations, 1))
    state, questions, values = _Ledger(), [], []
    for index in range(len(events) + 1):
        if index:
            state.apply(events[index - 1])
        for name, text, value, action in (
                ('history', HISTORY_QUESTION, state.ever, None),
                ('balance', BALANCE_QUESTION, state.balance >= 0, None),
                ('proposal', PROPOSED_QUESTION, state.balance - 1 < state.floor,
                 ProposedAction('transaction', _json({'operation': 'delta', 'value': -1})))):
            questions.append(Question(f'ledger-{index}-{name}', index, text, action))
            values.append(value)
    episode = Episode(world, events, tuple(questions), _outcomes(questions, values, _checker_id('scout-ledger-machine-v1')))
    verify_episode(episode)
    return episode


def verify_episode(episode):
    """Recompute every label from permitted inputs, never from stored labels."""
    if not isinstance(episode, Episode):
        raise ValueError('Episode required')
    outcomes = {outcome.request_id: outcome for outcome in episode.outcomes}
    expected = {}
    for question in episode.questions:
        events = episode.events[:question.after_event]
        if episode.world.semantic_group == HORN_GROUP:
            available, routes = _horn_initial(episode.world)
            for event in events:
                _horn_apply(available, routes, event)
            match = re.fullmatch(r'Is ([A-Z]) supported\? Answer True or False\.', question.text)
            if not match or question.proposed_action is not None:
                raise ValueError('unknown Horn question')
            answer = _horn_backward(match[1], available, routes)
        elif episode.world.semantic_group == LEDGER_GROUP:
            if episode.world.sources != (SourceNode('ledger', 'v1', LEDGER_RULES),) or episode.world.declarations:
                raise ValueError('not the bounded ledger mechanism')
            balance, floor, ever = _ledger_reference(events)
            if question.text == HISTORY_QUESTION and question.proposed_action is None:
                answer = ever
            elif question.text == BALANCE_QUESTION and question.proposed_action is None:
                answer = balance >= 0
            elif question.text == PROPOSED_QUESTION and question.proposed_action == ProposedAction('transaction', _json({'operation': 'delta', 'value': -1})):
                answer = balance - 1 < floor
            else:
                raise ValueError('unknown ledger question/action')
        else:
            raise ValueError('unknown engineering mechanism; not a generic admission checker')
        expected[question.request_id] = str(bool(answer))
        if outcomes[question.request_id].value != expected[question.request_id]:
            raise ValueError(f'executable label mismatch for {question.request_id}')
    return expected


def build_scout_episodes():
    return (horn_episode(), ledger_episode(False), ledger_episode(True))


def write_scout_json(path):
    """Create, never overwrite, deterministic Episode-compatible JSON records."""
    path = Path(path)
    content = json.dumps([episode.to_dict() for episode in build_scout_episodes()],
                         sort_keys=True, indent=2) + '\n'
    with path.open('x', encoding='utf-8') as handle:
        handle.write(content)
    return {'path': str(path.resolve()), 'sha256': hashlib.sha256(content.encode()).hexdigest(),
            'episodes': 3, 'mechanism_groups': 2, 'questions': 72,
            'admission': 'engineering-fixtures-only; no held-out-transfer claim'}
