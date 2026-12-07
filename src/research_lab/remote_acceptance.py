"""Private, source-pinned remote EFFECT acceptance, not scientific acceptance.

No provider adapter ships here. A coordinator explicitly supplies and reviews a
source-pinned readback implementation. Its authority is trusted local code, not
JSON, cryptographic attestation, a worker receipt, or permission to send. Real
adapters must own a durable one-use send commit and original dispatch response.
All output/sidecar bytes stay quarantined. This facade has no public HTTP route;
it cannot constrain arbitrary privileged Runtime/service/SQL mutations.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import wraps
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import stat

from .contracts import ContractError, canonical_json, digest
from .remote_admission import BINDING, RELEASE as ADMISSION_RELEASE, RemoteAdmission
from .remote_completion_v2 import COMPLETION, RemoteCompletionV2, validate_sidecars
from .remote_worker_contracts import _plain, validate_release, validate_request
from .remote_worker_io import _put_bytes, _read_bytes
from .runtime import Runtime

RELEASE = 'remote.acceptance.release.v1:'
SUBMISSION = 'remote.acceptance.submission.v1:'
OWNER = 'remote.acceptance.attempt.v1:'
OBSERVATION = 'remote.acceptance.observation.v1:'
HISTORY = 'remote.acceptance.history.v1:'
READBACK_COMMAND = 'remote.acceptance.readback_command.v1:'
ACCEPTANCE = 'remote.acceptance.effect.v1:'
MAX_OBSERVATIONS = 32
MAX_EVIDENCE_BYTES = 1024 * 1024
REFUSAL = 'Remote effect acceptance refused; inspect private original submission evidence'
NO_AUTHORITY = dict(dispatch_authorized=False, settlement_authorized=False,
                    reservation_released=False, scientific_verified=False)
DEPLOYMENT_FIELDS = {'account_scope_sha256', 'deployment_id', 'function_id', 'image', 'worker_release_sha256'}
FACT_FIELDS = {'submission_id', 'intent_sha256', 'dispatch_request_sha256', 'provider',
               *DEPLOYMENT_FIELDS, 'call_id', 'input_id', 'task_id', 'remote_job_id',
               'remote_invocation_id', 'terminal_state', 'return_binding'}
RETURN_FIELDS = {'schema_version', 'binding_id', 'request_sha256', 'release_sha256',
                 'custody_receipt_sha256', 'worker_request_sha256', 'manifest_sha256'}


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(value):
    _need(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None)


def _id(value):
    _need(type(value) is str and re.fullmatch(r'[A-Za-z0-9_.:/-]{1,200}', value) is not None)


def _cas(expected_head, command_id):
    _sha(expected_head); _id(command_id)


def _copy(value):
    return _plain(value)


def _hash(blob):
    return hashlib.sha256(blob).hexdigest()


def _insert(connection, key, value):
    _need(connection.execute('SELECT 1 FROM meta WHERE key=?', (key,)).fetchone() is None)
    connection.execute('INSERT INTO meta VALUES(?,?)', (key, canonical_json(value).decode()))


def _source(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    try:
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= 2 * MAX_EVIDENCE_BYTES)
        with os.fdopen(fd, 'rb', closefd=False) as source:
            blob = source.read(before.st_size + 1)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        _need(len(blob) == before.st_size and all(getattr(before, key) == getattr(after, key) for key in fields))
        return _hash(blob)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class ProviderObservation:
    """Return type of trusted readback code, not an externally accepted receipt.

    dispatch_response must be the retained original authenticated dispatch ACK;
    terminal_response is current authenticated readback. The implementation
    must join them to its prior one-use send commit for the supplied intent.
    Neither type identity nor these bytes authenticate their own provenance.
    """
    facts: dict
    dispatch_response: bytes
    terminal_response: bytes


class SourcePinnedObserver:
    """Privileged installed implementation plus an explicit reviewed closure.

    Paths/configuration are coordinator inputs, never investigator/HTTP data.
    Source and loaded method identities are rechecked before/after callbacks.
    This is drift detection, not a Python sandbox: implementation globals,
    native dependencies and authenticated client configuration remain trusted.
    """
    __slots__ = ('_paths', '_implementation', '_class', '_method', '_code', '_expected', '_pin_blob')

    def __setattr__(self, name, value):
        raise ContractError(REFUSAL)

    @_safe
    def __init__(self, implementation, *, source_files, expected_source_sha256, provider, deployment_identity):
        _id(provider)
        deployment = _copy(deployment_identity)
        _need(type(deployment) is dict and set(deployment) == DEPLOYMENT_FIELDS)
        for key in ('account_scope_sha256', 'worker_release_sha256'): _sha(deployment[key])
        for key in ('deployment_id', 'function_id'): _id(deployment[key])
        _need(type(deployment['image']) is str and re.fullmatch(r'[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}', deployment['image']))
        _need(type(source_files) is dict and 1 <= len(source_files) <= 32
              and type(expected_source_sha256) is dict and set(source_files) == set(expected_source_sha256))
        paths = {}
        for name, path in source_files.items():
            _need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', name)
                  and all(part not in {'.', '..'} for part in name.split('/')))
            _sha(expected_source_sha256[name])
            path = Path(path)
            _need(path.is_absolute())
            paths[name] = path
        cls = type(implementation)
        method = cls.__dict__.get('read_submission')
        _need(inspect.isfunction(method) and not inspect.iscoroutinefunction(method)
              and not inspect.isgeneratorfunction(method) and 'read_submission' not in vars(implementation)
              and method.__defaults__ is None and method.__kwdefaults__ is None and method.__closure__ is None)
        origin = Path(inspect.getsourcefile(cls)).resolve()
        _need(origin in {path.resolve() for path in paths.values()}
              and Path(method.__code__.co_filename).resolve() == origin)
        for name, value in dict(_implementation=implementation, _class=cls, _method=method, _code=method.__code__,
                                _paths=tuple(paths.items()), _expected=tuple(expected_source_sha256.items())).items():
            object.__setattr__(self, name, value)
        pin = dict(schema_version=1, provider=provider, deployment_identity=deployment,
                         implementation=f'{cls.__module__}:{cls.__qualname__}',
                         method_bytecode_sha256=_hash(method.__code__.co_code), source_sha256=dict(self._expected))
        object.__setattr__(self, '_pin_blob', canonical_json(pin))
        _observer_pins(self)

    @_safe
    def pins(self):
        pin = json.loads(self._pin_blob)
        _need(type(self._implementation) is self._class
              and self._class.__dict__.get('read_submission') is self._method
              and 'read_submission' not in vars(self._implementation)
              and self._method.__code__ is self._code
              and self._method.__defaults__ is None and self._method.__kwdefaults__ is None and self._method.__closure__ is None
              and _hash(self._method.__code__.co_code) == pin['method_bytecode_sha256'])
        _need({name: _source(path) for name, path in self._paths} == dict(self._expected))
        return pin

    @_safe
    def read_submission(self, intent):
        _observer_pins(self)
        value = self._method(self._implementation, _copy(intent))
        _observer_pins(self)
        _need(type(value) is ProviderObservation)
        for blob in (value.dispatch_response, value.terminal_response):
            _need(type(blob) is bytes and 0 < len(blob) <= MAX_EVIDENCE_BYTES)
        return ProviderObservation(_copy(value.facts), value.dispatch_response, value.terminal_response)


_OBSERVER_PINS = SourcePinnedObserver.pins
_OBSERVER_READ = SourcePinnedObserver.read_submission


def _observer_pins(observer):
    _need(type(observer) is SourcePinnedObserver and SourcePinnedObserver.pins is _OBSERVER_PINS
          and SourcePinnedObserver.read_submission is _OBSERVER_READ)
    return _OBSERVER_PINS(observer)


class _OutcomeRuntime(Runtime):
    """Only the fixed completed-outcome callback joins the outer transaction."""
    def __init__(self, runtime, connection):
        super().__init__(runtime.root)
        self.connection = connection

    def _mutate(self, kind, payload, action, **kwargs):
        _need(kind == 'attempt.outcome_recorded' and payload['status'] in {'completed', 'uncertain'}
              and payload['artifacts'] == [] and payload['actual_cost_nano_usd'] is None)
        return action(self.connection)


class RemoteAcceptance:
    __slots__ = ('runtime', 'observer', 'completion')

    def __setattr__(self, name, value):
        raise ContractError(REFUSAL)

    @_safe
    def __init__(self, runtime, *, observer):
        _need(type(self) is RemoteAcceptance and type(observer) is SourcePinnedObserver)
        object.__setattr__(self, 'runtime', runtime)
        object.__setattr__(self, 'observer', observer)
        object.__setattr__(self, 'completion', RemoteCompletionV2(runtime))

    @staticmethod
    @_safe
    def source_fingerprints():
        return {**RemoteCompletionV2.source_fingerprints(), 'remote_acceptance.py': _source(Path(__file__)),
                'remote_billing.py': _source(Path(__file__).with_name('remote_billing.py'))}

    def _release(self, connection):
        release = dict(schema_version=1, source_sha256=self.source_fingerprints(), observer_pins=_observer_pins(self.observer),
                       scope='completed_effect_only', billing='unknown_full_hold_or_verified_financial_lifecycle_v1', outputs='private_custody')
        sha = digest(release)
        _need(self.runtime._meta(connection, RELEASE + sha) == release)
        return sha

    @_safe
    def install_release(self, *, source_sha256, observer_pins, expected_head, command_id):
        _cas(expected_head, command_id)
        _need(source_sha256 == self.source_fingerprints() and observer_pins == _observer_pins(self.observer))
        release = dict(schema_version=1, source_sha256=_copy(source_sha256), observer_pins=_copy(observer_pins),
                       scope='completed_effect_only', billing='unknown_full_hold_or_verified_financial_lifecycle_v1', outputs='private_custody')
        sha = digest(release)
        def action(connection):
            _need(source_sha256 == self.source_fingerprints() and observer_pins == _observer_pins(self.observer))
            _insert(connection, RELEASE + sha, release)
            return dict(acceptance_release_sha256=sha, **NO_AUTHORITY)
        return self.runtime._mutate('remote.acceptance.release_installed', release, action,
                                    expected_head=expected_head, command_id=command_id)

    def _original(self, connection, binding_id):
        binding = self.runtime._meta(connection, BINDING + binding_id)
        _need(type(binding) is dict)
        installed = self.runtime._meta(connection, ADMISSION_RELEASE + binding['release_id'])
        release = validate_release(installed['release'])
        request = validate_request(binding['request'], release=release)
        _need(binding_id == 'radm_' + request['request_sha256'] and digest(release) == binding['release_sha256'])
        run = self.runtime._row(connection, 'executions', request['binding']['execution_id'])
        attempt = self.runtime._row(connection, 'attempts', request['binding']['attempt_id'])
        spec = json.loads(connection.execute('SELECT body FROM specifications WHERE id=?', (run['spec_id'],)).fetchone()[0])
        _need(run['spec_id'] == request['binding']['spec_id'] == 'spec_' + digest(spec) and attempt['execution_id'] == run['id'])
        command = connection.execute('SELECT request_hash,response FROM commands WHERE id=?', (request['binding']['claim_id'],)).fetchone()
        event = connection.execute('SELECT kind,payload FROM events WHERE hash=?', (request['binding']['claim_head'],)).fetchone()
        _need(command is not None and event is not None and event['kind'] == 'attempt.claimed')
        payload, response = json.loads(event['payload']), json.loads(command['response'])
        _need(response == {**payload['result'], 'head': request['binding']['claim_head']}
              and response['dispatch_authorized'] is True and response['command_replayed'] is False
              and response['execution_id'] == run['id'] and response['attempt_id'] == attempt['id']
              and response['spec_id'] == run['spec_id'] and response['spec'] == spec
              and response['lease_expires_at'] == attempt['lease_expires_at'] and payload['worker_id'] == attempt['worker_id']
              and command['request_hash'] == digest(dict(kind='attempt.claimed', payload={k:v for k,v in payload.items() if k != 'result'})))
        return binding, request, release, spec, run, attempt

    @_safe
    def prepare_submission(self, binding_id, *, scientific_context, expected_head, command_id):
        """Persist original intent BEFORE any send/grant. Never send authority."""
        _cas(expected_head, command_id)
        context = _copy(scientific_context)
        _need(type(context) is dict and 0 < len(canonical_json(context)) <= 65536)
        payload = dict(binding_id=binding_id, scientific_context=context)
        def action(connection):
            release_sha = self._release(connection)
            binding, request, release, spec, run, attempt = self._original(connection, binding_id)
            _need(binding['grant'] is None and self.runtime._meta(connection, OWNER + attempt['id']) is None)
            RemoteAdmission(self.runtime)._current(connection, request, expires_at=binding['expires_at'])
            _need(connection.execute('SELECT 1 FROM outcomes WHERE attempt_id=?', (attempt['id'],)).fetchone() is None)
            deployment = _observer_pins(self.observer)['deployment_identity']
            _need(deployment['image'] == release['image'] and deployment['worker_release_sha256'] == digest(release))
            intent = dict(schema_version=1, acceptance_release_sha256=release_sha, binding_id=binding_id,
                          request=request, release=release, original_spec=spec, scientific_context=context,
                          observer_pins=_observer_pins(self.observer), preparation_command_id=command_id)
            submission_id = 'rsub_' + digest(intent)
            intent['submission_id'] = submission_id
            intent['dispatch_request_sha256'] = digest(dict(submission_id=submission_id, request=request,
                                                            release=release, deployment_identity=deployment))
            _insert(connection, SUBMISSION + submission_id, intent)
            _insert(connection, OWNER + attempt['id'], submission_id)
            _insert(connection, HISTORY + submission_id, [])
            return dict(submission_id=submission_id, intent_sha256=digest(intent), **NO_AUTHORITY)
        return self.runtime._mutate('remote.acceptance.submission_prepared', payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _intent(self, connection, submission_id, *, verify_inputs=True):
        _need(type(submission_id) is str and re.fullmatch('rsub_[0-9a-f]{64}', submission_id))
        release_sha = self._release(connection)
        intent = self.runtime._meta(connection, SUBMISSION + submission_id)
        _need(type(intent) is dict and intent['submission_id'] == submission_id
              and intent['acceptance_release_sha256'] == release_sha and intent['observer_pins'] == _observer_pins(self.observer))
        _need(submission_id == 'rsub_' + digest({key:value for key,value in intent.items()
                                                if key not in {'submission_id', 'dispatch_request_sha256'}})
              and intent['dispatch_request_sha256'] == digest(dict(submission_id=submission_id, request=intent['request'],
                  release=intent['release'], deployment_identity=intent['observer_pins']['deployment_identity'])))
        binding, request, release, spec, _, attempt = self._original(connection, intent['binding_id'])
        _need((request, release, spec) == (intent['request'], intent['release'], intent['original_spec'])
              and self.runtime._meta(connection, OWNER + attempt['id']) == submission_id)
        if verify_inputs:
            for item in request['spec']['inputs']:
                self.completion.io._registered(connection, item, required=True)
                _read_bytes(self.runtime.artifacts, item['sha256'], item['size_bytes'])
        return intent, binding

    def _effect_identity(self, connection, acceptance_id):
        """Immutable attribution only, not current usability or permission.

        Billing ingress must retain an authenticated contradiction even when
        current observation history, custody or a financial guard is fenced.
        Ordinary effect consumers still pass every guard in require_accepted.
        """
        _need(type(acceptance_id) is str and re.fullmatch('racc_[0-9a-f]{64}', acceptance_id))
        accepted = self.runtime._meta(connection, ACCEPTANCE + acceptance_id)
        _need(type(accepted) is dict and set(accepted) == {'schema_version', 'acceptance_id', 'submission_id', 'outcome_id', 'receipt'}
              and type(accepted['schema_version']) is int and accepted['schema_version'] == 1
              and accepted['acceptance_id'] == acceptance_id and acceptance_id == 'racc_' + digest(accepted['receipt']))
        intent, _ = self._intent(connection, accepted['submission_id'], verify_inputs=False)
        row = connection.execute('SELECT * FROM outcomes WHERE id=?', (accepted['outcome_id'],)).fetchone()
        _need(row is not None and row['attempt_id'] == intent['request']['binding']['attempt_id']
              and row['status'] == 'completed' and row['accepted'] == 1 and row['anomaly'] == 0
              and row['actual_cost_nano_usd'] is None and json.loads(row['receipt']) == accepted['receipt']
              and json.loads(row['artifacts']) == [] and accepted['receipt']['submission_id'] == intent['submission_id']
              and accepted['receipt']['intent_sha256'] == digest(intent))
        return accepted, intent, dict(row)

    @_safe
    def submission(self, submission_id):
        """Private inert read for the installed adapter; never permission to send."""
        with self.runtime._read() as connection:
            intent, _ = self._intent(connection, submission_id)
            return _copy(intent)

    def _facts(self, intent, facts):
        _need(type(facts) is dict and set(facts) == FACT_FIELDS)
        pins = intent['observer_pins']
        _need(facts['submission_id'] == intent['submission_id'] and facts['intent_sha256'] == digest(intent)
              and facts['dispatch_request_sha256'] == intent['dispatch_request_sha256']
              and facts['provider'] == pins['provider']
              and all(facts[key] == pins['deployment_identity'][key] for key in DEPLOYMENT_FIELDS))
        for key in ('call_id', 'input_id', 'task_id', 'remote_job_id', 'remote_invocation_id'): _id(facts[key])
        # Fixed first adapter profile: provider call ID and input ID, not an
        # unrelated self-asserted worker invocation. Task ID is retained too.
        _need(facts['remote_job_id'] == facts['call_id'] and facts['remote_invocation_id'] == facts['input_id']
              and facts['terminal_state'] in {'completed', 'failed', 'unknown'})
        returned = facts['return_binding']
        if facts['terminal_state'] == 'completed':
            _need(type(returned) is dict and set(returned) == RETURN_FIELDS and type(returned['schema_version']) is int
                  and returned['schema_version'] == 1 and returned['binding_id'] == intent['binding_id']
                  and returned['request_sha256'] == intent['request']['request_sha256']
                  and returned['release_sha256'] == digest(intent['release']))
            for key in RETURN_FIELDS - {'schema_version', 'binding_id'}: _sha(returned[key])
        else:
            _need(returned is None)

    def _history(self, connection, intent):
        identifiers = self.runtime._meta(connection, HISTORY + intent['submission_id'])
        _need(type(identifiers) is list and len(identifiers) <= MAX_OBSERVATIONS + 1 and len(set(identifiers)) == len(identifiers))
        records = []
        for identifier in identifiers:
            record = self.runtime._meta(connection, OBSERVATION + identifier)
            _need(type(record) is dict and identifier == 'robs_' + digest(record))
            self._facts(intent, record['facts'])
            for key in ('dispatch_response', 'terminal_response'):
                descriptor = record[key]
                _need(0 < descriptor['size_bytes'] <= MAX_EVIDENCE_BYTES)
                _read_bytes(self.runtime.artifacts, descriptor['sha256'], descriptor['size_bytes'])
            records.append(record)
        return identifiers, records

    @staticmethod
    def _conflict(records):
        if not records: return False
        # One reserved overflow row retains the first observation past the
        # normal bound and permanently fences consumption. Capacity is never
        # interpreted as clean history or permission to ignore a contradiction.
        if len(records) > MAX_OBSERVATIONS: return True
        first = records[0]
        immutable = FACT_FIELDS - {'terminal_state', 'return_binding'}
        finals = [record['facts'] for record in records if record['facts']['terminal_state'] != 'unknown']
        return (any(record['dispatch_response'] != first['dispatch_response'] or
                    any(record['facts'][key] != first['facts'][key] for key in immutable) for record in records)
                or any((fact['terminal_state'], fact['return_binding']) !=
                       (finals[0]['terminal_state'], finals[0]['return_binding']) for fact in finals[1:]))

    @_safe
    def observe(self, submission_id, *, expected_head, command_id):
        """Non-authorizing fact ingress; callbacks always outside the writer.

        The supplied head must be current before readback. Once trusted facts
        exist, unrelated head movement cannot discard a contradiction. The
        writer rechecks immutable attribution, not that earlier global head.
        Logical replay avoids another callback; concurrent callbacks receive
        fact-specific physical command identities so different facts cannot be
        swallowed by Runtime's pre-action command replay/conflict check.
        """
        _cas(expected_head, command_id)
        command_key = READBACK_COMMAND + digest(command_id)
        with self.runtime._read() as connection:
            intent, _ = self._intent(connection, submission_id)
            prior = self.runtime._meta(connection, command_key)
            if prior is not None:
                _need(prior['submission_id'] == submission_id)
                cached = connection.execute('SELECT request_hash,response FROM commands WHERE id=?',
                                            (prior['physical_command_id'],)).fetchone()
                _need(cached is not None)
                response = json.loads(cached['response'])
                _need(response.get('submission_id') == submission_id and 'observation_id' in response)
                record = self.runtime._meta(connection, OBSERVATION + response['observation_id'])
                _need(record is not None and response['observation_id'] == 'robs_' + digest(record))
                _need(prior['payload']['intent_sha256'] == digest(intent)
                      and prior['payload']['observation_id'] == response['observation_id']
                      and cached['request_hash'] == digest(dict(kind='remote.acceptance.observed', payload=prior['payload'])))
                return response  # historical receipt, not a current acceptance permission
            _need(connection.execute('SELECT 1 FROM commands WHERE id=?', (command_id,)).fetchone() is None)
            _need(self.runtime._head(connection) == expected_head)
            identifiers, _ = self._history(connection, intent)
            _need(len(identifiers) <= MAX_OBSERVATIONS)
        _observer_pins(self.observer)
        observed = _OBSERVER_READ(self.observer, intent)
        self._facts(intent, observed.facts)
        record = dict(schema_version=1, facts=observed.facts,
                      dispatch_response=dict(sha256=_hash(observed.dispatch_response), size_bytes=len(observed.dispatch_response)),
                      terminal_response=dict(sha256=_hash(observed.terminal_response), size_bytes=len(observed.terminal_response)))
        observation_id = 'robs_' + digest(record)
        for key in ('dispatch_response', 'terminal_response'):
            _put_bytes(self.runtime.artifacts, record[key]['sha256'], getattr(observed, key))
        payload = dict(submission_id=submission_id, observation_id=observation_id, intent_sha256=digest(intent),
                       observed_from_head=expected_head, readback_command_id=command_id)
        physical_command = 'remote-acceptance-observe:' + digest(payload)
        def action(connection):
            current, _ = self._intent(connection, submission_id)
            _need(current == intent)
            prior = self.runtime._meta(connection, command_key)
            # A simultaneous cross-submission reuse can race the preflight.
            # Keep the first logical replay binding, but never discard an
            # already-observed, independently attributable second fact.
            identifiers, records = self._history(connection, intent)
            if observation_id not in identifiers:
                _need(len(identifiers) <= MAX_OBSERVATIONS)
                _insert(connection, OBSERVATION + observation_id, record)
                identifiers.append(observation_id); records.append(record)
                connection.execute('UPDATE meta SET value=? WHERE key=?', (canonical_json(identifiers).decode(), HISTORY + submission_id))
            conflict = self._conflict(records)
            if conflict:
                connection.execute('UPDATE executions SET needs_reconciliation=1,reservation_nano_usd=MAX(reservation_nano_usd,original_reservation_nano_usd) WHERE id=?',
                                   (intent['request']['binding']['execution_id'],))
            if prior is None:
                _insert(connection, command_key, dict(submission_id=submission_id,
                                                       physical_command_id=physical_command, payload=payload))
            return dict(submission_id=submission_id, observation_id=observation_id,
                        terminal_state=observed.facts['terminal_state'], unresolved_conflict=conflict, **NO_AUTHORITY)
        return self.runtime._mutate('remote.acceptance.observed', payload, action,
                                    command_id=physical_command)

    def _evidence(self, connection, intent):
        binding_id = intent['binding_id']
        context = self.completion._context(connection, binding_id)
        stored = self.completion._retained(connection, binding_id, context, self.runtime._meta(connection, COMPLETION + binding_id))
        status = self.completion._summary(binding_id, context, stored)
        _need(status['evidence_complete'])
        request, release, _, _, receipt, _ = context
        pair = stored['pairs'][0]
        raw = {key + '_blob': _read_bytes(self.runtime.artifacts, pair[key]['sha256'], pair[key]['size_bytes'])
               for key in ('request', 'manifest')}
        outputs = self.completion._outputs(connection, receipt)
        validate_sidecars(request=request, release=release, receipt=receipt, output_blobs=outputs, **raw)
        _need(request == intent['request'] and release == intent['release']
              and pair['completion_id'] == self.completion._identity(binding_id, request, release, receipt, **raw))
        return dict(status=status, receipt=receipt, output_blobs=outputs, **raw)

    def _eligible(self, connection, intent, *, accepted=None):
        run = self.runtime._row(connection, 'executions', intent['request']['binding']['execution_id'])
        attempt = self.runtime._row(connection, 'attempts', intent['request']['binding']['attempt_id'])
        attempts = connection.execute('SELECT id FROM attempts WHERE execution_id=? ORDER BY ordinal', (run['id'],)).fetchall()
        _need([row['id'] for row in attempts] == [attempt['id']] and attempt['ordinal'] == 1
              and not run['needs_reconciliation']
              and run['accepted_result_id'] == (accepted['outcome_id'] if accepted else None)
              and run['status'] == attempt['status'] and run['status'] in ({'completed'} if accepted else {'dispatching', 'running', 'uncertain'})
              and attempt['reservation_nano_usd'] >= intent['request']['spec']['resources']['max_cost_nano_usd'])
        outcomes = connection.execute('SELECT * FROM outcomes WHERE attempt_id=?', (attempt['id'],)).fetchall()
        completed = []
        for outcome in outcomes:
            if outcome['status'] == 'completed':
                completed.append(outcome)
            else:
                _need(outcome['status'] == 'uncertain' and outcome['accepted'] == outcome['anomaly'] == 0
                      and json.loads(outcome['receipt']) == self._unknown_receipt(intent)
                      and json.loads(outcome['artifacts']) == []
                      and (outcome['actual_cost_nano_usd'] is None or
                           type(outcome['actual_cost_nano_usd']) is int and outcome['actual_cost_nano_usd'] >= 0))
        if accepted is None:
            _need(not completed and not attempt['settled'] and run['settled_spend_nano_usd'] is None
                  and run['reservation_nano_usd'] >= run['original_reservation_nano_usd']
                  and self.runtime._ledger(connection)[run['id']]['effective_hold'] >= attempt['reservation_nano_usd'])
        else:
            outcome = next((row for row in completed if row['id'] == accepted['outcome_id']), None)
            _need(outcome is not None and outcome['accepted'] == 1 and outcome['anomaly'] == 0
                  and outcome['status'] == 'completed' and outcome['actual_cost_nano_usd'] is None
                  and json.loads(outcome['receipt']) == accepted['receipt'] and json.loads(outcome['artifacts']) == [])
            from .remote_billing import RemoteBilling
            return RemoteBilling(self.runtime, acceptance=self).financial_status(connection, accepted['acceptance_id'])

    @staticmethod
    def _unknown_receipt(intent):
        return dict(schema_version=1, executor='remote-effect-observation-pending-v1', submission_id=intent['submission_id'],
                    intent_sha256=digest(intent), acceptance_release_sha256=intent['acceptance_release_sha256'],
                    reason='process_acknowledgment_missing', effect_state='unknown', scientific_verified=False)

    @_safe
    def mark_unknown(self, submission_id, *, expected_head, command_id):
        """Own same-attempt uncertainty only; never retry, recovery or send."""
        _cas(expected_head, command_id)
        with self.runtime._read() as connection:
            intent, _ = self._intent(connection, submission_id)
            receipt = self._unknown_receipt(intent)
        def action(connection):
            current, _ = self._intent(connection, submission_id)
            _need(current == intent)
            self._eligible(connection, intent)
            result = _OutcomeRuntime(self.runtime, connection).record_outcome(intent['request']['binding']['attempt_id'],
                'uncertain', receipt=receipt, artifacts=[], actual_cost_nano_usd=None)
            _need(not result['accepted'] and not result['anomaly'])
            return dict(submission_id=submission_id, outcome_id=result['outcome_id'], effect_state='unknown', **NO_AUTHORITY)
        return self.runtime._mutate('remote.acceptance.effect_unknown', dict(submission_id=submission_id, receipt=receipt),
                                    action, expected_head=expected_head, command_id=command_id)

    def _candidate(self, connection, intent):
        identifiers, records = self._history(connection, intent)
        _need(records and not self._conflict(records))
        completed = [(identifier, record) for identifier, record in zip(identifiers, records)
                     if record['facts']['terminal_state'] == 'completed']
        _need(completed)
        observation_id, observed = completed[0]
        evidence = self._evidence(connection, intent)
        status, receipt = evidence['status'], evidence['receipt']
        facts = observed['facts']
        _need(facts['remote_job_id'] == receipt['remote_job_id'] and facts['remote_invocation_id'] == receipt['remote_invocation_id'])
        returned = dict(schema_version=1, binding_id=intent['binding_id'], request_sha256=status['request_sha256'],
                        release_sha256=digest(intent['release']),
                        **{key: status[key] for key in ('custody_receipt_sha256', 'worker_request_sha256', 'manifest_sha256')})
        _need(facts['return_binding'] == returned)
        outcome_receipt = dict(schema_version=1, executor='remote-authenticated-effect-v1', submission_id=intent['submission_id'],
            acceptance_release_sha256=intent['acceptance_release_sha256'], intent_sha256=digest(intent),
            observation_id=observation_id, completion_id=status['completion_id'], completion_release_sha256=status['completion_release_sha256'],
            returned=returned, outputs_sha256=digest(receipt['artifacts']), provider=facts['provider'], call_id=facts['call_id'],
            input_id=facts['input_id'], task_id=facts['task_id'], authentication_status='source_pinned_private_observer',
            scientific_verified=False, cost_status='unknown', actual_cost_nano_usd=None)
        return outcome_receipt, evidence

    @_safe
    def accept(self, submission_id, *, expected_head, command_id):
        """Atomic completed EFFECT + pointer, private outputs and full hold."""
        _cas(expected_head, command_id)
        with self.runtime._read() as connection:
            intent, _ = self._intent(connection, submission_id)
            receipt, _ = self._candidate(connection, intent)
        acceptance_id = 'racc_' + digest(receipt)
        payload = dict(submission_id=submission_id, acceptance_id=acceptance_id, receipt=receipt)
        def action(connection):
            current, _ = self._intent(connection, submission_id)
            _need(current == intent)
            self._eligible(connection, intent)
            current_receipt, _ = self._candidate(connection, intent)
            _need(current_receipt == receipt)
            result = _OutcomeRuntime(self.runtime, connection).record_outcome(intent['request']['binding']['attempt_id'],
                'completed', receipt=receipt, artifacts=[], actual_cost_nano_usd=None)
            _need(result['accepted'] and not result['anomaly'] and not result['duplicate'])
            accepted = dict(schema_version=1, acceptance_id=acceptance_id, submission_id=submission_id,
                            outcome_id=result['outcome_id'], receipt=receipt)
            _insert(connection, ACCEPTANCE + acceptance_id, accepted)
            return dict(acceptance_id=acceptance_id, submission_id=submission_id, outcome_id=result['outcome_id'],
                        effect_accepted=True, **NO_AUTHORITY)
        return self.runtime._mutate('remote.acceptance.effect_accepted', payload, action,
                                    expected_head=expected_head, command_id=command_id)

    @_safe
    def require_accepted(self, connection, acceptance_id, *, use='effect'):
        """Connection-native current guard for future trusted catalog writers.

        Returns private original bytes, not an investigator-facing projection.
        Scientific/catalog/next-execution permission is deliberately unsupported.
        Recognized final billing is a separate mutable projection. Unenrolled
        enrichment or settlement remains fenced; immutable effect bytes do not
        change when a verified final bill is retained or settled.
        """
        _need(use == 'effect' and type(acceptance_id) is str and re.fullmatch('racc_[0-9a-f]{64}', acceptance_id))
        accepted = self.runtime._meta(connection, ACCEPTANCE + acceptance_id)
        _need(type(accepted) is dict and accepted['acceptance_id'] == acceptance_id
              and acceptance_id == 'racc_' + digest(accepted['receipt']))
        intent, _ = self._intent(connection, accepted['submission_id'])
        financial = self._eligible(connection, intent, accepted=accepted)
        receipt, evidence = self._candidate(connection, intent)
        _need(receipt == accepted['receipt'])
        return dict(acceptance=_copy(accepted), intent=_copy(intent), **evidence,
                    financial_status=financial, **NO_AUTHORITY)
