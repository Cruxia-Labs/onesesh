"""Opt-in remote-aware public commands; no transport or new effect authority.

Existing CLI, service factory and draining entrypoint still select the frozen
RecoveryCommandService until separately integrated. This facade preserves that
service's LLM recovery source/release identities and adds remote ownership checks
before command replay and inside new-effect writers. Raw Runtime is privileged.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .contracts import ContractError, canonical_json, require, require_digest, specification_id
from .remote_admission import ATTEMPT as ADMISSION_ATTEMPT
from .remote_acceptance import OWNER as ACCEPTANCE_ATTEMPT, RemoteAcceptance
from .provider_recovery import RecoveryProviderExecutor
from .recovery_service import (RecoveryCommandService, PREPARE, PIN_FIELDS, PREPARE_FIELDS,
    _OwnershipRuntime, _ServiceRebindRuntime, _service_release)
from .runtime import Runtime
from .service import CommandService

REFUSAL = 'Remote-owned work requires its private coordinator route'
REMOTE_FIELDS = {'worker_spec_sha256', 'binding_id', 'submission_id', 'completion_id', 'acceptance_id',
                 'intent_sha256', 'custody_receipt_sha256', 'worker_request_sha256', 'completion_release_sha256',
                 'acceptance_release_sha256', 'remote_job_id', 'remote_invocation_id'}
REMOTE_KINDS = {'remote_worker_request', 'remote_worker_receipt', 'remote_submission',
                'remote_completion', 'remote_acceptance', 'remote_effect'}
GUARDED_KINDS = {'recovery.authorized', 'execution.submitted'}


def _owned(connection, execution_id):
    # Presence is sufficient, even for malformed/null payloads. Never deserialize
    # a marker as authority. Include ALL attempts, not just the current one.
    return connection.execute('''SELECT 1 FROM attempts a JOIN meta m
        ON m.key IN (? || a.id, ? || a.id) WHERE a.execution_id=? LIMIT 1''',
        (ADMISSION_ATTEMPT, ACCEPTANCE_ATTEMPT, execution_id)).fetchone() is not None


def _remote_recovery_allowed(connection, execution_id):
    require(not _owned(connection, execution_id), REFUSAL)


def _remote_submission_allowed(connection, payload):
    spec = payload['spec']
    require(type(spec) is dict and not REMOTE_FIELDS.intersection(spec), REFUSAL)
    kind = spec.get('kind')
    require(not (type(kind) is str and (kind in REMOTE_KINDS or kind.startswith(('remote.', 'remote_')))), REFUSAL)
    require(not any(type(key) is str and key.startswith(('remote.', 'remote_')) for key in spec), REFUSAL)
    # A normal-looking original spec can already belong to a remote execution.
    # Reject BOTH dedup and replication, including any later execution/attempt.
    require(connection.execute('''SELECT 1 FROM executions e JOIN attempts a ON a.execution_id=e.id
        JOIN meta m ON m.key IN (? || a.id, ? || a.id) WHERE e.spec_id=? LIMIT 1''',
        (ADMISSION_ATTEMPT, ACCEPTANCE_ATTEMPT, specification_id(spec))).fetchone() is None, REFUSAL)


def _guards(runtime, connection, kind, payload):
    # Reuse the frozen LLM guards, not a weakened parallel approximation.
    _OwnershipRuntime._guard(runtime, connection, kind, payload)
    if kind == 'recovery.authorized':
        _remote_recovery_allowed(connection, payload['execution_id'])
    elif kind == 'execution.submitted':
        _remote_submission_allowed(connection, payload)


class _WriterGuard(Runtime):
    """One immutable operation view, never installed on a shared Runtime.

    Frozen Runtime calls _validate_schema AFTER BEGIN IMMEDIATE and BEFORE its
    command replay lookup. This deliberately narrow hook keeps schema checks and
    places ownership checks at the same writer/replay boundary. Guard again at
    action entry for new effects; no lock/connection is opened by either guard.
    """
    def __init__(self, runtime, kind, payload):
        super().__init__(runtime.root)
        self._kind, self._payload_blob = kind, canonical_json(payload)

    def _validate_schema(self, connection):
        Runtime._validate_schema(connection)
        _guards(self, connection, self._kind, json.loads(self._payload_blob))

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == self._kind and canonical_json(payload) == self._payload_blob, REFUSAL)
        def guarded(connection):
            _guards(self, connection, self._kind, json.loads(self._payload_blob))
            return action(connection)
        return Runtime._mutate(self, kind, json.loads(self._payload_blob), guarded, **kwargs)


class _RemoteOwnershipRuntime(Runtime):
    def __init__(self, runtime):
        super().__init__(runtime.root)

    def _mutate(self, kind, payload, action, **kwargs):
        if kind in GUARDED_KINDS:
            return _WriterGuard(self, kind, payload)._mutate(kind, payload, action, **kwargs)
        return super()._mutate(kind, payload, action, **kwargs)


class _RemoteRebindRuntime(_ServiceRebindRuntime):
    """Additive dual-ownership fence around the unchanged LLM rebind writer."""
    def __init__(self, runtime, request):
        super().__init__(runtime, request)
        self._remote_request_blob = canonical_json(request)

    def _validate_schema(self, connection):
        Runtime._validate_schema(connection)
        _remote_recovery_allowed(connection, json.loads(self._remote_request_blob)['execution_id'])

    def _mutate(self, kind, payload, action, **kwargs):
        require(canonical_json(self.request) == self._remote_request_blob, REFUSAL)
        def guarded(connection):
            _remote_recovery_allowed(connection, json.loads(self._remote_request_blob)['execution_id'])
            return action(connection)
        # Parent binds exact original service/recovery pins into command replay
        # identity and verifies them inside its action. No new release repinning.
        return super()._mutate(kind, payload, guarded, **kwargs)


class RemoteCommandService(RecoveryCommandService):
    """Existing public commands plus stronger ownership fences, nothing else."""
    def __init__(self, runtime):
        self._coordinator = runtime
        # RecoveryCommandService.__init__ would replace this adapter with its
        # own root-only view; invoke the common inert base constructor directly.
        CommandService.__init__(self, _RemoteOwnershipRuntime(runtime))

    @staticmethod
    def remote_source_fingerprints():
        """Separate additive closure; inherited LLM source_fingerprints stays exact."""
        return {**RecoveryCommandService.source_fingerprints(), **RemoteAcceptance.source_fingerprints(),
                'remote_service.py': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    def execute(self, command):
        if type(command) is not dict or command.get('type') != PREPARE:
            return super().execute(command)
        # Exact frozen PREPARE envelope validation is repeated narrowly because
        # its closed method constructs _ServiceRebindRuntime directly. Reuse
        # its implementation via the subclass above, not a global factory patch.
        require(set(command) == {'command_id', 'expected_head', 'type', 'payload'},
                'Command requires exact id, expected head, type and payload')
        require(type(command['command_id']) is str and 0 < len(command['command_id']) <= 200
                and bool(command['command_id'].strip()), 'Bounded explicit command identity required')
        require_digest(command['expected_head'])
        payload = command['payload']
        require(type(payload) is dict and set(payload) == PREPARE_FIELDS, 'Exact qualified provider recovery fields required')
        for field in ('execution_id', 'rejected_attempt_id'):
            require(type(payload[field]) is str and 0 < len(payload[field]) <= 200 and bool(payload[field].strip()),
                    'Bounded exact execution and attempt identities required')
        require(type(payload['expected_version']) is int and payload['expected_version'] > 0, 'Explicit current session version required')
        require(type(payload['reason']) is str and 0 < len(payload['reason']) <= 2000 and bool(payload['reason'].strip()),
                'Bounded explicit recovery reason required')
        payload = json.loads(canonical_json(payload))
        pins = {key:payload[key] for key in PIN_FIELDS}
        with self._coordinator._read() as connection:
            _service_release(self._coordinator, connection, pins)
            _remote_recovery_allowed(connection, payload['execution_id'])
        scoped = _RemoteRebindRuntime(self._coordinator, payload)
        return RecoveryProviderExecutor(scoped).prepare_recovery(payload['execution_id'], payload['rejected_attempt_id'],
            reason=payload['reason'], expected_version=payload['expected_version'],
            expected_head=command['expected_head'], command_id=command['command_id'])
