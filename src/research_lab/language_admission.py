"""Prospective trusted writer admission; not an HTTP endpoint or launch approval.

One-use capabilities are committed before execution. Lost acknowledgements do
not replenish them. Release review, input-role provenance, host authentication
and mounted isolation remain operator prerequisites. Database administrators
are trusted. Only hashes enter event payloads; private commands stay in meta.
"""
import hashlib
import hmac
import json
from pathlib import Path
import re

from .contracts import canonical_json, digest, require, require_digest
from .language_claim_guard import current_claim
from .language_remote_contracts import validate_request
from .language_writer_command import validate_writer_command

PREFIX = 'language.admission.v1:'
# Existing tiny admission already atomically requires this slot to be absent.
# A language marker is ownership only, never a fabricated tiny binding record.
SHARED_ATTEMPT = 'remote.admission.attempt.v1:'


def sources():
    root = Path(__file__).parent
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in
            ('language_admission.py', 'language_claim_guard.py', 'language_remote_contracts.py',
             'language_writer_command.py', 'language_start_delivery.py', 'remote_worker_contracts.py', 'remote_admission.py',
             'runtime.py', 'contracts.py', 'artifacts.py',
             'language_verification.py', 'language_completion.py', 'language_result_assessment.py',
             'language_reader_request.py', 'large_model_reference.py',
             'backends/olmo_lifecycle_v1/experience.py')}


def insert(connection, key, value):
    connection.execute('INSERT INTO meta(key,value) VALUES(?,?)', (PREFIX+key, canonical_json(value).decode()))


def registered_inputs(runtime, connection, command):
    """Check immutable roles before reading bounded CAS metadata, never weights."""
    expected = [(canonical_json(command['episodes']), 'training', 'training'),
                (command['construction']['manifest_json'].encode(), 'evidence', 'evidence')]
    with runtime.artifacts.capture_reads(max_bytes=2*1024**2, max_artifacts=2):
        for raw, purpose, visibility in expected:
            sha = hashlib.sha256(raw).hexdigest()
            row = connection.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
            require(row is not None and row['purpose'] == purpose and row['visibility'] == visibility
                    and row['size_bytes'] == len(raw), 'Language input missing or forbidden role')
            require(runtime.artifacts.read(sha) == raw, 'Registered language input bytes differ')


class LanguageAdmission:
    def __init__(self, runtime):
        self.runtime = runtime

    def bind_writer(self, request, *, release, command, enrollment, token_sha256,
                    expires_at, expected_sources, expected_head, command_id):
        """Trusted coordinator operation. No start permission in its response."""
        require_digest(token_sha256)
        require(expected_sources == sources(), 'Admission source changed')
        request = validate_request(request, release=release, command=command)
        require(request['operation'] == 'write_lifecycle', 'Only writer admission implemented')
        resolved = validate_writer_command(command, enrollment=enrollment, binding=request['binding'])
        require(resolved['command']['route'] == request['route']
                and resolved['max_checkpoint_bytes'] <= request['resources']['checkpoint_bytes'],
                'Writer envelope differs')
        # Detach all caller-owned mappings before entering the writer transaction.
        record = json.loads(canonical_json(dict(request=request, release=release, command=command,
            enrollment=enrollment, resolved=resolved, token_sha256=token_sha256,
            expires_at=expires_at, source_sha256=expected_sources, grant=None)))
        binding_id = 'ladm_' + request['request_sha256']
        payload = dict(binding_id=binding_id, request_sha256=digest(request),
                       command_sha256=digest(command), enrollment_sha256=digest(enrollment))
        def action(connection):
            current_claim(self.runtime, connection, request=record['request'], release=record['release'],
                          command=record['command'], expires_at=expires_at)
            registered_inputs(self.runtime, connection, record['command'])
            spec = json.loads(connection.execute('SELECT body FROM specifications WHERE id=?',
                              (request['binding']['spec_id'],)).fetchone()[0])
            require(spec.get('language_command_sha256') == digest(record['command'])
                    and spec.get('language_enrollment_sha256') == digest(record['enrollment'])
                    and spec.get('language_release_sha256') == digest(record['release']),
                    'Registered scientific specification differs from language command')
            attempt = request['binding']['attempt_id']
            require(self.runtime._meta(connection, PREFIX+'attempt:'+attempt) is None
                    and self.runtime._meta(connection, SHARED_ATTEMPT+attempt) is None
                    and self.runtime._meta(connection, PREFIX+'token:'+token_sha256) is None,
                    'Attempt or capability already bound')
            insert(connection, binding_id, record)
            insert(connection, 'attempt:'+attempt, binding_id)
            connection.execute('INSERT INTO meta(key,value) VALUES(?,?)',
                               (SHARED_ATTEMPT+attempt, canonical_json(binding_id).decode()))
            insert(connection, 'token:'+token_sha256, binding_id)
            return dict(binding_id=binding_id, start_authorized=False, accepted=False)
        return self.runtime._mutate('language.admission.bound', payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def admit_start(self, binding_id, *, token, remote_job_id, remote_invocation_id):
        require(type(binding_id) is str and re.fullmatch(r'ladm_[0-9a-f]{64}', binding_id), 'Invalid binding')
        require_digest(token)
        for value in (remote_job_id, remote_invocation_id):
            require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_.:/-]{1,200}', value), 'Invalid remote identity')
        payload = dict(binding_id=binding_id, remote_job_id=remote_job_id,
                       remote_invocation_id=remote_invocation_id)
        private_delivery = {}
        def action(connection):
            record = self.runtime._meta(connection, PREFIX+binding_id)
            require(type(record) is dict and record['grant'] is None
                    and hmac.compare_digest(record['token_sha256'], hashlib.sha256(token.encode()).hexdigest()),
                    'Missing, consumed or invalid language capability')
            require(record['source_sha256'] == sources(), 'Admission source changed')
            require(self.runtime._meta(connection, SHARED_ATTEMPT+record['request']['binding']['attempt_id'])
                    == binding_id, 'Attempt ownership differs')
            current_claim(self.runtime, connection, request=record['request'], release=record['release'],
                          command=record['command'], expires_at=record['expires_at'])
            registered_inputs(self.runtime, connection, record['command'])
            from .language_verification import PARENT, _read, _parent
            from .language_completion import _pairs
            anchor = self.runtime._meta(connection, PARENT+binding_id)
            require(anchor is not None, 'Pre-start parent observation required')
            with self.runtime.artifacts.capture_reads(max_bytes=1024**2,max_artifacts=1):
                parent = _parent(json.loads(_read(self.runtime,connection,anchor['receipt_sha256'],
                    'evidence'),object_pairs_hook=_pairs),record)
            require(parent['parent_tensor_sha256'] == anchor['parent_tensor_sha256'], 'Parent anchor differs')
            require(binding_id == 'ladm_'+record['request']['request_sha256'], 'Binding identity differs')
            resolved = validate_writer_command(record['command'], enrollment=record['enrollment'],
                                               binding=record['request']['binding'])
            require(resolved == record['resolved'], 'Private command changed')
            delivery = dict(schema='language-start-delivery/1', request=record['request'],
                            release=record['release'], enrollment=record['enrollment'], resolved=resolved)
            require(len(canonical_json(delivery)) <= 4*1024**2, 'Private delivery exceeds bound')
            private_delivery.update(delivery)
            record['grant'] = {**payload, 'request_sha256': record['request']['request_sha256'],
                               'delivery_sha256': digest(delivery)}
            connection.execute('UPDATE meta SET value=? WHERE key=?',
                               (canonical_json(record).decode(), PREFIX+binding_id))
            return dict(**record['grant'], start_authorized=True, accepted=False,
                        reservation_released=False, provider_attested=False, retry_authorized=False)
        # Never give this method a replayable command_id.
        grant = self.runtime._mutate('language.admission.start_granted', payload, action)
        # Attach only after commit. Runtime events retain the grant, not workload
        # bodies. If reply construction/transport fails, consumption stays final.
        return {**grant, 'delivery': private_delivery}
