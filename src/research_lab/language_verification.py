"""Coordinator custody joins, not provider attestation or model acceptance.

record_parent is a trusted director command, never an investigator/worker tool.
It records a pre-start observation, not a claim that its provenance is qualified.
Read-only assessment refuses conflicting reports; it does not repair or settle.
"""
import json

from .contracts import canonical_json, digest, require, require_digest
from .language_admission import PREFIX
from .language_completion import COMPLETION, parse_report, _pairs
from .language_result_assessment import assess_writer_result
from .remote_worker_contracts import _plain

PARENT = 'language.parent.observation.v1:'


def _read(runtime, connection, sha, role):
    require_digest(sha)
    row = connection.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
    require(row is not None and row['purpose'] == row['visibility'] == role
            and 0 < row['size_bytes'] <= 1024**2, 'Missing or forbidden observation artifact')
    raw = runtime.artifacts.read(sha)
    require(len(raw) == row['size_bytes'], 'Observation size differs')
    return raw


def _parent(receipt, binding):
    receipt = _plain(receipt)
    command, release = binding['command'], binding['release']
    require(receipt['schema'] == 'language-parent-probe/1'
            and receipt['route'] == command['route']
            and receipt['construction_sha256'] == digest(command['construction'])
            and receipt['asset_manifest_sha256'] == binding['enrollment']['asset_manifest_sha256']
            and receipt['runtime_sha256'] == digest(receipt['runtime']) == release['runtime_sha256'],
            'Parent observation differs from bound constructor/runtime')
    require(all(receipt[key] is False for key in
                ('trained', 'provider_verified', 'accepted', 'capability_confirmed')),
            'Unsupported parent authority claim')
    require_digest(receipt['parent_tensor_sha256'])
    require_digest(receipt['tokenizer_sha256'])
    return receipt


class LanguageVerification:
    def __init__(self, runtime):
        self.runtime = runtime

    def record_parent(self, binding_id, *, receipt_sha256, expected_head, command_id):
        require(type(binding_id) is str, 'Binding ID required')
        require_digest(receipt_sha256)
        payload = dict(binding_id=binding_id, receipt_sha256=receipt_sha256)
        def action(connection):
            binding = self.runtime._meta(connection, PREFIX+binding_id)
            require(binding is not None and binding['grant'] is None,
                    'Parent must be recorded before the start grant')
            require(self.runtime._meta(connection, PARENT+binding_id) is None,
                    'Parent observation already pinned')
            with self.runtime.artifacts.capture_reads(max_bytes=1024**2, max_artifacts=1):
                receipt = _parent(json.loads(_read(self.runtime, connection, receipt_sha256, 'evidence'),
                                             object_pairs_hook=_pairs), binding)
            record = dict(receipt_sha256=receipt_sha256, parent_tensor_sha256=receipt['parent_tensor_sha256'])
            connection.execute('INSERT INTO meta VALUES(?,?)', (PARENT+binding_id, canonical_json(record).decode()))
            return dict(**record, observation_recorded=True, provenance_qualified=False, accepted=False)
        return self.runtime._mutate('language.parent.observed', payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def assess(self, binding_id):
        """No effects, including when incomplete or conflicting evidence is found."""
        with self.runtime._lock(write=False):
            connection = self.runtime._connect(write=False)
            try:
                connection.execute('BEGIN')
                self.runtime._validate_schema(connection)
                binding = self.runtime._meta(connection, PREFIX+binding_id)
                anchor = self.runtime._meta(connection, PARENT+binding_id)
                custody = self.runtime._meta(connection, COMPLETION+binding_id)
                require(binding is not None and binding['grant'] is not None and anchor is not None,
                        'Consumed grant and pre-start parent observation required')
                require(custody is not None and len(custody['reports']) == 1,
                        'One original report required; conflicts need reconciliation')
                with self.runtime.artifacts.capture_reads(max_bytes=2*1024**2, max_artifacts=2):
                    parent = _parent(json.loads(_read(self.runtime, connection, anchor['receipt_sha256'],
                        'evidence'), object_pairs_hook=_pairs), binding)
                    require(parent['parent_tensor_sha256'] == anchor['parent_tensor_sha256'], 'Parent anchor differs')
                    report_sha = custody['reports'][0]['sha256']
                    report = parse_report(_read(self.runtime, connection, report_sha, 'private_continuation'))
                require(report['status'] == 'completed' and all(report[k] == binding['grant'][k]
                    for k in ('binding_id', 'request_sha256', 'remote_job_id', 'remote_invocation_id')),
                    'Original completed report required')
                result = assess_writer_result(report['result'], request=binding['request'],
                    release=binding['release'], command=binding['command'], enrollment=binding['enrollment'],
                    expected_parent_sha256=anchor['parent_tensor_sha256'])
                return dict(**result, parent_receipt_sha256=anchor['receipt_sha256'], report_sha256=report_sha,
                            parent_provenance_qualified=False, coordinator_head=self.runtime._head(connection))
            finally:
                connection.rollback()
                connection.close()
