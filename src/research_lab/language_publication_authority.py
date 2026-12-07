"""Trusted director-only scope issuance from retained language grants.

Not an HTTP worker operation. The operator supplies a separately reviewed endpoint
pin. No compute grant, provider attestation, model acceptance or settlement occurs.
"""
import json
from pathlib import PurePosixPath
import re
from .contracts import canonical_json, digest, require, require_digest
from .language_admission import PREFIX as WRITER, SHARED_ATTEMPT
from .language_reader_admission import PREFIX as READER
from .language_publication_release import verify_release

PREFIX = 'language.publication.scope.v1:'


def issue_scope(runtime, binding_id, *, endpoint, expected_endpoint_sha256, publication_release,
                expected_release_sha256, expected_head, command_id):
    verify_release(publication_release, expected_release_sha256)
    publication_release = json.loads(canonical_json(publication_release))
    require_digest(expected_endpoint_sha256)
    require(type(endpoint) is dict and set(endpoint) == {'host','port','ca_sha256','timeout_seconds'}
            and digest(endpoint) == expected_endpoint_sha256, 'Reviewed endpoint pin required')
    require_digest(endpoint['ca_sha256'])
    host = endpoint['host']
    require(type(host) is str and len(host) <= 253 and re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',host)
            and all(1 <= len(p) <= 63 and not p.startswith('-') and not p.endswith('-') for p in host.split('.')),
            'Fixed hostname required')
    require(type(endpoint['port']) is int and 1 <= endpoint['port'] <= 65535
            and type(endpoint['timeout_seconds']) in (int,float) and 0 < endpoint['timeout_seconds'] <= 120,
            'Bounded endpoint required')
    require(type(binding_id) is str and re.fullmatch(r'(ladm|lrdr)_[a-f0-9]{64}',binding_id), 'Binding required')
    endpoint = json.loads(canonical_json(endpoint))
    def action(connection):
        prefix = WRITER if binding_id.startswith('ladm_') else READER
        record = runtime._meta(connection,prefix+binding_id)
        require(record is not None and record['grant'] is not None, 'Original consumed grant required')
        require(runtime._meta(connection,SHARED_ATTEMPT+record['request']['binding']['attempt_id']) == binding_id,
                'Original attempt ownership required')
        grant = record['grant']
        root = (PurePosixPath(record['resolved']['output_root']).parent if prefix == WRITER
                else PurePosixPath(record['resolved']['invocation_root']))
        scope = dict(schema='language-publication-scope/1',
            **{k:grant[k] for k in ('binding_id','request_sha256','remote_job_id','remote_invocation_id')},
            workspace=str(root/'report-custody'), endpoint=endpoint,
            max_report_bytes=min(record['request']['resources']['receipt_bytes'],1024**2),
            publication_release=publication_release, publication_release_sha256=expected_release_sha256)
        require(runtime._meta(connection,PREFIX+binding_id) is None, 'Publication scope already issued')
        connection.execute('INSERT INTO meta VALUES(?,?)',(PREFIX+binding_id,canonical_json(scope).decode()))
        return dict(binding_id=binding_id, scope_sha256=digest(scope), scope=scope,
                    start_authorized=False,accepted=False,reservation_released=False)
    return runtime._mutate('language.publication.scope_issued',
        dict(binding_id=binding_id,endpoint_sha256=expected_endpoint_sha256,
             publication_release_sha256=expected_release_sha256),action,
        expected_head=expected_head,command_id=command_id)
