"""Exact enrolled publication entry; caller must authenticate the expected pin.

No enrollment creation/approval or live dispatch occurs here. A self-derived pin
is not authority. Credentials are supplied separately and never put in enrollment.
"""
import hashlib
from pathlib import Path

from .contracts import digest, require, require_digest
from .language_completion import parse_report as parse_writer
from .language_reader_completion import parse_report as parse_reader
from .language_report_client import LanguageReportClient
from .language_report_publication import publish_once
from .language_publication_release import verify_release


def publish_authorized(enrollment, *, expected_enrollment_sha256, token, ca_pem, raw):
    """Pre-result authority: exact route/identities/workspace and bounded output.

    Report hash is deliberately not a pre-execution input. Derive the exact local
    publication record only after validating this separately authenticated scope.
    This grants report custody only, not compute or accepted-model authority.
    """
    require_digest(expected_enrollment_sha256)
    require(type(enrollment) is dict and set(enrollment) == {'schema','binding_id',
        'request_sha256','remote_job_id','remote_invocation_id','max_report_bytes',
        'workspace','endpoint','publication_release','publication_release_sha256'}, 'Exact pre-result publication scope required')
    require(digest(enrollment) == expected_enrollment_sha256, 'Publication scope changed')
    require(enrollment['schema'] == 'language-publication-scope/1', 'Unknown publication scope')
    verify_release(enrollment['publication_release'], enrollment['publication_release_sha256'])
    require(type(enrollment['max_report_bytes']) is int and 0 < enrollment['max_report_bytes'] <= 1024**2,
            'Bounded report allocation required')
    require(type(raw) is bytes and len(raw) <= enrollment['max_report_bytes'], 'Report exceeds publication scope')
    require(type(enrollment['binding_id']) is str, 'Binding required')
    report = (parse_reader if enrollment['binding_id'].startswith('lrdr_') else parse_writer)(raw)
    require_digest(enrollment['request_sha256'])
    require(report['request_sha256'] == enrollment['request_sha256'], 'Original request required')
    exact = {k: enrollment[k] for k in ('binding_id','remote_job_id','remote_invocation_id','workspace','endpoint')}
    exact.update(schema='language-publication-enrollment/1', report_sha256=hashlib.sha256(raw).hexdigest(),
                 report_size_bytes=len(raw))
    # Derived exact pin is justified by the authenticated bounded scope above,
    # not by trusting arbitrary worker-supplied configuration.
    return publish_enrolled(exact, expected_enrollment_sha256=digest(exact), token=token,ca_pem=ca_pem,raw=raw)


def publish_enrolled(enrollment, *, expected_enrollment_sha256, token, ca_pem, raw):
    require_digest(expected_enrollment_sha256)
    require(type(enrollment) is dict and set(enrollment) == {'schema','binding_id',
        'remote_job_id','remote_invocation_id','report_sha256','report_size_bytes',
        'workspace','endpoint'}, 'Exact publication enrollment required')
    require(digest(enrollment) == expected_enrollment_sha256, 'Publication enrollment changed')
    require(enrollment['schema'] == 'language-publication-enrollment/1', 'Unknown publication enrollment')
    require(type(enrollment['binding_id']) is str, 'Binding required')
    report = (parse_reader if enrollment['binding_id'].startswith('lrdr_') else parse_writer)(raw)
    require(all(report[k] == enrollment[k] for k in ('binding_id','remote_job_id','remote_invocation_id')),
            'Original publication identities required')
    require(type(enrollment['report_size_bytes']) is int and len(raw) == enrollment['report_size_bytes']
            and hashlib.sha256(raw).hexdigest() == enrollment['report_sha256'], 'Original report bytes required')
    path = enrollment['workspace']
    require(type(path) is str and Path(path).is_absolute() and str(Path(path)) == path
            and '..' not in Path(path).parts, 'Canonical private workspace required')
    endpoint = enrollment['endpoint']
    require(type(endpoint) is dict and set(endpoint) == {'host','port','ca_sha256','timeout_seconds'},
            'Exact endpoint required')
    client = LanguageReportClient(host=endpoint['host'], port=endpoint['port'], ca_pem=ca_pem,
        expected_ca_sha256=endpoint['ca_sha256'], binding_id=enrollment['binding_id'], token=token,
        timeout_seconds=endpoint['timeout_seconds'])
    return publish_once(client, raw, workspace=path)
