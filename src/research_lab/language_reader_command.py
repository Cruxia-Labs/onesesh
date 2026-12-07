"""Closed reader command from coordinator-owned producer evidence; no effects.

The caller authenticates enrollment, assessment and original report custody.
This prepares a request, not a grant, provider proof or permission to read paths.
"""
from pathlib import PurePosixPath
import hashlib

from .contracts import digest, require, require_digest
from .remote_worker_contracts import _plain, _binding
from .language_remote_contracts import fields, validate_request
from .language_reader_request import prepare_reader_request
from .language_completion import parse_report
from .language_checkpoint_reader import SOURCE_FILES


def validate_reader_command(command, *, enrollment, binding, assessment,
                            producer_report_bytes, producer_command, release, request):
    command, enrollment, binding = _plain(command), _plain(enrollment), _plain(binding)
    assessment = _plain(assessment)
    producer_report = parse_report(producer_report_bytes)
    producer_command = _plain(producer_command)
    _binding(binding)
    request = validate_request(request, release=release, command=command)
    require(request['operation'] == 'read_checkpoint' and request['binding'] == binding,
            'Separate reader claim required')
    require(request['resources']['timeout_seconds'] <= 3600, 'Reader timeout exceeds supervisor limit')
    fields(command, {'schema', 'label', 'producer_report_sha256'})
    require(command['schema'] == 'language-reader-command/1' and command['label'] in ('boundary2','final3'),
            'Explicit reader boundary required')
    fields(enrollment, {'schema', 'producer_binding_id', 'producer_report_sha256',
        'producer_assessment_sha256', 'producer_command_sha256', 'asset_root',
        'publication_root', 'scratch_root', 'source_sha256', 'max_checkpoint_bytes'})
    require(enrollment['schema'] == 'language-reader-enrollment/1', 'Unknown reader enrollment')
    for key in ('producer_report_sha256','producer_assessment_sha256','producer_command_sha256'):
        require_digest(enrollment[key])
    require(command['producer_report_sha256'] == enrollment['producer_report_sha256']
            == assessment['report_sha256'] == hashlib.sha256(producer_report_bytes).hexdigest()
            and digest(assessment) == enrollment['producer_assessment_sha256']
            and digest(producer_command) == enrollment['producer_command_sha256'],
            'Reader producer evidence differs')
    require(producer_report['binding_id'] == enrollment['producer_binding_id']
            and producer_report['status'] == 'completed'
            and digest(producer_report['result']) == assessment['result_sha256']
            and assessment['internally_consistent'] is True,
            'Original consistent producer required')
    context = assessment['context']
    require(binding['execution_id'] != context['execution_id']
            and binding['attempt_id'] != context['attempt_id'], 'Reader cannot reuse writer identity')
    require(request['route'] == producer_command['route']
            and request['runtime_sha256'] == context['runtime_sha256'], 'Reader runtime/route differs')
    roots = []
    for key in ('asset_root','publication_root','scratch_root'):
        value = enrollment[key]
        require(type(value) is str and '\\' not in value and '\x00' not in value,
                'Invalid reader storage root')
        path = PurePosixPath(value)
        require(path.is_absolute() and '..' not in path.parts and str(path) == value and value != '/',
                'Canonical reader storage root required')
        roots.append(path)
    require(all(a != b and a not in b.parents and b not in a.parents
                for i, a in enumerate(roots) for b in roots[i+1:]), 'Reader storage roots overlap')
    bound = enrollment['max_checkpoint_bytes']
    require(type(bound) is int and 0 < bound <= request['resources']['checkpoint_bytes']
            and bound <= request['resources']['scratch_bytes'], 'Reader storage allocation insufficient')
    sources = enrollment['source_sha256']
    require(type(sources) is dict and set(sources) == set(SOURCE_FILES) and all(release['source_sha256'].get(k) == v
            for k,v in sources.items()), 'Reader source closure differs from release')
    for sha in sources.values(): require_digest(sha)
    numerical = producer_report['result']['lifecycle']['config']['sources']
    require(all(sources.get('backends/olmo_lifecycle_v1/'+name) == sha for name,sha in numerical.items()),
            'Reader numerical sources differ from producer')
    invocation = roots[2] / binding['execution_id'] / binding['attempt_id']
    reader = prepare_reader_request(producer_report['result'],
        expected_result_sha256=assessment['result_sha256'], expected_context=context,
        label=command['label'], route=producer_command['route'], construction=producer_command['construction'],
        source_sha256=sources, publication_root=enrollment['publication_root'],
        materialized_root=str(invocation/'materialized'), asset_root=enrollment['asset_root'],
        max_total_bytes=bound)
    return dict(schema='language-reader-resolution/1', reader_request=reader,
        reader_request_sha256=digest(reader), invocation_root=str(invocation),
        binding=binding, enrollment_sha256=digest(enrollment), start_authorized=False,
        provider_verified=False, accepted=False)
