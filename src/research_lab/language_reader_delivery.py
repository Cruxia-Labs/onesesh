"""Check a reader delivery against separately authenticated coordinator pins.

Expected delivery SHA must come from the committed grant receipt over an
authenticated channel, never be recomputed from the untrusted delivery itself.
No IO, execution, provider attestation or start permission is created here.
"""
from pathlib import PurePosixPath
from .contracts import canonical_json, digest, require, require_digest
from .language_remote_contracts import fields, validate_request


def validate_delivery(grant, *, expected_binding_id, expected_request_sha256,
                      expected_release_sha256, expected_delivery_sha256,
                      remote_job_id, remote_invocation_id):
    fields(grant, {'binding_id','request_sha256','delivery_sha256','remote_job_id','remote_invocation_id',
        'start_authorized','accepted','reservation_released','provider_attested','retry_authorized','head','delivery'})
    for sha in (expected_request_sha256,expected_release_sha256,expected_delivery_sha256,grant['head']):
        require_digest(sha)
    require(grant['start_authorized'] is True and all(grant[k] is False for k in
        ('accepted','reservation_released','provider_attested','retry_authorized')), 'Not a reader start grant')
    require(grant['binding_id'] == expected_binding_id and grant['request_sha256'] == expected_request_sha256
        and grant['remote_job_id'] == remote_job_id and grant['remote_invocation_id'] == remote_invocation_id,
        'Reader grant identity differs')
    delivery = grant['delivery']
    fields(delivery, {'schema','request','release','command','enrollment','resolved'})
    require(delivery['schema'] == 'language-reader-delivery/1' and len(canonical_json(delivery)) <= 4*1024**2
        and digest(delivery) == grant['delivery_sha256'] == expected_delivery_sha256, 'Reader delivery pin differs')
    require(digest(delivery['release']) == expected_release_sha256, 'Reader release differs')
    request = validate_request(delivery['request'],release=delivery['release'],command=delivery['command'])
    require(request['operation'] == 'read_checkpoint' and request['request_sha256'] == expected_request_sha256
        and expected_binding_id == 'lrdr_'+digest(request), 'Reader request differs')
    resolved = delivery['resolved']; enrollment = delivery['enrollment']; binding = request['binding']
    require(resolved['schema'] == 'language-reader-resolution/1' and resolved['binding'] == binding
        and resolved['enrollment_sha256'] == digest(enrollment)
        and resolved['start_authorized'] is False and resolved['accepted'] is False
        and resolved['provider_verified'] is False, 'Reader resolution differs')
    invocation = PurePosixPath(enrollment['scratch_root']) / binding['execution_id'] / binding['attempt_id']
    reader = resolved['reader_request']
    require(resolved['invocation_root'] == str(invocation)
        and resolved['reader_request_sha256'] == digest(reader)
        and reader['materialized_root'] == str(invocation/'materialized')
        and reader['route'] == request['route']
        and reader['expected_context']['runtime_sha256'] == request['runtime_sha256']
        and reader['max_total_bytes'] <= request['resources']['checkpoint_bytes'], 'Reader execution differs')
    return resolved
