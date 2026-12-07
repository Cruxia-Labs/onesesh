"""Worker-side binding checks for a one-shot authenticated start response.

Transport authentication and provider/instance custody are caller requirements;
JSON checks alone cannot prove a grant came from the coordinator. This module
does not launch or repeat anything. No caller-controlled executable is returned.
"""
from .contracts import canonical_json, digest, require
from .language_remote_contracts import fields, validate_request
from .language_writer_command import validate_writer_command


def validate_delivery(value, *, expected_binding_id, expected_request_sha256,
                      expected_release_sha256, expected_delivery_sha256, remote_job_id, remote_invocation_id):
    fields(value, {'binding_id', 'remote_job_id', 'remote_invocation_id', 'request_sha256',
                   'start_authorized', 'accepted', 'reservation_released', 'provider_attested',
                   'retry_authorized', 'head', 'delivery', 'delivery_sha256'})
    require(value['start_authorized'] is True and all(value[k] is False for k in
            ('accepted', 'reservation_released', 'provider_attested', 'retry_authorized')),
            'Not a one-shot language grant')
    require(value['binding_id'] == expected_binding_id == 'ladm_'+expected_request_sha256
            and value['request_sha256'] == expected_request_sha256
            and value['remote_job_id'] == remote_job_id and value['remote_invocation_id'] == remote_invocation_id,
            'Start response identity differs')
    from .contracts import require_digest
    require_digest(value['head'])
    require_digest(expected_delivery_sha256)
    delivery = value['delivery']
    fields(delivery, {'schema', 'request', 'release', 'enrollment', 'resolved'})
    require(delivery['schema'] == 'language-start-delivery/1'
            and len(canonical_json(delivery)) <= 4*1024**2, 'Invalid private delivery')
    require(digest(delivery) == value['delivery_sha256'] == expected_delivery_sha256,
            'Writer delivery pin differs')
    require(digest(delivery['release']) == expected_release_sha256, 'Release differs')
    resolved = delivery['resolved']
    require(type(resolved) is dict and 'command' in resolved, 'Writer command missing')
    request = validate_request(delivery['request'], release=delivery['release'], command=resolved['command'])
    require(request['request_sha256'] == expected_request_sha256
            and request['operation'] == 'write_lifecycle', 'Request differs')
    checked = validate_writer_command(resolved['command'], enrollment=delivery['enrollment'],
                                      binding=request['binding'])
    require(checked == resolved and request['route'] == checked['command']['route']
            and checked['max_checkpoint_bytes'] <= request['resources']['checkpoint_bytes'],
            'Resolved execution differs')
    return checked
