"""Fixed admitted reader execution. No network, coordinator writes or retries.

Run from the qualified installed package with authenticated grant pins and
isolated immutable read mounts. Process isolation is not an OS sandbox.
"""
import hashlib
import json
import os
from pathlib import Path
from .contracts import canonical_json, require
from .backend_checkpoint_bytes import _directory
from . import language_reader_supervisor as supervisor
from .language_reader_delivery import validate_delivery


def source_fingerprints():
    names = set(supervisor.source_fingerprints()) | {'language_reader_driver.py','language_reader_delivery.py',
        'language_remote_contracts.py','remote_worker_contracts.py'}
    root = Path(__file__).parent
    return {name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in sorted(names)}


def execute_reader(grant, *, expected_binding_id, expected_request_sha256, expected_release_sha256,
                   expected_delivery_sha256, remote_job_id, remote_invocation_id, cuda_visible_devices=None):
    grant = json.loads(canonical_json(grant))
    resolved = validate_delivery(grant,expected_binding_id=expected_binding_id,
        expected_request_sha256=expected_request_sha256,expected_release_sha256=expected_release_sha256,
        expected_delivery_sha256=expected_delivery_sha256,remote_job_id=remote_job_id,
        remote_invocation_id=remote_invocation_id)
    delivery = grant['delivery']
    require(delivery['release']['source_sha256'] == source_fingerprints(), 'Installed reader driver sources differ')
    # Only the shared execution parent may already exist. Supervisor exclusively
    # consumes the attempt directory before creating the fresh reader process.
    with _directory(delivery['enrollment']['scratch_root']) as fd:
        try:
            os.mkdir(resolved['binding']['execution_id'],mode=0o700,dir_fd=fd)
            os.fsync(fd)
        except FileExistsError:
            pass
    result = supervisor.supervise_reader(resolved['invocation_root'],resolved['reader_request'],
        expected_request_sha256=resolved['reader_request_sha256'],
        expected_source_sha256=supervisor.source_fingerprints(),
        timeout_seconds=delivery['request']['resources']['timeout_seconds'],
        cuda_visible_devices=cuda_visible_devices)
    require(len(canonical_json(result)) <= delivery['request']['resources']['receipt_bytes'],
            'Reader result exceeds allocation')
    return result
