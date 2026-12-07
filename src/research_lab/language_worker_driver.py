"""Fixed admitted writer driver; no transport, retries or coordinator database.

Caller must authenticate the grant and trusted release pins, enforce container
resource/isolation limits and exclusive mount custody. Local consumed directories
do not replace coordinator one-use grants or remote outcome reconciliation.
"""
import hashlib
import json
import os
import time
from pathlib import Path

from .contracts import canonical_json, digest, require
from .backend_checkpoint_bytes import _directory
from .language_start_delivery import validate_delivery


def source_fingerprints():
    from .language_checkpoint_reader import source_fingerprints as reader_sources
    names = set(reader_sources()) | {'language_worker_driver.py', 'language_worker_local.py',
        'language_checkpoint_handoff.py', 'backend_checkpoint_publish.py',
        'language_start_delivery.py', 'language_writer_command.py',
        'language_remote_contracts.py', 'remote_worker_contracts.py'}
    root = Path(__file__).parent
    return {name: hashlib.sha256((root/name).read_bytes()).hexdigest() for name in sorted(names)}


def _consume(root, execution, attempt):
    with _directory(root) as parent:
        try:
            os.mkdir(execution, mode=0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
        fd = os.open(execution, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            os.mkdir(attempt, mode=0o700, dir_fd=fd)  # Deliberately never exist_ok.
            os.fsync(fd)
        finally:
            os.close(fd)


def execute_writer(grant, *, expected_binding_id, expected_request_sha256,
                   expected_release_sha256, expected_delivery_sha256, remote_job_id, remote_invocation_id):
    grant = json.loads(canonical_json(grant))
    resolved = validate_delivery(grant, expected_binding_id=expected_binding_id,
        expected_request_sha256=expected_request_sha256, expected_release_sha256=expected_release_sha256,
        expected_delivery_sha256=expected_delivery_sha256,
        remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
    require(grant['delivery']['release']['source_sha256'] == source_fingerprints(),
            'Installed writer source closure differs')
    enrollment = grant['delivery']['enrollment']
    binding = resolved['binding']
    # Once either directory is created, any partial outcome is consumed. No cleanup
    # or next-suffix retry; original authority/custody must reconcile it.
    _consume(enrollment['scratch_root'], binding['execution_id'], binding['attempt_id'])
    scratch = Path(resolved['output_root']).parent
    raw = canonical_json(grant)
    with (scratch/'consumed-grant.json').open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    with _directory(scratch) as fd:
        os.fsync(fd)
    _consume(enrollment['publication_root'], binding['execution_id'], binding['attempt_id'])
    from .backends.olmo_lifecycle_v1.experience import Episode
    from . import language_worker_local as worker
    from .backends.olmo_lifecycle_v1 import pretrained, lifecycle
    command = resolved['command']
    constructor = dict(command['construction'])
    constructor['manifest_bytes'] = constructor.pop('manifest_json').encode()
    if command['route'] == 'generated_cpu_fixture':
        from .backends.olmo_lifecycle_v1.native_model import Config
        config = dict(constructor['native_config'])
        config['read_layers'] = tuple(config['read_layers'])
        constructor['native_config'] = Config(**config)
        construct = pretrained.construct_tiny_fixture
    else:
        construct = pretrained.construct_pretrained
    episodes = worker._admit(tuple(Episode.from_dict(row) for row in command['episodes']),
                             command['arm'], resolved['volume'], binding['execution_id'], binding['attempt_id'])
    worker._paths(resolved['output_root'], resolved['publication_root'], resolved['max_checkpoint_bytes'])
    started = time.monotonic()
    built = construct(resolved['asset_root'], **constructor)
    require(digest(lifecycle._runtime(built.model, built.evidence['bf16']))
            == grant['delivery']['release']['runtime_sha256'], 'Observed runtime differs before training')
    result = worker._execute(built, resolved['output_root'], resolved['publication_root'],
        episodes=episodes, expected_torch_version=constructor['expected_torch_version'],
        construction_seconds=time.monotonic()-started,
        arm=command['arm'], volume=resolved['volume'], execution_id=binding['execution_id'],
        attempt_id=binding['attempt_id'], max_checkpoint_bytes=resolved['max_checkpoint_bytes'])
    require(len(canonical_json(result)) <= grant['delivery']['request']['resources']['receipt_bytes'],
            'Result exceeds admitted metadata limit')
    return result


def execute_writer_report(grant, **pins):
    """Fixed report-producing writer call; never retries or interprets failure as rollback.

    Authenticate/validate the original grant before attributing any report to it.
    Process death cannot return a report and still needs provider reconciliation.
    This helper neither publishes nor settles; unknown execution stays uncertain.
    """
    grant = json.loads(canonical_json(grant))
    validate_delivery(grant, **pins)
    # Writer custody and publication both impose a 1 MiB protocol ceiling even
    # when the resource reservation admits a larger metadata allowance.
    report_limit = min(grant['delivery']['request']['resources']['receipt_bytes'], 1024**2)
    report = dict(schema='language-worker-report/1',
        **{k:grant[k] for k in ('binding_id','request_sha256','remote_job_id','remote_invocation_id')},
        status='uncertain',result=None,error=dict(stage='writer',code='execution_stopped'))
    try:
        result = execute_writer(grant, **pins)
        completed = dict(report,status='completed',result=result,error=None)
        require(len(canonical_json(completed)) <= report_limit,
                'Wrapped report exceeds admitted limit')
        return completed
    except Exception:
        # No raw exception/provider text or claim that training did not execute.
        require(len(canonical_json(report)) <= report_limit,
                'Uncertain report exceeds admitted limit')
        return report
