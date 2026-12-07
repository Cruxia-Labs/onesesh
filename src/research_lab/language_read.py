"""One pinned fresh-checkpoint read with durable report; no network or retries.

The expected input hash must arrive through authenticated deployment configuration.
The worker requires private configuration, immutable source and scoped mounts.
"""
import argparse
import os
import re
import sys
from .contracts import canonical_json, digest, require, require_digest
from .remote_completion_client import _open_workspace, _read, _write_new
from .remote_worker_http import _json
from .language_publication_release import verify_release
from .language_reader_delivery import validate_delivery
from .language_reader_driver import execute_reader


def validate_visibility(route, visibility):
    if route == 'generated_cpu_fixture':
        require(visibility is None, 'Generated CPU route cannot select CUDA')
    else:
        require(route == 'pinned_pretrained' and type(visibility) is str
                and 0 < len(visibility) <= 512
                and re.fullmatch(r'[A-Za-z0-9_.,/\-]+', visibility),
                'Explicit trusted CUDA visibility required')


def execute(configuration_root, expected_input_sha256):
    require_digest(expected_input_sha256)
    root = _open_workspace(configuration_root)
    try:
        inputs = _json(_read(root, 'reader-input.json', limit=5*1024**2))
        require(type(inputs) is dict and set(inputs) ==
                {'grant','pins','source_release','cuda_visible_devices'}
                and digest(inputs) == expected_input_sha256, 'Original reader input required')
        verify_release(inputs['source_release'], digest(inputs['source_release']))
        grant, pins = inputs['grant'], inputs['pins']
        validate_delivery(grant, **pins)
        visibility = inputs['cuda_visible_devices']
        validate_visibility(grant['delivery']['request']['route'], visibility)
        for name in ('reader-command-intent.json','report-input.json'):
            try: os.stat(name, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError: continue
            raise ValueError('Reader command already recorded; reconcile original job')
        _write_new(root, 'reader-command-intent.json', dict(schema='language-reader-command-intent/1',
            input_sha256=expected_input_sha256, binding_id=grant['binding_id'], retry_authorized=False))
        report = dict(schema='language-reader-report/1',
            **{k:grant[k] for k in ('binding_id','request_sha256','delivery_sha256','remote_job_id','remote_invocation_id')},
            status='uncertain', result=None, error=dict(stage='reader',code='execution_stopped'))
        limit = min(grant['delivery']['request']['resources']['receipt_bytes'], 1024**2)
        try:
            result = execute_reader(grant, **pins, cuda_visible_devices=visibility)
            completed = dict(report, status='completed', result=result, error=None)
            require(len(canonical_json(completed)) <= limit, 'Wrapped reader report exceeds bound')
            report = completed
        except Exception:
            # Never equate an exception with rollback; process death is reconciled externally.
            pass
        require(len(canonical_json(report)) <= limit, 'Reader report exceeds bound')
        _write_new(root, 'report-input.json', report)
        return dict(status=report['status'], report_sha256=digest(report),
                    accepted=False, retry_authorized=False)
    finally:
        os.close(root)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read one pinned checkpoint without retries')
    parser.add_argument('--configuration-root', required=True)
    parser.add_argument('--expected-input-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        result = execute(args.configuration_root, args.expected_input_sha256)
    except Exception:
        result = dict(status='unresolved', effects='unknown', retry_authorized=False,
                      error='Inspect original reader records; do not rerun')
        sys.stdout.buffer.write(canonical_json(result)+b'\n')
        return 1
    sys.stdout.buffer.write(canonical_json(result)+b'\n')
    return 0 if result['status'] == 'completed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
