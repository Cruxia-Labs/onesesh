"""Fixed writer command: one private pinned input, one durable report, no network.

Expected input SHA must be supplied through authenticated deployment configuration.
No arbitrary executable, retry, cleanup, settlement or credential lookup exists.
"""
import argparse
import os
import sys
from .contracts import canonical_json, digest, require, require_digest
from .remote_completion_client import _open_workspace, _read, _write_new
from .remote_worker_http import _json
from .language_start_delivery import validate_delivery
from .language_worker_driver import execute_writer_report
from .language_publication_release import verify_release


def execute(configuration_root, expected_input_sha256):
    require_digest(expected_input_sha256)
    root = _open_workspace(configuration_root)
    try:
        inputs = _json(_read(root,'writer-input.json',limit=5*1024**2))
        require(type(inputs) is dict and set(inputs)=={'grant','pins','source_release'}
                and digest(inputs)==expected_input_sha256, 'Original writer input required')
        # The independently supplied input pin authenticates this complete package
        # manifest, including this entry point and its private-file helpers.
        verify_release(inputs['source_release'],digest(inputs['source_release']))
        validate_delivery(inputs['grant'],**inputs['pins'])
        for name in ('writer-command-intent.json','report-input.json'):
            try: os.stat(name,dir_fd=root,follow_symlinks=False)
            except FileNotFoundError: continue
            raise ValueError('Writer command already recorded; reconcile original job')
        _write_new(root,'writer-command-intent.json',dict(schema='language-writer-command-intent/1',
            input_sha256=expected_input_sha256,binding_id=inputs['grant']['binding_id'],retry_authorized=False))
        report = execute_writer_report(inputs['grant'],**inputs['pins'])
        _write_new(root,'report-input.json',report)
        return dict(status=report['status'],report_sha256=digest(report),
                    accepted=False,retry_authorized=False)
    finally:
        os.close(root)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Execute one pinned language writer without retries')
    parser.add_argument('--configuration-root',required=True)
    parser.add_argument('--expected-input-sha256',required=True)
    args=parser.parse_args(argv)
    try:
        result=execute(args.configuration_root,args.expected_input_sha256)
    except Exception:
        result=dict(status='unresolved',effects='unknown',retry_authorized=False,
                    error='Inspect original writer records; do not rerun')
        sys.stdout.buffer.write(canonical_json(result)+b'\n')
        return 1
    sys.stdout.buffer.write(canonical_json(result)+b'\n')
    return 0 if result['status']=='completed' else 1


if __name__=='__main__':
    raise SystemExit(main())
