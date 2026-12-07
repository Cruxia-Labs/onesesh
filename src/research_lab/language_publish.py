"""Fixed installed report-publication command; no training or recovery dispatch.

Invoke with private configuration directory and independently authenticated scope
SHA. Fixed files are publication-config.json and report-input.json. The directory
contains sensitive route credentials and must not be disclosed as review evidence.
"""
import argparse
import os
import sys
from .contracts import canonical_json, require
from .remote_completion_client import _open_workspace, _read
from .remote_worker_http import _json
from .language_publication_entry import publish_authorized


def execute(configuration_root, expected_scope_sha256):
    root = _open_workspace(configuration_root)
    try:
        settings = _json(_read(root, 'publication-config.json', limit=1024**2))
        require(type(settings) is dict and set(settings) == {'scope','ca_pem','token'},
                'Exact private publication configuration required')
        require(type(settings['ca_pem']) is str and len(settings['ca_pem']) <= 256*1024,
                'Bounded certificate required')
        raw = _read(root, 'report-input.json', limit=1024**2)
    finally:
        os.close(root)
    return publish_authorized(settings['scope'],expected_enrollment_sha256=expected_scope_sha256,
        token=settings['token'],ca_pem=settings['ca_pem'].encode('ascii'),raw=raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Publish one enrolled language report without retries')
    parser.add_argument('--configuration-root', required=True)
    parser.add_argument('--expected-scope-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        receipt = execute(args.configuration_root,args.expected_scope_sha256)
    except Exception:
        sys.stdout.buffer.write(canonical_json(dict(status='unresolved',effects='unknown',
            retry_authorized=False,error='Inspect original publication records; do not resend'))+b'\n')
        return 1
    sys.stdout.buffer.write(canonical_json(dict(status='retained',receipt=receipt))+b'\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
