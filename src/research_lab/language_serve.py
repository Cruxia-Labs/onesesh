"""Fixed loopback-only language report service; no initialization or recovery.

Operator pins the entire private configuration separately. A qualified TLS front
is still required for remote access. Scoped report credentials are checked by
the existing custody handler; this command adds no dispatch or acceptance route.
"""
import argparse
from dataclasses import asdict
import os
import sys
from pathlib import Path
from .contracts import canonical_json, digest, require
from .remote_completion_client import _open_workspace, _read
from .remote_worker_http import _json
from .language_publication_release import verify_release
from .language_report_http import make_release_bound_report_server
from .language_completion import LanguageCompletion
from .language_reader_completion import LanguageReaderCompletion
from .runtime import Runtime
from .draining_service import _serve_and_drain


def prepare(configuration_root, expected_configuration_sha256):
    descriptor = _open_workspace(configuration_root)
    try:
        config = _json(_read(descriptor, 'report-service.json', limit=1024**2))
    finally:
        os.close(descriptor)
    require(type(config) is dict and set(config) == {
        'schema','coordinator_root','port','request_timeout_seconds',
        'source_release','source_release_sha256'}, 'Exact service configuration required')
    require(digest(config) == expected_configuration_sha256
            and config['schema'] == 'language-report-service/1', 'Pinned service configuration required')
    verify_release(config['source_release'], config['source_release_sha256'])
    path = Path(config['coordinator_root'])
    require(path.is_absolute() and '..' not in path.parts and path.resolve() == path,
            'Canonical coordinator directory required')
    require(type(config['port']) is int and 1 <= config['port'] <= 65535,
            'Fixed listening port required')
    require(type(config['request_timeout_seconds']) is int
            and 1 <= config['request_timeout_seconds'] <= 3600, 'Bounded request deadline required')
    runtime = Runtime(path)
    # This inert read rejects uninitialized state and pending WAL; never repairs.
    with runtime._read():
        pass
    return make_release_bound_report_server(LanguageCompletion(runtime), LanguageReaderCompletion(runtime),
        publication_release=config['source_release'],
        expected_release_sha256=config['source_release_sha256'], host='127.0.0.1',
        port=config['port'], request_timeout_seconds=config['request_timeout_seconds'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configuration-root', required=True)
    parser.add_argument('--expected-configuration-sha256', required=True)
    args = parser.parse_args(argv)
    server = None
    try:
        server = prepare(args.configuration_root, args.expected_configuration_sha256)
        sys.stdout.buffer.write(canonical_json(dict(status='listening',host='127.0.0.1',
            port=server.server_port,remote_access_qualified=False))+b'\n')
        sys.stdout.buffer.flush()
        shutdown = _serve_and_drain(server)
        sys.stdout.buffer.write(canonical_json(asdict(shutdown))+b'\n')
        sys.stdout.buffer.flush()
    except Exception:
        sys.stderr.write('Language report service stopped; inspect original state; no automatic repair.\n')
        return 1
    finally:
        if server is not None:
            server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
