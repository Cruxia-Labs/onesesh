"""Loopback report custody only. Requires a separately qualified TLS front.

Original report bytes are retained; bearer possession is not provider proof.
No start, acceptance, settlement, retry, or read-triggered recovery is exposed.
Reuse the existing bounded connection/deadline implementation without changing
its tiny-worker routes. This new factory must be pinned in a deployment release.
"""
import re
import hashlib

from .contracts import require
from .language_completion import LanguageCompletion, MAX_BYTES
from .language_reader_completion import LanguageReaderCompletion
from .remote_worker_http import make_worker_server, _json

FALSE_FLAGS = frozenset({'accepted', 'start_authorized', 'provider_authenticated',
                         'settlement_authorized', 'reservation_released'})


def project_receipt(value, *, raw):
    """Closed public custody acknowledgement; never project arbitrary metadata."""
    required = FALSE_FLAGS | {'binding_id', 'report_sha256', 'retained_reports',
                              'needs_reconciliation', 'duplicate', 'head'}
    require(type(value) is dict and set(value) == required, 'Exact custody receipt required')
    report = _json(raw)
    require(type(report) is dict and value['binding_id'] == report.get('binding_id')
            and type(value['binding_id']) is str
            and re.fullmatch(r'(ladm|lrdr)_[a-f0-9]{64}', value['binding_id']), 'Original binding required')
    require(value['report_sha256'] == hashlib.sha256(raw).hexdigest(), 'Original report required')
    require(type(value['head']) is str and re.fullmatch(r'[a-f0-9]{64}', value['head']), 'Exact head required')
    require(all(value[k] is False for k in FALSE_FLAGS), 'Custody is not authority')
    require(type(value['retained_reports']) is int and 1 <= value['retained_reports'] <= 8
            and type(value['duplicate']) is bool
            and type(value['needs_reconciliation']) is bool
            and value['needs_reconciliation'] == (value['retained_reports'] > 1), 'Exact custody state required')
    return dict(value)


def make_release_bound_report_server(writer, reader, *, publication_release,
                                     expected_release_sha256, host='127.0.0.1', port=0,
                                     request_timeout_seconds=60):
    """Verify installed first-party release before even binding the local socket.

    The expected pin must come from reviewed operator configuration. This does
    not qualify a TLS frontend, dependencies, image, host or provider identity.
    """
    from .language_publication_release import verify_release
    verify_release(publication_release, expected_release_sha256)
    return make_language_report_server(writer, reader, host=host, port=port,
        request_timeout_seconds=request_timeout_seconds)


def make_language_report_server(writer, reader, *, host='127.0.0.1', port=0,
                                request_timeout_seconds=60):
    require(type(writer) is LanguageCompletion and type(reader) is LanguageReaderCompletion
            and writer.runtime is reader.runtime, 'Same-runtime language custody required')
    server = make_worker_server(None, None, host=host, port=port,
                               request_timeout_seconds=request_timeout_seconds)
    routes = {'/language/v1/writer-report': writer, '/language/v1/reader-report': reader}

    class Handler(server.RequestHandlerClass):
        server_version = 'ResearchLabLanguageReportV1'

        def do_POST(self):
            words = self.requestline.split()
            if len(words) != 3 or words[1] != self.path or self.path not in routes:
                self._reply(404, {'error': 'Language report route unavailable'})
                return
            if not self.server.upload_slot.acquire(blocking=False):
                self._reply(503, {'error': 'Report capacity unavailable', 'retry_authorized': False})
                return
            try:
                self._post()
            finally:
                self.server.upload_slot.release()

        def _post(self):
            try:
                require(all(not self.headers.get_all(k) for k in
                            ('Transfer-Encoding', 'Content-Encoding', 'Expect', 'Origin')), 'Unsupported framing')
                require(self.headers.get_all('Content-Type') == ['application/json'], 'JSON required')
                lengths = self.headers.get_all('Content-Length')
                require(lengths is not None and len(lengths) == 1
                        and re.fullmatch(r'[0-9]{1,9}', lengths[0]), 'Exact length required')
                size = int(lengths[0]); require(0 < size <= MAX_BYTES, 'Report bound')
                auth = self.headers.get_all('Authorization')
                require(auth is not None and len(auth) == 1
                        and re.fullmatch(r'Bearer [a-f0-9]{64}', auth[0]), 'Scoped bearer required')
                raw = self.rfile.read(size)
                require(len(raw) == size, 'Complete report required')
                _json(raw)  # Structural bounds; custody receives original bytes.
                self._live()
            except Exception:
                self._reply(400, {'error': 'Report refused before operation', 'retry_authorized': False})
                return
            try:
                result = routes[self.path].retain(raw, token=auth[0][7:])
                self._reply(200, project_receipt(result, raw=raw))
            except Exception:
                # Custody may already have committed, including on reply failure.
                try:
                    self._reply(500, {'error': 'Report outcome requires reconciliation',
                                     'effects': 'unknown', 'retry_authorized': False})
                except Exception:
                    self.close_connection = True

    server.RequestHandlerClass = Handler
    return server
