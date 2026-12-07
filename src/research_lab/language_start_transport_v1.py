"""One-use private language start/delivery route and fixed authenticated client.

The bearer authorizes its original binding, not independent provider identity.
Only a separately qualified fixed entry may possess it. fc/in come from that
entry's SDK context; the owned sender's actual ACK joins them independently later.
Grant and fixed publication scope are two original commits. Failure between or
after them is consumed uncertainty, never a new grant or automatic recovery.
"""
import hashlib
import hmac
import http.client
import re
import socket
import threading

from .contracts import ContractError, canonical_json, digest, require
from .runtime import Runtime
from .language_admission import LanguageAdmission
from .language_reader_admission import LanguageReaderAdmission
from .language_publication_authority import issue_scope
from .language_report_client import LanguageReportClient
from .language_start_delivery import validate_delivery as writer_delivery
from .language_reader_delivery import validate_delivery as reader_delivery
from .language_send_journal import SEND, RECEIPT
from .modal_rpc import _id, MAX_REQUEST_BYTES
from .language_send_readback import _private, inspect_acknowledgement
from .remote_worker_http import make_worker_server
from . import language_modal_contract_v1 as contract

ROUTE = '/language/v1/start'
MAX_REPLY = 6 * 1024**2
REFUSAL = 'Language start outcome uncertain; reconcile original binding, never resend'
_WRITER, _READER, _SCOPE = LanguageAdmission.admit_start, LanguageReaderAdmission.admit_start, issue_scope


def request(enrollment, call_id, input_id):
    _id(call_id, 'fc'); _id(input_id, 'in')
    return dict(schema='language-modal-start/1', binding_id=enrollment['binding_id'],
                enrollment_sha256=digest(enrollment), remote_job_id=call_id, remote_invocation_id=input_id)


def checked_reply(value, enrollment, call_id, input_id):
    require(type(value) is dict and set(value) == {'schema', 'enrollment_sha256', 'grant', 'scope', 'scope_sha256'}
            and value['schema'] == 'language-modal-delivery/1' and value['enrollment_sha256'] == digest(enrollment),
            'Exact authenticated delivery required')
    grant = value['grant']
    pins = dict(expected_binding_id=enrollment['binding_id'], expected_request_sha256=enrollment['request_sha256'],
        expected_release_sha256=enrollment['release_sha256'], expected_delivery_sha256=grant['delivery_sha256'],
        remote_job_id=call_id, remote_invocation_id=input_id)
    (writer_delivery if enrollment['role'] == 'writer' else reader_delivery)(grant, **pins)
    scope = value['scope']
    require(type(scope) is dict and set(scope) == {'schema', 'binding_id', 'request_sha256', 'remote_job_id',
        'remote_invocation_id', 'workspace', 'endpoint', 'max_report_bytes', 'publication_release',
        'publication_release_sha256'} and scope['schema'] == 'language-publication-scope/1'
        and digest(scope) == value['scope_sha256']
        and all(scope[k] == grant[k] for k in ('binding_id', 'request_sha256', 'remote_job_id', 'remote_invocation_id'))
        and scope['endpoint'] == enrollment['report_endpoint']
        and scope['publication_release'] == enrollment['publication_release']
        and scope['publication_release_sha256'] == digest(enrollment['publication_release']),
        'Fixed publication scope differs')
    # Original entry additionally validates resolved workspace and report caps.
    return pins


class LanguageStartServiceV1:
    def __init__(self, runtime, *, expected_sources):
        require(type(runtime) is Runtime and expected_sources == contract.sources(), 'Reviewed same-runtime adapter required')
        self.runtime, self._sources = runtime, dict(expected_sources)

    def start(self, value, *, token):
        require(contract.sources() == self._sources and LanguageAdmission.admit_start is _WRITER
                and LanguageReaderAdmission.admit_start is _READER and issue_scope is _SCOPE,
                'Language start implementation changed')
        require(type(value) is dict and set(value) == {'schema', 'binding_id', 'enrollment_sha256',
            'remote_job_id', 'remote_invocation_id'} and value['schema'] == 'language-modal-start/1', 'Closed start request required')
        binding = value['binding_id']; contract.prefix(binding)
        require(type(token) is str and re.fullmatch(r'[a-f0-9]{64}', token), 'Scoped bearer required')
        _id(value['remote_job_id'], 'fc'); _id(value['remote_invocation_id'], 'in')
        with self.runtime._read() as c:
            installed, bound = contract.load(self.runtime, c, binding)
            enrolled = installed['enrollment']
            require(bound['grant'] is None and value['enrollment_sha256'] == installed['enrollment_sha256']
                    and hmac.compare_digest(hashlib.sha256(token.encode('ascii')).hexdigest(), enrolled['token_sha256']),
                    'Original unconsumed scoped enrollment required')
            intent = self.runtime._meta(c, SEND + binding)
            require(intent is not None and intent['binding_sha256'] == installed['binding_sha256']
                    and intent['deployment'] == enrolled['deployment'], 'Original committed send required')
            raw = _private(self.runtime, c, intent['wire_artifact_sha256'], MAX_REQUEST_BYTES)
            require(raw == contract.exact_wire(enrolled) and hashlib.sha256(raw).hexdigest() == intent['wire_sha256'],
                    'Original fixed entry payload differs')
            receipt = self.runtime._meta(c, RECEIPT + binding)
        if receipt is not None and receipt['state'] == 'accepted':
            ack = inspect_acknowledgement(self.runtime, binding, expected_deployment_sha256=digest(enrolled['deployment']))
            require((ack.call_id, ack.input_id) == (value['remote_job_id'], value['remote_invocation_id']),
                    'Known acknowledged invocation differs')
        # Original admission rechecks current claim/expiry/budget under writer.
        admission = LanguageAdmission(self.runtime) if enrolled['role'] == 'writer' else LanguageReaderAdmission(self.runtime)
        grant = admission.admit_start(binding, token=token, remote_job_id=value['remote_job_id'],
                                      remote_invocation_id=value['remote_invocation_id'])
        # No retries even for CAS conflict here: the grant is already consumed.
        scope = issue_scope(self.runtime, binding, endpoint=enrolled['report_endpoint'],
            expected_endpoint_sha256=digest(enrolled['report_endpoint']), publication_release=enrolled['publication_release'],
            expected_release_sha256=digest(enrolled['publication_release']), expected_head=self.runtime.snapshot()['head'],
            command_id='language-modal-scope:' + digest(enrolled))
        answer = dict(schema='language-modal-delivery/1', enrollment_sha256=digest(enrolled), grant=grant,
                      scope=scope['scope'], scope_sha256=scope['scope_sha256'])
        checked_reply(answer, enrolled, value['remote_job_id'], value['remote_invocation_id'])
        require(len(canonical_json(answer)) <= MAX_REPLY, 'Bounded original delivery required')
        return answer


def make_start_server(service, *, host='127.0.0.1', port=0, request_timeout_seconds=120):
    """New private loopback listener, requiring a qualified TLS front; no admin."""
    require(type(service) is LanguageStartServiceV1, 'Exact start service required')
    server = make_worker_server(None, None, host=host, port=port, request_timeout_seconds=request_timeout_seconds)
    class Handler(server.RequestHandlerClass):
        server_version = 'ResearchLabLanguageStartV1'
        def do_POST(self):
            words = self.requestline.split()
            if len(words) != 3 or words[1] != self.path or self.path != ROUTE:
                self._reply(404, {'error': 'Language start route unavailable'}); return
            if not self.server.upload_slot.acquire(blocking=False):
                self._reply(503, {'error': 'Start capacity unavailable', 'retry_authorized': False}); return
            try: self._start_once()
            finally: self.server.upload_slot.release()
        def _start_once(self):
            try:
                require(all(not self.headers.get_all(k) for k in ('Transfer-Encoding', 'Content-Encoding', 'Expect', 'Origin')),
                        'Unsupported framing')
                require(self.headers.get_all('Content-Type') == ['application/json'], 'JSON required')
                lengths, auth = self.headers.get_all('Content-Length'), self.headers.get_all('Authorization')
                require(lengths is not None and len(lengths) == 1 and re.fullmatch(r'[1-9][0-9]{0,3}', lengths[0])
                        and int(lengths[0]) <= 4096, 'Request bound')
                require(auth is not None and len(auth) == 1 and re.fullmatch(r'Bearer [a-f0-9]{64}', auth[0]), 'Scoped bearer required')
                raw = self.rfile.read(int(lengths[0])); value = contract.parse(raw, 4096)
                require(len(raw) == int(lengths[0]), 'Complete body required'); self._live()
            except Exception:
                self._reply(400, {'error': 'Start refused before operation', 'retry_authorized': False}); return
            try: self._reply(200, service.start(value, token=auth[0][7:]), limit=MAX_REPLY)
            except Exception:
                try: self._reply(500, {'error': 'Start outcome requires reconciliation', 'effects': 'unknown', 'retry_authorized': False})
                except Exception: self.close_connection = True
    server.RequestHandlerClass = Handler
    return server


class LanguageStartClientV1:
    def __init__(self, enrollment, *, token):
        self._enrollment = contract.validate(enrollment)
        ep = enrollment['start_endpoint']
        # Reuse original explicit CA/hostname validation and TLS context only.
        self._tls = LanguageReportClient(host=ep['host'], port=ep['port'], ca_pem=enrollment['ca_pem'].encode('ascii'),
            expected_ca_sha256=ep['ca_sha256'], timeout_seconds=ep['timeout_seconds'], binding_id=enrollment['binding_id'], token=token)
        require(hmac.compare_digest(hashlib.sha256(token.encode('ascii')).hexdigest(), enrollment['token_sha256']), 'Scoped token differs')
        self._attempted, self._lock = False, threading.Lock()

    def start(self, call_id, input_id):
        raw = canonical_json(request(self._enrollment, call_id, input_id))
        with self._lock:
            require(not self._attempted, REFUSAL); self._attempted = True
        connection = response = timer = primary = None; live = [None]; expired = threading.Event()
        def stop():
            expired.set()
            if live[0] is not None:
                try: live[0].shutdown(socket.SHUT_RDWR)
                except OSError: pass
        try:
            tls = self._tls
            connection = http.client.HTTPSConnection(tls.host, tls.port, timeout=tls.timeout_seconds, context=tls._context())
            timer = threading.Timer(tls.timeout_seconds, stop); timer.daemon = True; timer.start()
            connection.connect(); live[0] = connection.sock
            require(not expired.is_set(), REFUSAL)
            connection.request('POST', ROUTE, body=raw, headers={'Authorization': 'Bearer ' + tls.token,
                'Content-Type': 'application/json', 'Content-Length': str(len(raw)), 'Connection': 'close'})
            response = connection.getresponse(); headers = response.getheaders()
            values = lambda key: [v for k, v in headers if k.lower() == key]
            lengths = values('content-length')
            require(response.status == 200 and len(lengths) == 1 and re.fullmatch(r'[1-9][0-9]{0,6}', lengths[0])
                    and int(lengths[0]) <= MAX_REPLY and values('content-type') == ['application/json']
                    and not any(values(k) for k in ('location', 'transfer-encoding', 'content-encoding')), REFUSAL)
            size = int(lengths[0]); body = response.fp.read(size + 1)
            require(len(body) == size and not expired.is_set(), REFUSAL)
            answer = contract.parse(body, MAX_REPLY)
            checked_reply(answer, self._enrollment, call_id, input_id)
            return answer
        except BaseException as error:
            primary = ContractError(REFUSAL) if isinstance(error, Exception) else error
            raise primary from None
        finally:
            chosen = primary
            for cleanup in ((timer.cancel if timer else lambda: None),
                            (response.close if response else lambda: None),
                            (connection.close if connection else lambda: None)):
                try: cleanup()
                except BaseException as error:
                    if chosen is None or isinstance(chosen, Exception) and not isinstance(error, Exception): chosen = error
            if chosen is not primary: raise chosen
