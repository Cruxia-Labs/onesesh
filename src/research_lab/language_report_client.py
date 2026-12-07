"""Pinned TLS report client. One send per instance; no redirect or retry.

Not a durable dispatch fence: a qualified entrypoint must retain intent before
calling this transport, including across process restarts. DNS is not cancellable.
"""
from dataclasses import dataclass, field
import hashlib
import http.client
import re
import socket
import ssl
import threading

from .contracts import ContractError, require
from .language_completion import parse_report as parse_writer
from .language_reader_completion import parse_report as parse_reader
from .language_report_http import project_receipt
from .remote_worker_http import _json

REFUSAL = 'Language report outcome uncertain; reconcile original intent, do not resend'


@dataclass(frozen=True)
class LanguageReportClient:
    host: str
    port: int
    ca_pem: bytes = field(repr=False)
    expected_ca_sha256: str
    binding_id: str
    token: str = field(repr=False)
    timeout_seconds: float = 10
    _sent: set = field(default_factory=set, init=False, repr=False, compare=False)
    _lock: object = field(default_factory=threading.Lock, init=False, repr=False, compare=False)

    def __post_init__(self):
        require(type(self.host) is str and len(self.host) <= 253
                and re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', self.host)
                and all(1 <= len(p) <= 63 and not p.startswith('-') and not p.endswith('-')
                        for p in self.host.split('.')), 'Fixed hostname required')
        require(type(self.port) is int and 1 <= self.port <= 65535
                and type(self.timeout_seconds) in (int, float)
                and 0 < self.timeout_seconds <= 120, 'Bounded endpoint required')
        require(type(self.ca_pem) is bytes and 0 < len(self.ca_pem) <= 256*1024
                and hashlib.sha256(self.ca_pem).hexdigest() == self.expected_ca_sha256, 'Pinned CA required')
        require(type(self.binding_id) is str and re.fullmatch(r'(ladm|lrdr)_[a-f0-9]{64}', self.binding_id)
                and type(self.token) is str and re.fullmatch(r'[a-f0-9]{64}', self.token), 'Scoped identity required')
        self._context()

    def _context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=self.ca_pem.decode('ascii'))
        require(context.cert_store_stats()['x509_ca'] > 0, 'CA required')
        return context

    def submit(self, raw):
        reader = self.binding_id.startswith('lrdr_')
        report = (parse_reader if reader else parse_writer)(raw)
        require(report['binding_id'] == self.binding_id, 'Original report binding required')
        with self._lock:
            require(not self._sent, 'Report send already attempted; reconcile original intent')
            self._sent.add('attempted')
        connection = None
        timer = None
        expired = threading.Event()
        live = [None]
        def stop():
            expired.set()
            if live[0] is not None:
                try: live[0].shutdown(socket.SHUT_RDWR)
                except OSError: pass
        try:
            connection = http.client.HTTPSConnection(self.host, self.port,
                timeout=self.timeout_seconds, context=self._context())
            timer = threading.Timer(self.timeout_seconds, stop); timer.daemon = True; timer.start()
            connection.connect()  # Authenticate server before sending bearer.
            live[0] = connection.sock
            require(not expired.is_set(), REFUSAL)
            path = '/language/v1/reader-report' if reader else '/language/v1/writer-report'
            connection.request('POST', path, body=raw, headers={'Authorization': 'Bearer '+self.token,
                'Content-Type': 'application/json', 'Content-Length': str(len(raw)), 'Connection': 'close'})
            response = connection.getresponse()
            headers = response.getheaders()
            values = lambda key: [v for k,v in headers if k.lower() == key]
            lengths = values('content-length')
            require(response.status == 200 and len(lengths) == 1
                    and re.fullmatch(r'[1-9][0-9]{0,3}', lengths[0]) and int(lengths[0]) <= 4096
                    and values('content-type') == ['application/json']
                    and not any(values(k) for k in ('location','transfer-encoding','content-encoding')), REFUSAL)
            size = int(lengths[0]); body = response.fp.read(size+1)
            require(len(body) == size and not expired.is_set(), REFUSAL)
            return project_receipt(_json(body), raw=raw)
        except Exception:
            raise ContractError(REFUSAL) from None
        finally:
            if timer is not None: timer.cancel()
            if connection is not None: connection.close()
