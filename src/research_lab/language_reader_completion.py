"""Private reader-response custody; no provider truth, acceptance or settlement."""
import hashlib
import hmac
import json
import re
from .contracts import canonical_json, require, require_digest
from .language_completion import _pairs
from .language_reader_admission import PREFIX
from .language_remote_contracts import fields
from .remote_worker_contracts import _plain
from .remote_worker_io import _put_bytes

COMPLETION = 'language.reader.completion.v1:'


def parse_report(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 1024**2, 'Bounded reader report required')
    report = _plain(json.loads(raw, object_pairs_hook=_pairs))
    fields(report, {'schema','binding_id','request_sha256','delivery_sha256',
                    'remote_job_id','remote_invocation_id','status','result','error'})
    require(report['schema'] == 'language-reader-report/1' and type(report['binding_id']) is str
            and re.fullmatch(r'lrdr_[a-f0-9]{64}',report['binding_id']), 'Reader report identity required')
    for key in ('request_sha256','delivery_sha256'): require_digest(report[key])
    require(report['status'] in ('completed','failed','uncertain'), 'Unknown reader status')
    if report['status'] == 'completed':
        require(type(report['result']) is dict and report['error'] is None, 'Reader result required')
    else:
        require(report['result'] is None, 'Failure cannot assert completed result')
        fields(report['error'], {'stage','code'})
        require(all(type(v) is str and re.fullmatch(r'[a-z][a-z0-9_]{0,63}',v)
                    for v in report['error'].values()), 'Bounded error codes required')
    return report


class LanguageReaderCompletion:
    def __init__(self, runtime): self.runtime = runtime

    def retain(self, raw, *, token):
        report = parse_report(raw); require_digest(token)
        sha = hashlib.sha256(raw).hexdigest()
        payload = dict(binding_id=report['binding_id'],report_sha256=sha,size_bytes=len(raw))
        def action(connection):
            binding = self.runtime._meta(connection,PREFIX+report['binding_id'])
            require(binding is not None and binding['grant'] is not None and hmac.compare_digest(
                binding['token_sha256'],hashlib.sha256(token.encode()).hexdigest()), 'Consumed reader capability required')
            require(all(report[k] == binding['grant'][k] for k in ('binding_id','request_sha256',
                'delivery_sha256','remote_job_id','remote_invocation_id')), 'Reader report differs from grant')
            require(len(raw) <= binding['request']['resources']['receipt_bytes'], 'Reader report exceeds allocation')
            key = COMPLETION+report['binding_id']
            custody = self.runtime._meta(connection,key) or {'reports':[]}
            hashes = [row['sha256'] for row in custody['reports']]
            require(sha in hashes or len(hashes) < 8, 'Reader conflict bound reached')
            existing = connection.execute('SELECT * FROM artifacts WHERE sha256=?',(sha,)).fetchone()
            require(existing is None or (existing['purpose'] == existing['visibility'] == 'private_continuation'
                and existing['size_bytes'] == len(raw)), 'Reader report visibility differs')
            _put_bytes(self.runtime.artifacts,sha,raw)
            connection.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)',
                (sha,len(raw),'application/json','private_continuation','private_continuation'))
            if sha not in hashes:
                custody['reports'].append(dict(sha256=sha,size_bytes=len(raw),reported_status=report['status']))
            connection.execute('INSERT OR REPLACE INTO meta VALUES(?,?)',(key,canonical_json(custody).decode()))
            return dict(binding_id=report['binding_id'],report_sha256=sha,duplicate=sha in hashes,
                retained_reports=len(custody['reports']),needs_reconciliation=len(custody['reports'])>1,
                accepted=False,provider_authenticated=False,start_authorized=False,
                settlement_authorized=False,reservation_released=False)
        return self.runtime._mutate('language.reader.completion_retained',payload,action)
