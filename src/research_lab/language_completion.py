"""Private original report custody, not verified completion or model acceptance.

Possession of the original capability authenticates this narrow report channel,
not a provider, host, successful process, weight bytes or costs. No launch,
settlement or reservation-release operation exists here. Late reports can be
retained after a pause or lease expiry without renewing execution permission.
"""
import hashlib
import hmac
import json
import re

from .contracts import canonical_json, require, require_digest
from .language_admission import PREFIX
from .language_remote_contracts import fields
from .remote_worker_contracts import _plain
from .remote_worker_io import _put_bytes

COMPLETION = 'language.completion.v1:'
MAX_BYTES = 1024**2


def _pairs(rows):
    value = {}
    for key, item in rows:
        require(key not in value, 'Duplicate report field')
        value[key] = item
    return value


def parse_report(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'Bounded report bytes required')
    value = _plain(json.loads(raw, object_pairs_hook=_pairs))
    fields(value, {'schema', 'binding_id', 'request_sha256', 'remote_job_id',
                   'remote_invocation_id', 'status', 'result', 'error'})
    require(value['schema'] == 'language-worker-report/1', 'Unknown report')
    require(type(value['binding_id']) is str and re.fullmatch(r'ladm_[0-9a-f]{64}', value['binding_id']),
            'Invalid report binding')
    require_digest(value['request_sha256'])
    require(value['status'] in ('completed', 'failed', 'uncertain'), 'Unknown report status')
    if value['status'] == 'completed':
        require(type(value['result']) is dict and value['error'] is None, 'Completed report body required')
    else:
        require(value['result'] is None and type(value['error']) is dict, 'Failure code required')
        fields(value['error'], {'stage', 'code'})
        require(all(type(v) is str and re.fullmatch(r'[a-z][a-z0-9_]{0,63}', v)
                    for v in value['error'].values()), 'Use bounded error codes, not raw exception text')
    return value


class LanguageCompletion:
    def __init__(self, runtime):
        self.runtime = runtime

    def retain(self, raw, *, token):
        report = parse_report(raw)
        require_digest(token)
        sha = hashlib.sha256(raw).hexdigest()
        payload = dict(binding_id=report['binding_id'], report_sha256=sha, size_bytes=len(raw))
        def action(connection):
            binding = self.runtime._meta(connection, PREFIX+report['binding_id'])
            require(type(binding) is dict and binding['grant'] is not None
                    and hmac.compare_digest(binding['token_sha256'], hashlib.sha256(token.encode()).hexdigest()),
                    'Original consumed capability required')
            grant = binding['grant']
            require(len(raw) <= binding['request']['resources']['receipt_bytes'], 'Writer report exceeds allocation')
            require(all(report[key] == grant[key] for key in ('binding_id', 'request_sha256',
                    'remote_job_id', 'remote_invocation_id')), 'Report differs from original grant')
            key = COMPLETION+report['binding_id']
            retained = self.runtime._meta(connection, key) or {'reports': []}
            hashes = [row['sha256'] for row in retained['reports']]
            require(sha in hashes or len(hashes) < 8, 'Report conflict bound reached')
            existing = connection.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
            require(existing is None or (existing['purpose'] == existing['visibility'] == 'private_continuation'
                    and existing['size_bytes'] == len(raw)), 'Original report has incompatible visibility')
            _put_bytes(self.runtime.artifacts, sha, raw)
            connection.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)',
                (sha, len(raw), 'application/json', 'private_continuation', 'private_continuation'))
            if sha not in hashes:
                retained['reports'].append(dict(sha256=sha, size_bytes=len(raw), reported_status=report['status']))
            connection.execute('INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)',
                               (key, canonical_json(retained).decode()))
            return dict(binding_id=report['binding_id'], report_sha256=sha,
                        retained_reports=len(retained['reports']), needs_reconciliation=len(retained['reports']) > 1,
                        duplicate=sha in hashes, accepted=False, start_authorized=False,
                        provider_authenticated=False, settlement_authorized=False, reservation_released=False)
        return self.runtime._mutate('language.completion.retained', payload, action)
