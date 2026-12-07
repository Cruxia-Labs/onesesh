"""Prospective trusted reader admission, no provider dispatch or acceptance.

Private delivery follows committed one-use consumption. Producer consistency is
recomputed before each transaction and its coordinator head checked inside it.
No remote IO runs under the writer lock. Host/provider authentication and mount
qualification remain external prerequisites; this is not a public endpoint.
"""
import hashlib
import hmac
import json
from pathlib import Path
import re

from .contracts import canonical_json, digest, require, require_digest
from .language_admission import PREFIX as WRITER, SHARED_ATTEMPT, sources as writer_sources
from .language_claim_guard import current_claim
from .language_verification import LanguageVerification, _read
from .language_reader_command import validate_reader_command

PREFIX = 'language.reader.admission.v1:'


def sources():
    root = Path(__file__).parent
    return {**writer_sources(), **{name: hashlib.sha256((root/name).read_bytes()).hexdigest() for name in
        ('language_reader_admission.py','language_reader_command.py','language_verification.py',
         'language_result_assessment.py','language_completion.py','language_reader_request.py',
         'large_model_reference.py','language_checkpoint_reader.py')}}


def _same_assessment(a, b):
    return {k:v for k,v in a.items() if k!='coordinator_head'} == {k:v for k,v in b.items() if k!='coordinator_head'}


class LanguageReaderAdmission:
    def __init__(self, runtime): self.runtime = runtime

    def _producer(self, enrollment, assessment):
        fresh = LanguageVerification(self.runtime).assess(enrollment['producer_binding_id'])
        require(_same_assessment(fresh, assessment), 'Producer evidence changed')
        return fresh

    def bind_reader(self, request, *, release, command, enrollment, assessment, token_sha256,
                    expires_at, expected_sources, expected_head, command_id):
        require_digest(token_sha256)
        require(expected_sources == sources(), 'Reader admission source changed')
        record = json.loads(canonical_json(dict(request=request, release=release, command=command,
            enrollment=enrollment, assessment=assessment, token_sha256=token_sha256,
            expires_at=expires_at, source_sha256=expected_sources, grant=None)))
        fresh = self._producer(record['enrollment'], record['assessment'])
        binding_id = 'lrdr_'+digest(record['request'])
        def action(connection):
            require(self.runtime._head(connection) == fresh['coordinator_head'], 'Producer observation became stale')
            require(connection.execute('SELECT 1 FROM events WHERE hash=?',
                (record['assessment']['coordinator_head'],)).fetchone() is not None, 'Original assessment head missing')
            current_claim(self.runtime, connection, request=record['request'], release=record['release'],
                          command=record['command'], expires_at=record['expires_at'])
            spec = json.loads(connection.execute('SELECT body FROM specifications WHERE id=?',
                (record['request']['binding']['spec_id'],)).fetchone()[0])
            require(all(spec.get('language_'+key+'_sha256') == digest(record[key])
                        for key in ('command','enrollment','release')), 'Reader specification differs')
            producer = self.runtime._meta(connection, WRITER+record['enrollment']['producer_binding_id'])
            with self.runtime.artifacts.capture_reads(max_bytes=1024**2,max_artifacts=1):
                raw = _read(self.runtime,connection,record['enrollment']['producer_report_sha256'],
                            'private_continuation')
            record['resolved'] = validate_reader_command(record['command'], enrollment=record['enrollment'],
                binding=record['request']['binding'], assessment=record['assessment'], producer_report_bytes=raw,
                producer_command=producer['command'], release=record['release'], request=record['request'])
            slot = SHARED_ATTEMPT+record['request']['binding']['attempt_id']
            require(self.runtime._meta(connection, slot) is None
                    and self.runtime._meta(connection, PREFIX+'token:'+token_sha256) is None,
                    'Reader attempt or token already bound')
            for key, value in ((PREFIX+binding_id,record), (slot,binding_id),
                               (PREFIX+'token:'+token_sha256,binding_id)):
                connection.execute('INSERT INTO meta VALUES(?,?)', (key,canonical_json(value).decode()))
            return dict(binding_id=binding_id, start_authorized=False, accepted=False)
        return self.runtime._mutate('language.reader.bound', dict(binding_id=binding_id, request_sha256=digest(request)),
                                    action, expected_head=expected_head, command_id=command_id)

    def admit_start(self, binding_id, *, token, remote_job_id, remote_invocation_id):
        require(type(binding_id) is str and re.fullmatch(r'lrdr_[a-f0-9]{64}',binding_id), 'Reader binding required')
        require_digest(token)
        for value in (remote_job_id,remote_invocation_id):
            require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_.:/-]{1,200}',value), 'Invalid remote identity')
        with self.runtime._read() as connection:
            observed = self.runtime._meta(connection, PREFIX+binding_id)
        require(observed is not None and observed['grant'] is None and hmac.compare_digest(
            observed['token_sha256'], hashlib.sha256(token.encode()).hexdigest()), 'Missing or consumed reader capability')
        fresh = self._producer(observed['enrollment'], observed['assessment'])
        delivery = {}
        payload = dict(binding_id=binding_id,remote_job_id=remote_job_id,remote_invocation_id=remote_invocation_id)
        def action(connection):
            record = self.runtime._meta(connection, PREFIX+binding_id)
            require(self.runtime._head(connection) == fresh['coordinator_head'] and record == observed,
                    'Reader observation became stale')
            require(record['source_sha256'] == sources() and self.runtime._meta(connection,
                SHARED_ATTEMPT+record['request']['binding']['attempt_id']) == binding_id, 'Reader ownership/source changed')
            current_claim(self.runtime, connection, request=record['request'],release=record['release'],
                          command=record['command'],expires_at=record['expires_at'])
            delivery.update(schema='language-reader-delivery/1',request=record['request'],release=record['release'],
                            command=record['command'],enrollment=record['enrollment'],resolved=record['resolved'])
            require(len(canonical_json(delivery)) <= 4*1024**2, 'Reader delivery exceeds bound')
            record['grant'] = dict(**payload,request_sha256=record['request']['request_sha256'],
                                  delivery_sha256=digest(delivery))
            connection.execute('UPDATE meta SET value=? WHERE key=?', (canonical_json(record).decode(),PREFIX+binding_id))
            return dict(**record['grant'],start_authorized=True,accepted=False,reservation_released=False,
                        provider_attested=False,retry_authorized=False)
        grant = self.runtime._mutate('language.reader.start_granted',payload,action)
        return {**grant,'delivery':delivery}
