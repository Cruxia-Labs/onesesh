"""Read-only request/observation consistency; never provider truth or acceptance."""
from .contracts import digest, require
from .remote_worker_contracts import _plain
from .language_remote_contracts import fields
from .language_reader_supervisor import _receipt, SOURCE_FILES
from .language_reader_admission import PREFIX, _same_assessment
from .language_reader_completion import COMPLETION, parse_report
from .language_verification import LanguageVerification, _read


def assess_result(result, record):
    result = _plain(result)
    fields(result, {'schema','request_sha256','source_sha256','invocation','process_exit_code',
        'fresh_process','origin','reader_receipt_sha256','reader','output_bytes','elapsed_seconds',
        'consumed','retry_authorized','authorization','coordinator_accepted','provider_qualified','os_sandbox'})
    resolved = record['resolved']; request = resolved['reader_request']
    expected_sources = {key:record['release']['source_sha256'][key] for key in SOURCE_FILES}
    require(result['schema']=='language-reader-supervision/1'
        and result['request_sha256']==digest(request)==resolved['reader_request_sha256']
        and result['source_sha256']==expected_sources and result['invocation']==resolved['invocation_root']
        and type(result['process_exit_code']) is int and result['process_exit_code']==0
        and result['fresh_process'] is True and result['consumed'] is True
        and all(result[k] is False for k in ('retry_authorized','authorization','coordinator_accepted',
                                           'provider_qualified','os_sandbox')), 'Reader supervision differs')
    origin = result['origin']
    fields(origin, {'schema','request_sha256','source_sha256','reader_pid','executable','package_root','installed'})
    require(origin['schema']=='language-reader-origin/1' and origin['installed'] is True
        and origin['request_sha256']==digest(request) and origin['source_sha256']==expected_sources
        and type(origin['reader_pid']) is int and origin['reader_pid']>0
        and all(type(origin[k]) is str and origin[k].startswith('/') for k in ('executable','package_root')),
        'Reader origin assertion differs')
    loaded = _receipt(result['reader'],request,origin['reader_pid'])
    require(digest(loaded)==result['reader_receipt_sha256'], 'Reader receipt digest differs')
    return dict(schema='language-reader-consistency/1',result_sha256=digest(result),
        reference_id=loaded['reference_id'],tensor_sha256=loaded['tensor_sha256'],
        producer_context=loaded['context'],completed_updates=loaded['completed_updates'],
        internally_consistent=True,provider_verified=False,bytes_independently_verified=False,
        model_load_independently_verified=False,accepted=False,settlement_authorized=False)


class LanguageReaderAssessment:
    def __init__(self,runtime): self.runtime=runtime

    def assess(self,binding_id):
        with self.runtime._read() as connection:
            observed=self.runtime._meta(connection,PREFIX+binding_id)
        require(observed is not None and observed['grant'] is not None,'Consumed reader grant required')
        producer=LanguageVerification(self.runtime).assess(observed['enrollment']['producer_binding_id'])
        require(_same_assessment(producer,observed['assessment']),'Producer evidence changed')
        with self.runtime._read() as connection:
            require(self.runtime._head(connection)==producer['coordinator_head']
                and self.runtime._meta(connection,PREFIX+binding_id)==observed,'Assessment observation became stale')
            custody=self.runtime._meta(connection,COMPLETION+binding_id)
            require(custody is not None and len(custody['reports'])==1,
                    'One original reader report required; conflicts need reconciliation')
            sha=custody['reports'][0]['sha256']
            with self.runtime.artifacts.capture_reads(max_bytes=1024**2,max_artifacts=1):
                report=parse_report(_read(self.runtime,connection,sha,'private_continuation'))
            require(report['status']=='completed' and all(report[k]==observed['grant'][k] for k in
                ('binding_id','request_sha256','delivery_sha256','remote_job_id','remote_invocation_id')),
                'Original completed reader report required')
            result=assess_result(report['result'],observed)
            return dict(**result,report_sha256=sha,reader_binding_id=binding_id,
                        coordinator_head=self.runtime._head(connection))
