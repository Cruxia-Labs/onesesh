"""Read-only join of a report-returning worker's output and private report custody.

The qualified worker entry must return the exact report bytes it published.
This interface does not authenticate the injected RPC client or prove that the
dispatch payload invokes that entry. It is private operator evidence, never
provider truth, scientific model acceptance, permission to retry or settlement.
"""
from dataclasses import dataclass
import hashlib

from .contracts import require
from .language_send_readback import (LanguageReadback, inspect_acknowledgement)
from .modal_rpc import OutputReceipt, MAX_RESPONSE_BYTES, _sdk, _id
from .modal_wire import decode_return_bytes
from .language_admission import PREFIX as WRITER
from .language_reader_admission import PREFIX as READER
from .language_completion import COMPLETION as WRITER_REPORT, parse_report as parse_writer
from .language_reader_completion import COMPLETION as READER_REPORT, parse_report as parse_reader
from .remote_worker_io import _read_bytes


@dataclass(frozen=True)
class LanguageReturnJoin:
    binding_id: str
    coordinator_head: str
    report_sha256: str
    report_status: str
    task_id: str
    provider_authenticated: bool = False
    model_accepted: bool = False
    settlement_authorized: bool = False


def inspect_report_return(runtime, readback, *, expected_deployment_sha256):
    require(type(readback) is LanguageReadback, 'Original language readback required')
    ack=readback.acknowledgement
    require(inspect_acknowledgement(runtime,ack.binding_id,
        expected_deployment_sha256=expected_deployment_sha256)==ack,
        'Readback ownership is no longer current')
    receipt=readback.transport_receipt
    require(type(receipt) is OutputReceipt and receipt.state=='completed'
        and receipt.call_id==ack.call_id and receipt.input_id==ack.input_id,
        'Bound completed transport receipt required')
    raw=receipt.raw_response
    require(type(raw) is bytes and 0<len(raw)<=MAX_RESPONSE_BYTES
        and receipt.raw_response_size==len(raw), 'Exact bounded provider bytes required')
    api=_sdk()
    try: response=api.FunctionGetOutputsResponse.FromString(raw)
    except Exception: raise ValueError('Malformed provider response') from None
    require(response.SerializeToString()==raw and len(response.outputs)==1
        and response.num_unfinished_inputs==0 and list(response.idxs) in ([],[0]),
        'Single terminal response required')
    item=response.outputs[0]
    _id(item.task_id,'ta')
    require(item.idx==0 and item.input_id==ack.input_id and item.HasField('result')
        and item.retry_count==0 and item.task_id==receipt.task_id,
        'Original zero-retry output identity required')
    result=item.result
    require(result.status==receipt.provider_status==api.GenericResult.GENERIC_STATUS_SUCCESS
        and item.data_format==receipt.data_format==api.DATA_FORMAT_CBOR
        and result.WhichOneof('data_oneof')=='data'
        and not any((result.exception,result.traceback,result.serialized_tb,
            result.tb_line_cache,result.propagation_reason,result.exitcode)),
        'Qualified success payload required')
    payload=decode_return_bytes(result.data)
    require(payload==receipt.payload, 'Typed payload differs from retained provider bytes')
    if ack.binding_id.startswith('ladm_'):
        prefix,custody_prefix,parser=WRITER,WRITER_REPORT,parse_writer
        keys=('binding_id','request_sha256','remote_job_id','remote_invocation_id')
    else:
        prefix,custody_prefix,parser=READER,READER_REPORT,parse_reader
        keys=('binding_id','request_sha256','delivery_sha256','remote_job_id','remote_invocation_id')
    report=parser(payload)
    sha=hashlib.sha256(payload).hexdigest()
    with runtime._read() as connection:
        require(runtime._head(connection)==ack.coordinator_head,'Return join became stale')
        bound=runtime._meta(connection,prefix+ack.binding_id)
        custody=runtime._meta(connection,custody_prefix+ack.binding_id)
        require(bound is not None and bound['grant'] is not None
            and custody is not None and len(custody['reports'])==1,
            'One original consumed report required')
        require(all(report[k]==bound['grant'][k] for k in keys)
            and len(payload)<=bound['request']['resources']['receipt_bytes'],
            'Returned report differs from admitted grant')
        retained=custody['reports'][0]
        require(retained['sha256']==sha and retained['size_bytes']==len(payload)
            and retained['reported_status']==report['status'], 'Returned report differs from custody')
        row=connection.execute('SELECT * FROM artifacts WHERE sha256=?',(sha,)).fetchone()
        require(row is not None and row['purpose']==row['visibility']=='private_continuation'
            and row['media_type']=='application/json' and row['size_bytes']==len(payload),
            'Original private report role required')
        require(_read_bytes(runtime.artifacts,sha,len(payload))==payload,
            'Returned report bytes differ from custody')
    # A successful provider process can return an uncertain application report.
    return LanguageReturnJoin(ack.binding_id,ack.coordinator_head,sha,report['status'],item.task_id)
