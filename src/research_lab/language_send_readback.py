"""Inert private wire/ACK join, not an authenticated provider observation.

inspect_acknowledgement reads retained custody without network effects.
read_once performs one injected authenticated-client RPC outside the DB lock.
Neither function retries, adopts a model or settles a reservation.
The trusted dispatcher still must bind the payload to its language worker entry
point. Protobuf consistency is not provider authentication.
"""
from dataclasses import dataclass, field
import hashlib

from .contracts import digest, require, require_digest
from .language_admission import PREFIX as WRITER
from .language_reader_admission import PREFIX as READER
from .language_send_journal import SEND, RECEIPT
from .modal_rpc import _sdk, _prepared, _id, MAX_REQUEST_BYTES, MAX_ACK_BYTES, ModalRpc, OutputReceipt
from .remote_worker_io import _read_bytes

_RPC_READ = ModalRpc.read_once


@dataclass(frozen=True)
class LanguageAcknowledgement:
    binding_id: str
    coordinator_head: str
    intent_sha256: str
    receipt_sha256: str
    call_id: str
    input_id: str
    wire_sha256: str
    response_sha256: str
    raw_response: bytes = field(repr=False)


@dataclass(frozen=True)
class LanguageReadback:
    acknowledgement: LanguageAcknowledgement
    transport_receipt: OutputReceipt = field(repr=False)
    effect_accepted: bool = False
    reservation_released: bool = False


class LanguageReadbackChanged(ValueError):
    """Keep a private observation for reconciliation, never claim current ownership."""
    def __init__(self, receipt):
        super().__init__('Language custody changed during readback; reconcile without resend')
        self.transport_receipt = receipt


def _private(runtime, connection, sha, maximum):
    require_digest(sha)
    row=connection.execute('SELECT * FROM artifacts WHERE sha256=?',(sha,)).fetchone()
    require(row is not None and row['purpose']==row['visibility']=='private_continuation'
        and row['media_type']=='application/octet-stream' and 0 < row['size_bytes'] <= maximum,
        'Bounded private wire custody required')
    return _read_bytes(runtime.artifacts,sha,row['size_bytes'])


def inspect_acknowledgement(runtime,binding_id,*,expected_deployment_sha256):
    require_digest(expected_deployment_sha256)
    require(type(binding_id) is str,'Original language binding required')
    if binding_id.startswith('ladm_'): prefix=WRITER
    elif binding_id.startswith('lrdr_'): prefix=READER
    else: raise ValueError('Original language binding required')
    api=_sdk()
    with runtime._read() as connection:
        bound=runtime._meta(connection,prefix+binding_id)
        intent=runtime._meta(connection,SEND+binding_id)
        receipt=runtime._meta(connection,RECEIPT+binding_id)
        require(bound is not None and intent is not None and receipt is not None,
            'Original language send and acknowledgement required')
        require(intent['binding_id']==receipt['binding_id']==binding_id
            and receipt['intent_sha256']==digest(intent)
            and receipt['state']=='accepted'
            and intent['request_sha256']==bound['request']['request_sha256']
            and intent['execution_id']==bound['request']['binding']['execution_id']
            and intent['attempt_id']==bound['request']['binding']['attempt_id']
            and intent['release_sha256']==digest(bound['release'])
            and digest(intent['deployment'])==expected_deployment_sha256,
            'Acknowledgement ownership differs')
        # The worker may consume admission after dispatch, but may not rewrite
        # its original inputs. Reconstruct the exact pre-grant binding.
        require(digest(dict(bound,grant=None))==intent['binding_sha256'],
            'Original language binding changed')
        wire=_private(runtime,connection,intent['wire_artifact_sha256'],MAX_REQUEST_BYTES)
        require(hashlib.sha256(wire).hexdigest()==intent['wire_sha256']==receipt['request_sha256'],
            'Original dispatch wire differs')
        prepared=_prepared(api,wire)
        require(prepared.function_id==intent['deployment']['function_id'],
            'Wire targets a different function')
        raw=_private(runtime,connection,receipt['response_artifact_sha256'],MAX_ACK_BYTES)
        require(receipt['observed_response_size']==len(raw),'Acknowledgement size changed')
        try: ack=api.FunctionMapResponse.FromString(raw)
        except Exception: raise ValueError('Malformed acknowledgement protobuf') from None
        require(ack.SerializeToString()==raw and len(ack.pipelined_inputs)==1,
            'Single original acknowledged input required')
        item=ack.pipelined_inputs[0]
        _id(ack.function_call_id,'fc'); _id(item.input_id,'in')
        require(item.idx==0 and ack.retry_policy.retries==0 and not ack.sync_client_retries_enabled,
            'Acknowledged retry policy is not qualified')
        require(ack.function_call_id==receipt['call_id'] and item.input_id==receipt['input_id'],
            'Typed receipt differs from original acknowledgement')
        if bound['grant'] is not None:
            require(bound['grant']['remote_job_id']==ack.function_call_id
                and bound['grant']['remote_invocation_id']==item.input_id,
                'Worker grant differs from acknowledged provider identities')
        return LanguageAcknowledgement(binding_id,runtime._head(connection),digest(intent),digest(receipt),
            ack.function_call_id,item.input_id,intent['wire_sha256'],receipt['response_artifact_sha256'],raw)


async def read_once(runtime,binding_id,*,expected_deployment_sha256,rpc,timeout_seconds):
    """One bounded RPC using stored IDs; caller supplies the authenticated client.

    No credential discovery, retry, provider output clearing or settlement.
    Cancellation propagates with ModalRpc's private unknown-outcome receipt.
    An unchanged join is not acceptance of the worker's scientific return value.
    """
    def qualified():
        require(type(rpc) is ModalRpc and ModalRpc.read_once is _RPC_READ
            and 'read_once' not in vars(rpc),'Exact qualified transport required')
    qualified()
    before=inspect_acknowledgement(runtime,binding_id,
        expected_deployment_sha256=expected_deployment_sha256)
    # inspect_acknowledgement's read context is closed before this await.
    observed=await rpc.read_once(before.call_id,before.input_id,timeout_seconds)
    try:
        qualified()
        require(type(observed) is OutputReceipt and observed.call_id==before.call_id
            and observed.input_id==before.input_id,'Foreign readback receipt')
        after=inspect_acknowledgement(runtime,binding_id,
            expected_deployment_sha256=expected_deployment_sha256)
        require(before==after,'Language readback became stale')
    except Exception:
        raise LanguageReadbackChanged(observed) from None
    return LanguageReadback(before,observed)
