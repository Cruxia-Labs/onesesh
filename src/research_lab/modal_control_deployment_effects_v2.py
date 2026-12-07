"""Closed361 function reuse with stricter identity and transport capture checks.

Shared capability/intent namespaces deliberately refuse adoption or resend of
v1 work. Invalid capture stays uncertain/held; no complete pointer is published.
"""
from pathlib import Path
import math
import time

from . import modal_control_deployment_effects_v1 as prior
from .modal_deployment_transport import DeploymentReceipt, METHODS, MAX_RESPONSE_BYTES
from .contracts import require
from .source_phase import source_map

CAPABILITY,INTENT,RECEIPT=prior.CAPABILITY,prior.INTENT,prior.RECEIPT
original=prior.original
_OLD=prior.ModalControlDeploymentEffects
_METHODS={name:vars(_OLD)[name] for name in ('__init__','sources','_cap','install_capability','_bound','_retain','dispatch','status')}
_V1_SHA='7b7c1ae3a840c145b411fb2a23b93c30f845da9e430ea8279f21cdbfd174f914'
_RAW_REASONS=frozenset(('bounded_response_received','late_client_change','ack_identifier_missing',
    'ack_identifier_invalid','ack_image_mismatch','ack_function_mismatch','worker_graph_app_lookup_mismatch',
    'worker_graph_layout_mismatch','worker_graph_function_ack_mismatch'))
_MISSING_REASONS=frozenset(('rpc_exception','response_type','in_flight'))
_INTERRUPTED=frozenset(('rpc_cancelled','deadline_expired'))
_REASON_METHODS={
    'ack_identifier_missing':frozenset(('EnvironmentGetOrCreate','AppCreate','ImageFromId','MountGetOrCreate',
        'SecretGetOrCreate','FunctionPrecreate','FunctionCreate','FunctionGet')),
    'ack_identifier_invalid':frozenset(('AppGetByDeploymentName',)),
    'ack_image_mismatch':frozenset(('ImageFromId',)),
    'ack_function_mismatch':frozenset(('FunctionPrecreate','FunctionCreate')),
    'worker_graph_app_lookup_mismatch':frozenset(('AppGetByDeploymentName',)),
    'worker_graph_layout_mismatch':frozenset(('AppGetLayout',)),
    'worker_graph_function_ack_mismatch':frozenset(('FunctionPrecreate','FunctionCreate')),
}


def validate_receipt(receipt,index):
    require(type(receipt) is DeploymentReceipt and type(receipt.ordinal) is int and receipt.ordinal==index,
            'Exact integer receipt ordinal required')
    require(type(receipt.method) is str and receipt.method in METHODS,'Known fixed RPC method required')
    require(type(receipt.reason) is str and receipt.reason in _RAW_REASONS|_MISSING_REASONS|_INTERRUPTED|{'response_size'},
            'Known capture reason required')
    require(receipt.state==('response_received' if receipt.reason=='bounded_response_received' else 'unknown'),
            'Receipt state/reason differs')
    require(receipt.reason not in _REASON_METHODS or receipt.method in _REASON_METHODS[receipt.reason],
            'Capture reason is not produced by this RPC method')
    require(type(receipt.elapsed_seconds) in (int,float) and math.isfinite(receipt.elapsed_seconds)
            and receipt.elapsed_seconds>=0,'Finite nonnegative capture elapsed time required')
    raw,size=receipt.response_bytes,receipt.response_size
    if raw is not None:
        require(type(raw) is bytes and len(raw)<=MAX_RESPONSE_BYTES and type(size) is int and size==len(raw),
                'Exact bounded response bytes/size required')
    else:
        require(size is None or type(size) is int and size>MAX_RESPONSE_BYTES,
                'Missing response must be unobserved or explicitly oversized')
    if receipt.reason in _RAW_REASONS:require(raw is not None,'Observed ACK requires captured bytes')
    elif receipt.reason in _MISSING_REASONS:
        require(raw is None and size is None,'Unobserved response cannot claim bytes/size')
        if receipt.reason=='in_flight':require(receipt.elapsed_seconds==0,'In-flight capture uses initial elapsed value')
    elif receipt.reason=='response_size':require(raw is None and type(size) is int and size>MAX_RESPONSE_BYTES,'Oversized ACK metadata required')


class _Capture:
    """Fixed immutable snapshot for captured original retention, no SDK surface."""
    __slots__=('receipts','unknown')
    def __setattr__(self,name,value):raise AttributeError('Immutable captured transport')
    def __init__(self,receipts,unknown):
        object.__setattr__(self,'receipts',receipts);object.__setattr__(self,'unknown',unknown)


class ModalControlDeploymentEffectsV2:
    __slots__=('control','effects','runtime')
    def __init_subclass__(cls,**kw):raise TypeError('Closed control dispatch successor')
    def __setattr__(self,name,value):raise AttributeError('Immutable control dispatch')
    __init__=_METHODS['__init__']
    _cap=_METHODS['_cap']
    install_capability=_METHODS['install_capability']
    dispatch=_METHODS['dispatch']
    status=_METHODS['status']

    def sources(self):
        require(all(vars(_OLD)[name] is function for name,function in _METHODS.items()),'Captured original method changed')
        sources=_METHODS['sources'](self)
        files=source_map(Path(__file__).parent,('modal_control_deployment_effects_v1.py','modal_control_deployment_effects_v2.py'))
        require(files['modal_control_deployment_effects_v1.py']==_V1_SHA,'Frozen original control effects differ')
        return dict(original=sources,successor=files)

    def _bound(self,c,execution_id,release_sha256,state):
        binding,cap,config=_METHODS['_bound'](self,c,execution_id,release_sha256,state)
        run=self.runtime._row(c,'executions',execution_id);attempt=self.runtime._row(c,'attempts',binding['attempt_id'])
        release,_=self.effects._release(c,binding['release_id'],release_sha256)
        require(run['original_reservation_nano_usd']==run['reservation_nano_usd']==attempt['reservation_nano_usd']==release['declaration']['reservation_nano_usd']
                and run['replication_of'] is None and run['investigator_id'] is None,
                'Original unreplicated control ownership and reservation required')
        return binding,cap,config

    def _retain(self,intent,transport,result):
        receipts=transport.receipts;unknown=transport.unknown
        require(type(receipts) is tuple and len(receipts)<=original.MAX_CALLS and type(unknown) is bool,'Bounded genuine capture metadata required')
        for index,receipt in enumerate(receipts):validate_receipt(receipt,index)
        require(unknown==any(r.state=='unknown' and r.reason!='in_flight' for r in receipts),
                'Transport unknown state differs from completed captures')
        return _METHODS['_retain'](self,intent,_Capture(receipts,unknown),result)
