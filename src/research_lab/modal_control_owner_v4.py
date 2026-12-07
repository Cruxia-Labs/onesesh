"""Explicit sequential control owner; no credentials discovery or adoption.

Durable scheduling consumption is separate from effect consumption and claim.
Actual ticket completion owns the client lease. Unknown scheduling never retries.
Cross-process fencing, financial closure and startup adoption remain external.
"""
import asyncio
from pathlib import Path
import threading

from . import modal_coordinator_lifecycle_v2 as life
from . import modal_control_owner_v1 as prior
from . import modal_control_owner_v2 as corrected
from .contracts import canonical_json, digest, require, require_digest
from .modal_deployment_effects import _identifier
from .modal_control_deployment_effects_v4 import ModalControlDeploymentEffectsV4
from .modal_deployment_transport import ModalDeploymentTransport
from .source_phase import source_map, NOFOLLOW

RELEASE='modal.control.owner.release.v4:'
CONSUMED='modal.control.owner.consumed.v1:'
_OLD_SHA='5df9d60e1c1eb0daa27bf682a42fabf4d015364fa7c355aa773c193c2a6469ed'
_METHODS={name:vars(prior.ModalControlOwner)[name] for name in ('open','status','dispatch_once','close')}


def source_fingerprints(adapter):
    require(type(adapter) is ModalControlDeploymentEffectsV4,'Exact V4 control effects required')
    names=set(life.PINS)|{'modal_control_owner_v1.py','modal_control_owner_v2.py','modal_control_owner_v4.py','modal_coordinator_lifecycle_v2.py',
        'contracts.py','remote_acceptance.py','modal_send_journal.py','remote_worker_io.py'}
    life._sources()
    files=source_map(Path(__file__).parent,tuple(sorted(names)),policy=NOFOLLOW)
    require(files['modal_control_owner_v1.py']==_OLD_SHA and files['modal_control_owner_v2.py']=='fafbc05c701d9440d0096c68c658146999b08d8f14fa1db8aaf28120a05e5be7' and corrected._prefer is _PREFER and all(vars(prior.ModalControlOwner)[name] is function
            and vars(ModalControlOwnerV4)[name] is function for name,function in _METHODS.items()),'Frozen owner methods changed')
    return dict(effects=adapter.sources(),owner=files)


def install_release(adapter,release_id,*,source_sha256,expected_head,command_id):
    _identifier(release_id);require_digest(expected_head);_identifier(command_id)
    # Freeze caller input; neither retained JSON nor comparison aliases a dict.
    import json
    sources=json.loads(canonical_json(source_sha256))
    body=dict(schema='modal-control-owner/4',source_sha256=sources,
              inventory_sha256=adapter.effects.inventory_sha256)
    def action(c):
        require(sources==source_fingerprints(adapter),'Reviewed owner sources differ')
        require(adapter.runtime._meta(c,RELEASE+release_id) is None,'Owner release already installed')
        c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE+release_id,canonical_json(body).decode()))
        return dict(release_id=release_id,release_sha256=digest(body),dispatch_authorized=False)
    return adapter.runtime._mutate('modal.control.owner.installed.v4',dict(release_id=release_id,body=body),action,
                                  expected_head=expected_head,command_id=command_id)


_PREFER=corrected._prefer
_prefer=_PREFER


class ModalControlOwnerV4:
    def __init_subclass__(cls,**kw):raise TypeError('Closed control owner')
    def __init__(self,adapter,*,credentials,release_id,release_sha256,wait_timeout_seconds=360,
                 cleanup_seconds=10,user_drain_timeout_seconds=30):
        require(type(adapter) is ModalControlDeploymentEffectsV4,'Exact V4 control effects required')
        _identifier(release_id);require_digest(release_sha256)
        self._wait=life.base._seconds(wait_timeout_seconds,360)
        self._adapter,self.runtime=adapter,adapter.runtime
        self._release_id,self._release_sha256=release_id,release_sha256
        self._owner=life.ModalCoordinatorLifecycleV2(self.runtime,credentials=credentials,
            cleanup_seconds=cleanup_seconds,user_drain_timeout_seconds=user_drain_timeout_seconds)
        self.ticket=None;self._sequential=threading.Lock();self._execution_id=None
    open=_METHODS['open']
    status=_METHODS['status']
    dispatch_once=_METHODS['dispatch_once']
    close=_METHODS['close']

    def _release(self,c):
        body=self.runtime._meta(c,RELEASE+self._release_id)
        require(body is not None and digest(body)==self._release_sha256 and canonical_json(body)==canonical_json(dict(
            schema='modal-control-owner/4',source_sha256=source_fingerprints(self._adapter),
            inventory_sha256=self._adapter.effects.inventory_sha256)),'Owner source release changed or absent')

    def _dispatch_once(self,execution_id,release_sha256,expected_head):
        # No client admission for replay, including reconstruction with unopened
        # owner. This check is repeated atomically below, not used as authority.
        with self.runtime._read() as c:
            require(self.runtime._meta(c,CONSUMED+execution_id) is None,'Scheduling consumed; no retry')
            require(self._execution_id is None,'One execution per SDK lifetime')
            self._release(c)
            self._adapter._bound(c,execution_id,release_sha256,'queued')
        lease=self._owner.client_user();lease.__enter__();registered=False;attempted=False;failure=None;value=None
        self._execution_id=execution_id
        try:
            def consume(c):
                self._release(c)
                require(self.runtime._meta(c,CONSUMED+execution_id) is None,'Scheduling consumed; no retry')
                binding,cap,_=self._adapter._bound(c,execution_id,release_sha256,'queued')
                record=dict(execution_id=execution_id,control_binding=binding,dispatch_capability_sha256=digest(cap),
                    release_sha256=release_sha256,owner_release_id=self._release_id,owner_release_sha256=self._release_sha256)
                c.execute('INSERT INTO meta VALUES(?,?)',(CONSUMED+execution_id,canonical_json(record).decode()))
                return record
            attempted=True
            retained=self.runtime._mutate('modal.control.owner.consumed.v1',dict(execution_id=execution_id,release_sha256=release_sha256),
                consume,expected_head=expected_head)
            with self._owner._users:
                rpc,loop=self._owner._context()
                operation=life._Operation(life.bridge.LifecycleTicket(loop));key=object()
                self._owner._operations[key]=operation;self.ticket=operation.ticket;registered=True
            async def use():
                with self.runtime._read() as c:
                    self._release(c)
                    current=self.runtime._meta(c,CONSUMED+execution_id)
                    require(canonical_json(current)==canonical_json({k:v for k,v in retained.items() if k!='head'}),'Scheduling intent changed')
                    binding,cap,_=self._adapter._bound(c,execution_id,release_sha256,'queued')
                    require(binding==current['control_binding'] and digest(cap)==current['dispatch_capability_sha256'],'Queued control binding changed')
                    head=self.runtime._head(c)
                return await self._adapter.dispatch(execution_id,release_sha256=release_sha256,
                    transport=ModalDeploymentTransport(rpc._client,timeout_seconds=60),expected_head=head)
            def completed(_):
                # Failure to release a lease conservatively leaves the operation
                # registered; close cannot claim actual drain in that case.
                lease.__exit__(None,None,None)
                with self._owner._users:
                    self._owner._operations.pop(key,None);self._owner._users.notify_all()
            try:
                operation.ticket._completion.add_done_callback(completed)
                operation.driver=operation.ticket._drive(use)
                operation.scheduled=asyncio.run_coroutine_threadsafe(operation.driver,loop)
                outcome=operation.ticket._completion.result(self._wait)
            except BaseException as error:
                for cleanup in (self._owner.request_stop,operation.ticket._cancel_once):
                    try:cleanup()
                    except BaseException as secondary:error=_prefer(error,secondary)
                if not isinstance(error,Exception):
                    try:error.loop_ticket=operation.ticket
                    except BaseException as secondary:error=_prefer(error,secondary)
                    raise error
                raise life.ModalClientUseError('control_schedule_or_wait_unknown',self._owner,operation.ticket) from None
            if outcome.error is not None:raise outcome.error
            value=outcome.value
        except BaseException as error:
            failure=error
            if attempted:
                try:self._owner.request_stop()
                except BaseException as secondary:failure=_prefer(failure,secondary)
        finally:
            if not registered:
                try:lease.__exit__(None,None,None)
                except BaseException as secondary:failure=_prefer(failure,secondary)
        if failure is not None:raise failure
        return value

