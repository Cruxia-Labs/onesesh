"""Explicit sequential control owner; no credentials discovery or adoption.

Durable scheduling consumption is separate from effect consumption and claim.
Actual ticket completion owns the client lease. Unknown scheduling never retries.
Cross-process fencing, financial closure and startup adoption remain external.
"""
import asyncio
from pathlib import Path
import threading

from . import modal_coordinator_lifecycle_v2 as life
from .contracts import canonical_json, digest, require, require_digest
from .modal_deployment_effects import _identifier
from .modal_control_deployment_effects_v2 import ModalControlDeploymentEffectsV2
from .modal_deployment_transport import ModalDeploymentTransport
from .source_phase import source_map, NOFOLLOW

RELEASE='modal.control.owner.release.v1:'
CONSUMED='modal.control.owner.consumed.v1:'


def source_fingerprints(adapter):
    require(type(adapter) is ModalControlDeploymentEffectsV2,'Exact V2 control effects required')
    names=set(life.PINS)|{'modal_control_owner_v1.py','modal_coordinator_lifecycle_v2.py',
        'contracts.py','remote_acceptance.py','modal_send_journal.py','remote_worker_io.py'}
    life._sources()
    return dict(effects=adapter.sources(),owner=source_map(Path(__file__).parent,tuple(sorted(names)),policy=NOFOLLOW))


def install_release(adapter,release_id,*,source_sha256,expected_head,command_id):
    _identifier(release_id);require_digest(expected_head);_identifier(command_id)
    # Freeze caller input; neither retained JSON nor comparison aliases a dict.
    import json
    sources=json.loads(canonical_json(source_sha256))
    body=dict(schema='modal-control-owner/1',source_sha256=sources,
              inventory_sha256=adapter.effects.inventory_sha256)
    def action(c):
        require(sources==source_fingerprints(adapter),'Reviewed owner sources differ')
        require(adapter.runtime._meta(c,RELEASE+release_id) is None,'Owner release already installed')
        c.execute('INSERT INTO meta VALUES(?,?)',(RELEASE+release_id,canonical_json(body).decode()))
        return dict(release_id=release_id,release_sha256=digest(body),dispatch_authorized=False)
    return adapter.runtime._mutate('modal.control.owner.installed.v1',dict(release_id=release_id,body=body),action,
                                  expected_head=expected_head,command_id=command_id)


class ModalControlOwner:
    def __init_subclass__(cls,**kw):raise TypeError('Closed control owner')
    def __init__(self,adapter,*,credentials,release_id,release_sha256,wait_timeout_seconds=360,
                 cleanup_seconds=10,user_drain_timeout_seconds=30):
        require(type(adapter) is ModalControlDeploymentEffectsV2,'Exact V2 control effects required')
        _identifier(release_id);require_digest(release_sha256)
        self._wait=life.base._seconds(wait_timeout_seconds,360)
        self._adapter,self.runtime=adapter,adapter.runtime
        self._release_id,self._release_sha256=release_id,release_sha256
        self._owner=life.ModalCoordinatorLifecycleV2(self.runtime,credentials=credentials,
            cleanup_seconds=cleanup_seconds,user_drain_timeout_seconds=user_drain_timeout_seconds)
        self.ticket=None;self._sequential=threading.Lock();self._execution_id=None

    def _release(self,c):
        body=self.runtime._meta(c,RELEASE+self._release_id)
        require(body is not None and digest(body)==self._release_sha256 and canonical_json(body)==canonical_json(dict(
            schema='modal-control-owner/1',source_sha256=source_fingerprints(self._adapter),
            inventory_sha256=self._adapter.effects.inventory_sha256)),'Owner source release changed or absent')

    def open(self):
        with self.runtime._read() as c:self._release(c)
        self._owner.open();return self

    def status(self,execution_id):
        _identifier(execution_id)
        with self.runtime._read() as c:
            consumed=self.runtime._meta(c,CONSUMED+execution_id)
            run=self.runtime._row(c,'executions',execution_id)
            return dict(execution_id=execution_id,status=run['status'],scheduling_consumed=consumed is not None,
                        retry_authorized=False,dispatch_authorized=False,read_only=True,head=self.runtime._head(c))

    def dispatch_once(self,execution_id,*,release_sha256,expected_head):
        _identifier(execution_id);require_digest(release_sha256);require_digest(expected_head)
        life.base._synchronous_caller()
        require(self._sequential.acquire(blocking=False),'Sequential control owner occupied')
        try:return self._dispatch_once(execution_id,release_sha256,expected_head)
        finally:self._sequential.release()

    def _dispatch_once(self,execution_id,release_sha256,expected_head):
        # No client admission for replay, including reconstruction with unopened
        # owner. This check is repeated atomically below, not used as authority.
        with self.runtime._read() as c:
            require(self.runtime._meta(c,CONSUMED+execution_id) is None,'Scheduling consumed; no retry')
            require(self._execution_id is None,'One execution per SDK lifetime')
            self._release(c)
            self._adapter._bound(c,execution_id,release_sha256,'queued')
        lease=self._owner.client_user();lease.__enter__();registered=False;attempted=False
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
                self._owner.request_stop()
                try:operation.ticket._cancel_once()
                except BaseException:pass
                if not isinstance(error,Exception):error.loop_ticket=operation.ticket;raise
                raise life.ModalClientUseError('control_schedule_or_wait_unknown',self._owner,operation.ticket) from None
            if outcome.error is not None:raise outcome.error
            return outcome.value
        except BaseException:
            if attempted:self._owner.request_stop()
            raise
        finally:
            if not registered:lease.__exit__(None,None,None)

    def close(self):return self._owner.close()
