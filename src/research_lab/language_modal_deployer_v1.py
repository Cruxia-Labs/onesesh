"""One language deployment phase on the existing authenticated v3-owned loop.

Never calls tiny's exact-type facade with another object. Actual completion owns
the client lease; caller timeout, receipt loss and cancellation do not close it.
"""
import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
import threading

from .contracts import ContractError, require
from . import modal_coordinator_lifecycle_v3 as owned
from .modal_owned_loop import LifecycleTicket
from .modal_rpc import ModalRpc
from .language_modal_deployment_v1 import check_sources, deploy_language_worker
from .language_modal_deployment_transport_v1 import LanguageDeploymentTransport
from .language_modal_deployment_effects_v1 import LanguageDeploymentJournalV1


class LanguageDeploymentUnavailable(ContractError):
    def __init__(self,reason,*,ticket=None):
        super().__init__('Language deployment unavailable: '+reason); self.ticket=ticket


class OwnedLanguageDeployerV1:
    def __init__(self,owner,journal,*,rpc_timeout_seconds,wait_timeout_seconds):
        owned._sources()
        require(type(self) is OwnedLanguageDeployerV1 and type(owner) is owned.ModalCoordinatorLifecycleV3
            and type(owner._owner) is owned.v2.ModalCoordinatorLifecycleV2
            and type(journal) is LanguageDeploymentJournalV1 and journal.runtime is owner._runtime,
            'Exact same-client/runtime language deployment required')
        check_sources(journal.expected_sources)
        self._owner,self._journal=owner,journal
        self._rpc_timeout=owned.v2.base._seconds(rpc_timeout_seconds,60)
        self._wait_timeout=owned.v2.base._seconds(wait_timeout_seconds,360)
        require(self._rpc_timeout<=self._wait_timeout,'Wait must cover one bounded RPC')
        self._lock,self._operations,self._ticket=threading.Lock(),{},None

    @property
    def ticket(self): return self._ticket

    def _failure(self,primary,ticket):
        chosen=primary
        for cleanup in (self._owner.request_stop,ticket._cancel_once):
            try: cleanup()
            except BaseException as error:
                if isinstance(chosen,Exception) and not isinstance(error,Exception): chosen=error
        chosen.loop_ticket=ticket
        return chosen

    async def _deploy(self,rpc,execution_id,phase,expected_head):
        owned._sources(); self._journal._closed()
        require(type(rpc) is ModalRpc,'Exact owned RPC client required')
        transport=LanguageDeploymentTransport(rpc._client,expected_sources=self._journal.expected_sources,
            timeout_seconds=self._rpc_timeout)
        intent,config=self._journal._consume(execution_id,phase,expected_head=expected_head)
        result=primary=pointer=None
        try:
            result=await deploy_language_worker(config,transport=transport)
        except BaseException as error: primary=error
        try: pointer=self._journal._retain_owned(intent,transport,result)
        except BaseException as cleanup:
            if primary is None or isinstance(primary,Exception) and not isinstance(cleanup,Exception): primary=cleanup
        status=dict(execution_id=execution_id,phase=phase,consumed=True,receipt_retained=pointer is not None,
            manifest_sha256=pointer['manifest_sha256'] if pointer else None,pending_verification=True,
            dispatch_authorized=False,retry_authorized=False,reservation_released=False,scientific_result_accepted=False)
        if primary is not None:
            primary.deployment_status=status; primary.private_receipts=transport.receipts
            if not isinstance(primary,Exception): raise primary
            error=LanguageDeploymentUnavailable('consumed_unknown')
            error.deployment_status=status; error.private_receipts=transport.receipts
            raise error from None
        return status

    def deploy_once(self,execution_id,phase,*,expected_head):
        """No automatic prepare/install/retry; durable consumption before any RPC."""
        owned._sources(); owned.v2.base._synchronous_caller(); self._journal._closed()
        require(type(execution_id) is str and phase in ('A','B'),'Explicit prepared execution/phase required')
        lease=self._owner.client_user(); lease.__enter__(); registered=False; primary=None
        try:
            rpc,loop=self._owner._owner._context()
            with self._lock:
                require(len(self._operations)<8,'Bounded owned deployment operations required')
                ticket,key=LifecycleTicket(loop),object()
                self._operations[key]=dict(ticket=ticket,lease=lease,completed=None,driver=None,scheduled=None)
                self._ticket=ticket; registered=True
            def completed(_future):
                lease.__exit__(None,None,None)
                with self._lock: self._operations.pop(key,None)
            self._operations[key]['completed']=completed
            async def use(): return await self._deploy(rpc,execution_id,phase,expected_head)
            try:
                ticket._completion.add_done_callback(completed)
                driver=ticket._drive(use); self._operations[key]['driver']=driver
                scheduled=asyncio.run_coroutine_threadsafe(driver,loop)
                with self._lock:
                    if key in self._operations: self._operations[key]['scheduled']=scheduled
                outcome=ticket._completion.result(timeout=self._wait_timeout)
            except BaseException as error:
                chosen=LanguageDeploymentUnavailable('wait_unknown',ticket=ticket) if isinstance(error,FutureTimeout) else error
                raise self._failure(chosen,ticket)
            if outcome.error is not None:
                if not isinstance(outcome.error,Exception): raise self._failure(outcome.error,ticket)
                error=LanguageDeploymentUnavailable('refused_or_consumed',ticket=ticket)
                error.deployment_status=getattr(outcome.error,'deployment_status',None)
                error.private_receipts=getattr(outcome.error,'private_receipts',None)
                raise error from None
            return outcome.value
        except BaseException as error: primary=error; raise
        finally:
            if not registered:
                try: lease.__exit__(None,None,None)
                except BaseException as cleanup:
                    if primary is None or isinstance(primary,Exception) and not isinstance(cleanup,Exception): raise
                    primary.language_deployment_lease_cleanup_failed=True
