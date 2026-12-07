"""One authenticated language dispatch on the existing v3-owned SDK client.

Original journal consumption precedes exactly one FunctionMap. ACK custody is
private and source-bound to this owned call, not a free caller-supplied JSON
attestation. No model adoption, worker deployment, billing or retry is performed.
"""
import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import threading

from .contracts import ContractError, canonical_json, digest, require
from . import modal_coordinator_lifecycle_v3 as owned
from . import language_modal_contract_v1 as contract
from .modal_owned_loop import LifecycleTicket
from .modal_rpc import ModalRpc, SendReceipt
from .language_send_journal import LanguageSendJournal, SEND, RECEIPT
from .language_send_readback import inspect_acknowledgement

PINS = {'modal_rpc.py': 'a807c1fc677ddaa3e9666f0b5288488fe563e1cf83119151d03fc527b46a03b7',
        'language_send_journal.py': '0647715eb387ebc487f731bffb30aadd0610b15820312b9806fcdcc626d5b15e',
        'modal_coordinator_lifecycle_v3.py': '3189d937a9106d5fbcfffbb0e96b7674d9a6d95c569c77fb3aac18bfe56bc4ab'}
_PREPARE, _SEND = ModalRpc.prepare_send, ModalRpc.send_prepared
_COMMIT, _RECORD = LanguageSendJournal.commit_once, LanguageSendJournal.record_receipt


def _qualified():
    owned._sources()
    root = Path(__file__).parent
    require(all(hashlib.sha256((root / name).read_bytes()).hexdigest() == sha for name, sha in PINS.items())
            and ModalRpc.prepare_send is _PREPARE and ModalRpc.send_prepared is _SEND
            and LanguageSendJournal.commit_once is _COMMIT and LanguageSendJournal.record_receipt is _RECORD,
            'Original language transport changed')


@dataclass(frozen=True)
class LanguageDispatchResult:
    binding_id: str
    wire_sha256: str
    receipt_retained: bool
    authenticated_custody_retained: bool
    transport_receipt: SendReceipt = field(repr=False)
    effect_accepted: bool = False
    reservation_released: bool = False
    retry_authorized: bool = False


class LanguageSendUnavailable(ContractError):
    def __init__(self, reason, *, ticket=None):
        super().__init__('Language send unavailable: ' + reason)
        self.ticket = ticket


class LanguageModalSenderV1:
    def __init__(self, owner, *, expected_sources, rpc_timeout_seconds, wait_timeout_seconds):
        _qualified()
        require(type(self) is LanguageModalSenderV1 and type(owner) is owned.ModalCoordinatorLifecycleV3
                and type(owner._owner) is owned.v2.ModalCoordinatorLifecycleV2
                and expected_sources == contract.sources(), 'Explicit same-owner reviewed sender required')
        self._owner, self._runtime, self._sources = owner, owner._runtime, dict(expected_sources)
        self._rpc_timeout, self._wait_timeout = owned.v2._bounds(rpc_timeout_seconds, wait_timeout_seconds)
        self._lock, self._operations, self._ticket = threading.Lock(), {}, None

    @property
    def ticket(self): return self._ticket

    def _failure(self, primary, ticket):
        chosen = primary
        for cleanup in (self._owner.request_stop, ticket._cancel_once):
            try: cleanup()
            except BaseException as error:
                if isinstance(chosen, Exception) and not isinstance(error, Exception): chosen = error
        chosen.loop_ticket = ticket
        return chosen

    def _retained(self, binding, intent, receipt):
        journal = LanguageSendJournal(self._runtime)
        saved = journal.record_receipt(binding, nonce=intent['nonce'], receipt=receipt)
        def action(c):
            _qualified()
            require(contract.sources() == self._sources, 'Sender source changed')
            retained = self._runtime._meta(c, RECEIPT + binding)
            require(self._runtime._meta(c, SEND + binding) == intent
                    and retained is not None and digest(retained) == saved['receipt_sha256'], 'Original receipt custody changed')
            value = dict(schema='language-owned-send/1', binding_id=binding, intent_sha256=digest(intent),
                         receipt_sha256=digest(retained), sender_sources=self._sources,
                         deployment_sha256=digest(intent['deployment']), wire_sha256=intent['wire_sha256'],
                         state=receipt.state, provider_context_attested=False)
            require(self._runtime._meta(c, contract.AUTHENTICATED_SEND + binding) is None, 'Owned send already retained')
            c.execute('INSERT INTO meta VALUES(?,?)', (contract.AUTHENTICATED_SEND + binding, canonical_json(value).decode()))
            return dict(custody_sha256=digest(value), accepted=False, reservation_released=False)
        self._runtime._mutate('language.modal.owned_send_retained',
            dict(binding_id=binding, intent_sha256=digest(intent), receipt_sha256=saved['receipt_sha256']), action)

    async def _dispatch(self, rpc, binding, expected_head):
        _qualified()
        require(type(rpc) is ModalRpc and 'send_prepared' not in vars(rpc) and 'prepare_send' not in vars(rpc)
                and self._sources == contract.sources(), 'Exact owned transport required')
        with self._runtime._read() as c:
            installed, bound = contract.load(self._runtime, c, binding)
            enrollment = installed['enrollment']
            require(bound['grant'] is None and self._runtime._head(c) == expected_head, 'Current unconsumed binding required')
        # Language deployments may not reuse mutable tiny model/evaluation apps.
        journal = self._owner._journal
        if journal is not None:
            require(all(x.acceptance.observer.pins()['deployment_identity']['deployment_id']
                        != enrollment['deployment']['deployment_id'] for x in (journal.models, journal.evaluations)),
                    'Separate language deployment app required')
        wire = rpc.prepare_send(enrollment['deployment']['function_id'], contract.payload(enrollment))
        intent = LanguageSendJournal(self._runtime).commit_once(binding, deployment=enrollment['deployment'],
            expected_deployment_sha256=digest(enrollment['deployment']), prepared_request=wire, expected_head=expected_head)
        intent = {key: value for key, value in intent.items() if key != 'head'}
        require(intent['wire_sha256'] == hashlib.sha256(wire).hexdigest()
                and intent['binding_sha256'] == installed['binding_sha256'], 'Committed fixed wire differs')
        primary = None
        try:
            receipt = await rpc.send_prepared(wire, self._rpc_timeout)
            _qualified()
            require(type(receipt) is SendReceipt and receipt.request_sha256 == intent['wire_sha256'], 'Original transport receipt required')
        except BaseException as error:
            primary = error
            supplied = getattr(error, 'receipt', None)
            receipt = supplied if type(supplied) is SendReceipt and supplied.request_sha256 == intent['wire_sha256'] else SendReceipt(
                'unknown', intent['wire_sha256'], 'owned_send_interrupted')
        retained = authenticated = False
        try:
            self._retained(binding, intent, receipt)
            retained = authenticated = True
        except BaseException as cleanup:
            # Receipt may have committed before provenance retention failed.
            if primary is None or isinstance(primary, Exception) and not isinstance(cleanup, Exception): primary = cleanup
        result = LanguageDispatchResult(binding, intent['wire_sha256'], retained, authenticated, receipt)
        if primary is not None:
            primary.dispatch_result = result  # private actual receipt, never another grant
            if not isinstance(primary, Exception): raise primary
            if not retained: return result
            raise LanguageSendUnavailable('consumed_unknown') from None
        return result

    def send_once(self, binding_id, *, expected_head):
        """Consume and send once; existing intents refuse before any new RPC."""
        _qualified(); owned.v2.base._synchronous_caller(); contract.prefix(binding_id)
        lease = self._owner.client_user(); lease.__enter__()
        registered, primary = False, None
        try:
            rpc, loop = self._owner._owner._context()
            with self._lock:
                require(len(self._operations) < 32, 'Bounded owned language operations required')
                ticket, key = LifecycleTicket(loop), object()
                self._operations[key] = dict(ticket=ticket, lease=lease, completed=None, driver=None, scheduled=None)
                self._ticket = ticket; registered = True
            def completed(_future):
                lease.__exit__(None, None, None)
                with self._lock: self._operations.pop(key, None)
            self._operations[key]['completed'] = completed
            async def use(): return await self._dispatch(rpc, binding_id, expected_head)
            try:
                ticket._completion.add_done_callback(completed)
                driver = ticket._drive(use); self._operations[key]['driver'] = driver
                scheduled = asyncio.run_coroutine_threadsafe(driver, loop)
                with self._lock:
                    if key in self._operations: self._operations[key]['scheduled'] = scheduled
                outcome = ticket._completion.result(timeout=self._wait_timeout)
            except BaseException as error:
                chosen = LanguageSendUnavailable('wait_unknown', ticket=ticket) if isinstance(error, FutureTimeout) else error
                raise self._failure(chosen, ticket)
            if outcome.error is not None:
                if not isinstance(outcome.error, Exception): raise self._failure(outcome.error, ticket)
                refused = LanguageSendUnavailable('refused_or_consumed', ticket=ticket)
                refused.dispatch_result = getattr(outcome.error, 'dispatch_result', None)
                raise refused from None
            return outcome.value
        except BaseException as error: primary = error; raise
        finally:
            if not registered:
                try: lease.__exit__(None, None, None)
                except BaseException as cleanup:
                    if primary is None or isinstance(primary, Exception) and not isinstance(cleanup, Exception): raise
                    primary.language_lease_cleanup_failed = True


def authenticated_acknowledgement(runtime, binding_id, *, expected_sources):
    """Read retained owned-send provenance + original ACK. No authentication RPC.

    Not a standalone installation grant or sender/account qualification. Only
    evidence made by this reviewed owned path may support later qualification.
    """
    require(expected_sources == contract.sources(), 'Explicit sender pins required')
    with runtime._read() as c:
        value = runtime._meta(c, contract.AUTHENTICATED_SEND + binding_id)
        intent = runtime._meta(c, SEND + binding_id); receipt = runtime._meta(c, RECEIPT + binding_id)
        require(value is not None and intent is not None and receipt is not None
                and value == dict(schema='language-owned-send/1', binding_id=binding_id, intent_sha256=digest(intent),
                    receipt_sha256=digest(receipt), sender_sources=expected_sources,
                    deployment_sha256=digest(intent['deployment']), wire_sha256=intent['wire_sha256'],
                    state='accepted', provider_context_attested=False), 'Original accepted owned-send custody required')
        pin = digest(intent['deployment'])
    return inspect_acknowledgement(runtime, binding_id, expected_deployment_sha256=pin)
