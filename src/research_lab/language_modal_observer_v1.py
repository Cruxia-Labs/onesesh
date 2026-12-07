"""Closed language readback on the existing authenticated v3-owned client.

No dispatch, new SDK client, credentials, retries, model acceptance or billing.
The original send journal is necessary but does not prove that its payload ran
the reviewed entry. That deployment/entry qualification is separate authority.
Private tickets retain actual completion even after a synchronous caller leaves.
This is a trusted-process extension of pinned owner internals, not a sandbox.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import TimeoutError as FutureTimeout
import hashlib
from pathlib import Path
import threading

from .contracts import ContractError, canonical_json, digest, require
from . import modal_coordinator_lifecycle_v3 as owned
from .modal_owned_loop import LifecycleTicket
from .language_send_readback import read_once, inspect_acknowledgement
from .language_return_join import inspect_report_return
from .remote_acceptance import DEPLOYMENT_FIELDS, ProviderObservation, SourcePinnedObserver

PINS = {
    "modal_coordinator_lifecycle_v3.py": "3189d937a9106d5fbcfffbb0e96b7674d9a6d95c569c77fb3aac18bfe56bc4ab",
    "language_send_readback.py": "815112eaf3080a917a78c3a637e2737e5af34f7406fdfe865c9e17b53a39babd",
    "language_return_join.py": "0dee7d4fe38a8abf65fe99b35b75a53bd4d22c34f8e3e975c0575e653bfdd6bc",
}
_READ, _ACK, _RETURN = read_once, inspect_acknowledgement, inspect_report_return


def sources():
    root = Path(__file__).parent
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in (*PINS, Path(__file__).name)}


def _qualified():
    owned._sources()
    require(all(sources()[name] == sha for name, sha in PINS.items())
            and read_once is _READ and inspect_acknowledgement is _ACK
            and inspect_report_return is _RETURN, "Language observer source changed")


class LanguageObservationUnavailable(ContractError):
    def __init__(self, reason, *, ticket=None, readback=None):
        super().__init__("Language observation unavailable: " + reason)
        self.ticket, self.readback = ticket, readback  # Private reconciliation only.


class LanguageModalObserverV1:
    """Concrete SourcePinnedObserver implementation; one original binding/read.

    Construct through ``pinned`` to bind the complete declared source closure.
    A same-owner reader/writer pair can be used by LanguageModelAdoptionV1.
    This extension does not use tiny role fences: language deployments must be
    separately qualified and must not share those mutable deployment apps.
    """
    def __init__(self, owner, *, role, deployment, rpc_timeout_seconds, wait_timeout_seconds):
        _qualified()
        require(type(self) is LanguageModalObserverV1
                and type(owner) is owned.ModalCoordinatorLifecycleV3
                and type(owner._owner) is owned.v2.ModalCoordinatorLifecycleV2,
                "Exact current owned lifecycle required")
        require(role in {"writer", "reader"} and type(deployment) is dict
                and set(deployment) == DEPLOYMENT_FIELDS, "Exact language role/deployment required")
        self._owner, self._runtime, self.role = owner, owner._runtime, role
        self._deployment_bytes = canonical_json(deployment)
        self._rpc_timeout, self._wait_timeout = owned.v2._bounds(rpc_timeout_seconds, wait_timeout_seconds)
        self._lock, self._operations, self._ticket = threading.Lock(), {}, None

    def pinned(self, *, expected_sources):
        require(expected_sources == sources(), "Explicit observer source pin required")
        import json
        root = Path(__file__).parent
        return SourcePinnedObserver(self, source_files={name: root / name for name in expected_sources},
            expected_source_sha256=expected_sources, provider="modal",
            deployment_identity=json.loads(self._deployment_bytes))

    @property
    def ticket(self): return self._ticket

    def _failure(self, primary, ticket):
        chosen = primary
        for action in (self._owner.request_stop, ticket._cancel_once):
            try: action()
            except BaseException as cleanup:
                if isinstance(chosen, Exception) and not isinstance(cleanup, Exception): chosen = cleanup
        chosen.loop_ticket = ticket
        return chosen

    def _read(self, binding_id, deployment_sha256):
        _qualified(); owned.v2.base._synchronous_caller()
        lease = self._owner.client_user(); lease.__enter__()
        registered, primary = False, None
        try:
            rpc, loop = self._owner._owner._context()
            with self._lock:
                require(len(self._operations) < 32, "Bounded language client users required")
                ticket = LifecycleTicket(loop); key = object()
                self._operations[key] = dict(ticket=ticket, lease=lease, completed=None, driver=None, scheduled=None)
                self._ticket = ticket; registered = True
            def completed(_future):
                # Only actual _drive exit resolves this primitive, not timeout.
                # Interrupted lease cleanup keeps the operation retained too.
                lease.__exit__(None, None, None)
                with self._lock: self._operations.pop(key, None)
            # Explicit operation custody, independent of callback registration
            # or whether a caller retains an exception traceback.
            self._operations[key]["completed"] = completed
            async def use():
                return await _READ(self._runtime, binding_id, expected_deployment_sha256=deployment_sha256,
                                   rpc=rpc, timeout_seconds=self._rpc_timeout)
            try:
                ticket._completion.add_done_callback(completed)
                driver = ticket._drive(use)
                self._operations[key]["driver"] = driver
                scheduled = asyncio.run_coroutine_threadsafe(driver, loop)
                # Completion may precede this bookkeeping; preserve the ticket.
                with self._lock:
                    if key in self._operations: self._operations[key]["scheduled"] = scheduled
                outcome = ticket._completion.result(timeout=self._wait_timeout)
            except BaseException as error:
                primary = (LanguageObservationUnavailable("wait_unknown", ticket=ticket)
                           if isinstance(error, FutureTimeout) else error)
                raise self._failure(primary, ticket)
            if outcome.error is not None:
                if not isinstance(outcome.error, Exception):
                    raise self._failure(outcome.error, ticket)
                raise LanguageObservationUnavailable("readback_refused", ticket=ticket) from None
            return outcome.value
        except BaseException as error:
            primary = error
            raise
        finally:
            # Ambiguous scheduling keeps the actual lease held, never assumes
            # that a coroutine did not start. A failed owner must not close it.
            if not registered:
                try: lease.__exit__(None, None, None)
                except BaseException as cleanup:
                    if primary is None or isinstance(primary, Exception) and not isinstance(cleanup, Exception): raise
                    primary.language_lease_cleanup_failed = True

    def read_submission(self, request):
        require(type(request) is dict and set(request) == {"schema", "expected"}
                and request["schema"] == "language-provider-observation-request/1", "Closed language observation required")
        expected = request["expected"]
        fields = {"schema", "binding_id", "request_sha256", "release_sha256", "execution_id", "attempt_id",
                  "remote_job_id", "remote_invocation_id", "report_sha256", "provider", "deployment_identity"}
        require(type(expected) is dict and set(expected) == fields
                and expected["schema"] == "language-provider-terminal/1" and expected["provider"] == "modal"
                and canonical_json(expected["deployment_identity"]) == self._deployment_bytes,
                "Original language deployment required")
        binding_id = expected["binding_id"]
        require(type(binding_id) is str and binding_id.startswith("ladm_" if self.role == "writer" else "lrdr_"),
                "Wrong language role")
        pin = digest(expected["deployment_identity"])
        readback = self._read(binding_id, pin)
        if readback.transport_receipt.state != "completed":
            raise LanguageObservationUnavailable("not_completed", ticket=self.ticket, readback=readback)
        returned = _RETURN(self._runtime, readback, expected_deployment_sha256=pin)
        ack = readback.acknowledgement
        require(returned.report_status == "completed" and returned.report_sha256 == expected["report_sha256"]
                and ack.call_id == expected["remote_job_id"] and ack.input_id == expected["remote_invocation_id"],
                "Original completed report required")
        _qualified()
        return ProviderObservation(dict(expected, terminal_state="completed", dispatch_intent_sha256=ack.intent_sha256),
                                   ack.raw_response, readback.transport_receipt.raw_response)
