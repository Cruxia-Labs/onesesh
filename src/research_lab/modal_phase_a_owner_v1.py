"""Privileged sequential installer; not an investigator or service deployment API.

One durable consume precedes scheduling. Lost scheduling is held, never resend
permission. Actual finalization owns the client lease. Cross-process exclusion,
qualification, cost settlement and startup adoption remain separate obligations.
"""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path

from . import modal_coordinator_lifecycle_v2 as life
from .contracts import digest, require, require_digest
from .modal_deployment_effects import _identifier, ModalDeploymentEffects
from .modal_deployment_transport import ModalDeploymentTransport
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects
from .runtime import Runtime
from .source_phase import source_map, NOFOLLOW

RELEASE = "modal.phase_a.owner.release.v1:"
CONSUMED = "modal.phase_a.owner.consumed.v1:"


def source_fingerprints(effects):
    require(type(effects) is InstalledModalDeploymentEffects, "Exact installed effects required")
    names = set(life.PINS) | {"modal_phase_a_owner_v1.py", "modal_coordinator_lifecycle_v2.py", "contracts.py",
        "remote_acceptance.py", "modal_send_journal.py", "remote_worker_io.py"}
    return {**effects.source_fingerprints(), **{"src/research_lab/" + k: v for k, v in
        source_map(Path(__file__).resolve().parent, tuple(sorted(names)), policy=NOFOLLOW).items()}}


def install_release(effects, release_id, *, source_sha256, expected_head, command_id):
    _identifier(release_id)
    require(source_sha256 == source_fingerprints(effects), "Reviewed owner sources differ")
    body = dict(schema_version=1, source_sha256=source_sha256, inventory_sha256=effects.inventory_sha256)
    def action(c):
        require(source_sha256 == source_fingerprints(effects), "Owner source changed")
        ModalDeploymentEffects._insert(c, RELEASE + release_id, body)
        return dict(release_id=release_id, release_sha256=digest(body))
    return effects.runtime._mutate("modal.phase_a.owner.installed", dict(release_id=release_id, body=body),
        action, expected_head=expected_head, command_id=command_id)


class ModalPhaseAOwner:
    def __init_subclass__(cls, **kwargs): raise TypeError("Closed phase-A owner")

    def __init__(self, effects, *, credentials, release_id, release_sha256,
                 wait_timeout_seconds=360, cleanup_seconds=10, user_drain_timeout_seconds=30):
        require(type(effects) is InstalledModalDeploymentEffects, "Exact installed effects required")
        require(type(wait_timeout_seconds) in (float, int) and 0 < wait_timeout_seconds <= 360, "Bounded wait required")
        _identifier(release_id); require_digest(release_sha256)
        self._effects, self.runtime = effects, effects.runtime
        self._release_id, self._release_sha256 = release_id, release_sha256
        self._wait = wait_timeout_seconds
        self._owner = life.ModalCoordinatorLifecycleV2(self.runtime, credentials=credentials,
            cleanup_seconds=cleanup_seconds, user_drain_timeout_seconds=user_drain_timeout_seconds)
        self.ticket = None
        self._sequential = threading.Lock()

    def _release(self, c):
        body = self.runtime._meta(c, RELEASE + self._release_id)
        require(body is not None and digest(body) == self._release_sha256 and body == dict(
            schema_version=1, source_sha256=source_fingerprints(self._effects),
            inventory_sha256=self._effects.inventory_sha256), "Owner release changed or absent")
        life._sources()

    def open(self):
        with self.runtime._read() as c: self._release(c)
        self._owner.open()
        return self

    def prepare(self, release_id, *, release_sha256, expected_head, command_id):
        with self.runtime._read() as c:
            self._release(c)
            release, _ = self._effects._release(c, release_id, release_sha256)
            require(release["declaration"]["phase"] == "A", "Only phase A allowed")
        return self._effects.prepare(release_id, release_sha256=release_sha256,
            expected_head=expected_head, command_id=command_id)

    def status(self, execution_id):
        with self.runtime._read() as c:
            retained = self.runtime._meta(c, CONSUMED + execution_id)
        return dict(deployment=self._effects.status(execution_id), scheduling_consumed=retained is not None,
                    retry_authorized=False)

    def dispatch_once(self, execution_id, *, release_sha256, expected_head):
        require(self._sequential.acquire(blocking=False), "Sequential installer already occupied")
        try:
            return self._dispatch_once(execution_id, release_sha256=release_sha256, expected_head=expected_head)
        finally:
            self._sequential.release()

    def _dispatch_once(self, execution_id, *, release_sha256, expected_head):
        life.base._synchronous_caller()
        lease = self._owner.client_user(); lease.__enter__()
        registered = False
        consumed = False
        try:
            def consume(c):
                self._release(c)
                require(self.runtime._meta(c, CONSUMED + execution_id) is None, "Scheduling already consumed; no retry")
                binding, release, _ = self._effects._bound(c, execution_id, state="queued")
                require(release["declaration"]["phase"] == "A" and digest(release) == release_sha256,
                        "Exact phase-A release required")
                require(self.runtime._meta(c, "paused") is False, "Lab paused")
                record = dict(execution_id=execution_id, binding=binding, release_sha256=release_sha256,
                              owner_release_id=self._release_id, owner_release_sha256=self._release_sha256)
                ModalDeploymentEffects._insert(c, CONSUMED + execution_id, record)
                return record
            self.runtime._mutate("modal.phase_a.owner.consumed", dict(execution_id=execution_id,
                release_sha256=release_sha256), consume, expected_head=expected_head)
            consumed = True
            with self._owner._users:
                rpc, loop = self._owner._context()
                operation = life._Operation(life.bridge.LifecycleTicket(loop))
                key = object(); self._owner._operations[key] = operation
                self.ticket = operation.ticket; registered = True
            async def use():
                with self.runtime._read() as c:
                    self._release(c)
                    head = self.runtime._head(c)
                return await self._effects.dispatch(execution_id, release_sha256=release_sha256,
                    transport=ModalDeploymentTransport(rpc._client, timeout_seconds=60), expected_head=head)
            def completed(_):
                lease.__exit__(None, None, None)
                with self._owner._users:
                    self._owner._operations.pop(key, None); self._owner._users.notify_all()
            try:
                operation.ticket._completion.add_done_callback(completed)
                operation.driver = operation.ticket._drive(use)
                operation.scheduled = asyncio.run_coroutine_threadsafe(operation.driver, loop)
                outcome = operation.ticket._completion.result(self._wait)
            except BaseException as error:
                self._owner.request_stop()
                try: operation.ticket._cancel_once()
                except BaseException: pass  # Preserve original failure and retained unknown custody.
                if not isinstance(error, Exception):
                    error.loop_ticket = operation.ticket; raise
                raise life.ModalClientUseError("phase_a_scheduling_or_wait_unknown", self._owner, operation.ticket) from error
            if outcome.error is not None: raise outcome.error
            return outcome.value
        except BaseException:
            if consumed: self._owner.request_stop()
            raise
        finally:
            if not registered: lease.__exit__(None, None, None)

    def close(self):
        return self._owner.close()
