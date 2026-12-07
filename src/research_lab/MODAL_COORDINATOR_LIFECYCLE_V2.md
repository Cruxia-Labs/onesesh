# Persistent Modal client lifecycle v2

Additive, source-pinned client ownership and drain custody, not a deployed worker
or an accepted live research cycle. Frozen v1, ModalDispatcher, ModalReadback,
startup, service lifecycle and worker contracts are unchanged. Import and
construction are inert. `open()` remains the explicit authentication boundary.

## Supported composition

Construct `ModalCoordinatorLifecycleV2` with the existing exact Runtime and
`ExplicitModalCredentials`, plus startup/cleanup bounds from v1 and a separate
`user_drain_timeout_seconds` in (0,300]. It reuses v1's persistent authenticated
client, source-pinned SDK owner loop, one-shot scope and actual-finalizer ticket;
it creates no new SDK client, event loop, deployment or reconnect route.

After open:

1. `new_observer(rpc_timeout_seconds=..., wait_timeout_seconds=...)` returns a
   `TrackedModalObserver`. Enroll that implementation through the unchanged
   `SourcePinnedObserver` using explicit installed source files/hashes and one
   exact deployment identity. Construct the exact same-Runtime RemoteAcceptance,
   then call `implementation.bind_acceptance_once(acceptance)`. Model and
   evaluation acceptances remain separately enrolled objects.
2. `new_dispatcher(acceptance, rpc_timeout_seconds=..., wait_timeout_seconds=...)`
   returns an immutable `OwnedModalDispatcher` bound to that owner's own tracked
   observer acceptance, original exact Runtime, original exact ModalDispatcher,
   RPC and SDK loop. It sends nothing during construction.
3. Explicit synchronous `facade.send_submission_once(submission_id,
   expected_head=...)` schedules the unchanged dispatcher's closed original
   submission route on the owned loop. The original send journal commits before
   transport and forbids repetition; no caller-chosen function/payload is added.
   Result remains the original private DispatchResult, not effect/science/cost
   acceptance. Both RPC and wait bounds lie in (0,60], with wait >= RPC.

No public raw SDK/RPC/event-loop accessor or arbitrary-callable scheduling API is
introduced. Same-owner checks also apply to direct facade construction and the
operation path. This is trusted installed Python composition, not a sandbox
against code deliberately accessing private attributes or base-class methods.

## Actual user custody

Use `with owner.client_user():` around the actual lifetime of the synchronous
research driver or another handler using the client, including its finally.
This explicit lease is separate from the fixed facades' automatic per-operation
leases and actual asynchronous LifecycleTickets. The lease must exit only after
the real driver has stopped; a driver's own logical receipt is not SDK drain.

`request_stop()` sets the owner's existing stop_event and refuses new users and
new operation admissions. It does not cancel in-flight work, send process
signals, release reservations or close the SDK. An operation admitted before the
stop can finish; drain waits for its actual completion.

`drain(timeout_seconds=...)` closes admissions and waits both synchronous leases
and actual async tickets. It returns an immutable, process-local
ClientUsersDrained object only when both counts are zero. It is not durable,
scientific, billing or retry authority. `close()` requests this drain before
calling the original v1 close. It refuses while any actual user or scheduling
uncertainty remains, leaving the client and v1 lifecycle slot alive. Do not call
close inside your own client_user scope.

The v2 observer is necessary: frozen ModalObserver times out via a cancelled
scheduling proxy, whose done flag does not prove underlying cleanup exited.
TrackedModalObserver instead uses exact ModalReadback under an actual-completion
LifecycleTicket. It preserves the original retained-intent/pin comparisons,
journal/ACK joins, original seven-field worker-return validator, bounded raw
responses and ProviderObservation projection. Pending/unknown observations do
not become accepted effects. SourcePinnedObserver remains unchanged and checks
the new implementation's method/source identity before and after its callback.

Caller timeout/control interruption closes new admissions and requests ticket
cancellation once. A late finalizer remains an active user; its actual ticket,
not the cancelled scheduling proxy, controls drain. Partial callback/driver setup
also stops admissions and retains the registered operation. Scheduler failure may
already have enqueued the coroutine: it is retained without closing it, removing its
user count, claiming no send, or retrying. If actual completion cannot be proved,
no automatic close/reconnect/reexecution is permitted. Private facade/observer
`ticket` exposes the most recently admitted operation; errors carry their exact
ticket. The owner separately tracks every still-active operation, including
concurrent ones, until its actual finally exits. Keep tickets/results private.

## Source and enrollment constraints

The new module pins the exact existing v1 owner, owned-loop bridge, dispatcher,
observer return validator and readback sources and loaded operation methods.
V1 continues to qualify Modal1.4.2, its protobuf/SDK source and sterile config.
The new v2 source itself must be enrolled by the new installed publication and
SourcePinnedObserver release; a self-reported current hash is not review.

The required first-party observer import closure for a fresh startup is the old
17-file reviewed observer closure plus these four additive entries:

- `modal_coordinator_lifecycle_v2.py`
- `modal_coordinator_lifecycle_v1.py`
- `modal_owned_loop.py`
- `modal_dispatch.py`

The original17 are `__init__.py`, `artifacts.py`, `contracts.py`,
`modal_observer.py`, `modal_readback.py`, `modal_rpc.py`, `modal_send_journal.py`,
`modal_wire.py`, `remote_acceptance.py`, `remote_admission.py`,
`remote_billing.py`, `remote_completion.py`, `remote_completion_v2.py`,
`remote_worker_contracts.py`, `remote_worker_io.py`, `runtime.py`,
`source_phase.py`. This finite21-file closure fits the existing32-file limit;
installed full-package publication and SDK/native dependency qualification remain
separate gates. Tests use a smaller explicitly synthetic enrollment, not a claim
that this whole deployment closure is qualified.

Changing observer implementation changes observer pins and acceptance/release
identities. Existing v1 submissions/publications are not silently rebound to v2;
historical routing or adoption across them requires separate explicit review.
The unchanged worker still enrolls an exact binding/request/token and fixed
deployment/function/image identity. This lifecycle does not register new workers,
change functions, distribute tokens, widen enrollment, construct scientific
requests, prepare evaluation followups, adopt models/results or settle costs.

## Remaining integration and qualification

A new reviewed startup must construct the single CoordinatorComposition with
these tracked model/evaluation observers and retain this owner. Frozen startupv1
is not changed to v2 by importing this module. The driver must use the supported
send facade explicitly and coordinate stop/admission/drain with listener service
drain before owner.close. No new public HTTP effect surface is introduced.

Tests use the actual pinned SDK/owner loop, protobuf and disposable original
SQLite/send journal, with socket connection forbidden and synthetic auth/send/read
replies. Late-finalizer tests establish local custody behavior, not actual remote
cancellation. The three real cloud cycles, explicit fork, worker enrollment,
provider turns and complete deployed shutdown path remain unqualified here.
