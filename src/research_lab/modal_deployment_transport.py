"""Scoped, in-memory Modal 1.4.2 deployment transport; NOT send authority.

Pass ``transport.client`` explicitly to public ``App.deploy`` on a fresh,
operator-owned graph with no client overrides or pre-hydrated dependencies.
The top-level client argument alone does NOT confine an arbitrary SDK graph.
The SDK still orchestrates its objects. Only the fixed unary methods below pass
through this facade, using genuine SDK wrappers with retry=None.
No SDK global is changed, client is opened, credential discovered, or image
built here. An already-qualified Image.from_id and small startup file are the
supported deployment inputs. The caller owns durable permissions, intent,
reservations, recording and reconciliation BEFORE using this boundary.

Receipts contain private protobuf bytes (possibly secrets). They are bounded
in-memory custody, not a journal. Response bytes are SerializeToString output,
not original HTTP/2 wire ordering or deployment attestation. Unknown outcomes
fence this instance; constructing another instance does NOT authorize a retry.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
import os
import re
import threading
import time

from .contracts import ContractError
from .modal_rpc import ModalCompatibilityError, _sdk, _timeout

METHODS = (
    "EnvironmentGetOrCreate", "AppGetByDeploymentName", "AppGetLayout",
    "AppCreate", "AppHeartbeat", "AppClientDisconnect", "ImageFromId",
    "MountGetOrCreate", "MountPutFile", "SecretGetOrCreate",
    "FunctionPrecreate", "FunctionCreate", "AppPublish", "FunctionGet",
)
READ_METHODS = frozenset({
    "EnvironmentGetOrCreate", "AppGetByDeploymentName", "AppGetLayout",
    "AppHeartbeat", "ImageFromId", "FunctionGet",
})
MAX_CALLS = 64
MAX_READ_CALLS = 16  # per method, including heartbeats
MAX_REQUEST_BYTES = 512 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_PHASE_SECONDS = 300
MAX_ENROLLMENT_BYTES = 256 * 1024
ENROLLMENT_PATH = "/opt/research-lab/modal-tiny-enrollment.json"
TOKEN_KEY = "RESEARCH_LAB_WORKER_TOKEN"


@dataclass(frozen=True, slots=True)
class DeploymentReceipt:
    ordinal: int
    method: str
    state: str  # response_received or unknown; neither means qualified effect
    reason: str
    request_sha256: str
    request_bytes: bytes = field(repr=False)
    response_bytes: bytes | None = field(default=None, repr=False)
    response_size: int | None = None
    elapsed_seconds: float = 0.0


class DeploymentTransportError(ContractError):
    def __init__(self, reason, receipt=None):
        super().__init__("Modal deployment transport refused: " + reason)
        self.receipt = receipt


class DeploymentTransportCancelled(asyncio.CancelledError):
    def __init__(self, receipt):
        super().__init__("Modal deployment RPC cancelled; outcome unknown")
        self.receipt = receipt


def _identifier(value, prefix):
    return type(value) is str and re.fullmatch(prefix + r"-[A-Za-z0-9_-]{1,120}", value) is not None


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _request_policy(api, name, request):
    # These are transport-profile exclusions, NOT exact deployment authorization.
    if name == "EnvironmentGetOrCreate":
        if request.object_creation_type != api.OBJECT_CREATION_TYPE_UNSPECIFIED:
            raise DeploymentTransportError("environment_creation_excluded")
    elif name == "MountPutFile":
        if (not _sha(request.sha256_hex) or request.data_blob_id
                or len(request.data) > MAX_ENROLLMENT_BYTES
                or request.data and hashlib.sha256(request.data).hexdigest() != request.sha256_hex):
            raise DeploymentTransportError("mount_payload_unqualified")
    elif name == "MountGetOrCreate":
        lookup = (request.object_creation_type == api.OBJECT_CREATION_TYPE_UNSPECIFIED
                  and request.namespace == api.DEPLOYMENT_NAMESPACE_GLOBAL
                  and request.deployment_name == "modal-client-mount-1.4.2"
                  and not request.files and not request.app_id)
        startup = (request.object_creation_type == api.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP
                   and _identifier(request.app_id, "ap") and not request.deployment_name
                   and len(request.files) == 1
                   and request.files[0].filename == ENROLLMENT_PATH
                   and _sha(request.files[0].sha256_hex)
                   and request.files[0].size <= MAX_ENROLLMENT_BYTES)
        if not (lookup or startup):
            raise DeploymentTransportError("mount_shape_unqualified")
    elif name == "SecretGetOrCreate":
        if (request.object_creation_type != api.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP
                or not _identifier(request.app_id, "ap") or request.deployment_name
                or set(request.env_dict) != {TOKEN_KEY}
                or not _sha(request.env_dict[TOKEN_KEY]) or request.required_keys):
            raise DeploymentTransportError("secret_shape_unqualified")
    elif name == "FunctionCreate":
        f = request.function
        if (not request.HasField("function") or request.HasField("function_data")
                or request.HasField("schedule") or f.function_serialized or f.class_serialized
                or f.retry_policy.retries or f.HasField("schedule") or f.is_builder_function
                or f.is_class or f.is_method or f.HasField("webhook_config")):
            raise DeploymentTransportError("function_shape_unqualified")


def _ack_policy(name, request, response):
    field = {
        "EnvironmentGetOrCreate": ("environment_id", "en"),
        "AppCreate": ("app_id", "ap"), "ImageFromId": ("image_id", "im"),
        "MountGetOrCreate": ("mount_id", "mo"),
        "SecretGetOrCreate": ("secret_id", "st"),
        "FunctionPrecreate": ("function_id", "fu"),
        "FunctionCreate": ("function_id", "fu"), "FunctionGet": ("function_id", "fu"),
    }.get(name)
    if field and not _identifier(getattr(response, field[0]), field[1]):
        return "ack_identifier_missing"
    if name == "AppGetByDeploymentName" and response.app_id and not _identifier(response.app_id, "ap"):
        return "ack_identifier_invalid"
    if name == "ImageFromId" and response.image_id != request.image_id:
        return "ack_image_mismatch"
    if name in {"FunctionPrecreate", "FunctionCreate"} and request.existing_function_id:
        if response.function_id != request.existing_function_id:
            return "ack_function_mismatch"
    return None


class _Method:
    __slots__ = ("_owner", "_name")

    def __init__(self, owner, name):
        self._owner, self._name = owner, name

    async def __call__(self, request, *, retry=None, timeout=None, metadata=None):
        # SDK callers may pass Retry explicitly. It is never forwarded.
        if metadata is not None:
            raise DeploymentTransportError("caller_metadata_excluded")
        return await self._owner._call(self._name, request, timeout)


class _Stub:
    __slots__ = ("_methods",)

    def __init__(self, owner):
        self._methods = {name: _Method(owner, name) for name in METHODS}

    def __getattr__(self, name):
        if name not in self._methods:
            raise DeploymentTransportError("rpc_outside_deployment_profile")
        return self._methods[name]


class _ClientFacade:
    __slots__ = ("_owner", "_stub")

    def __init__(self, owner):
        self._owner, self._stub = owner, _Stub(owner)

    @property
    def stub(self):
        return self._stub

    @property
    def _snapshotted(self):
        self._owner._check_client()
        return False  # do not permit LoadContext's from_env fallback


class ModalDeploymentTransport:
    """Single-process, single-event-loop, bounded deployment phase facade.

    ``client`` is passed to App.deploy; ``receipts`` remains available after
    errors/cancellation. No authority can be recovered by instantiating a new
    facade. Authenticated client/loop ownership is an injected trusted boundary.
    """
    __slots__ = ("_client", "_stub", "_wrapper_type", "_wrapper_call", "_wrapper_direct",
                 "_api", "_types", "_methods", "_routes", "_timeout", "_started", "_loop", "_pid",
                 "_receipts", "_bytes", "_reserved", "_seen", "_counts", "_unknown", "_facade",
                 "_graph", "_graph_app", "_graph_function", "_graph_lookup", "_graph_ready", "_graph_lock")

    def __init__(self, client, *, timeout_seconds=30):
        self._api = _sdk()
        from google.protobuf.message_factory import GetMessageClass
        from modal._grpc_client import UnaryUnaryWrapper
        self._client, self._stub = client, client.stub
        self._wrapper_type = UnaryUnaryWrapper
        self._wrapper_call, self._wrapper_direct = UnaryUnaryWrapper.__call__, UnaryUnaryWrapper.direct
        service = self._api.DESCRIPTOR.services_by_name["ModalClient"]
        self._types = {name: (GetMessageClass(service.methods_by_name[name].input_type),
                             GetMessageClass(service.methods_by_name[name].output_type)) for name in METHODS}
        self._methods = {name: getattr(self._stub, name) for name in METHODS}
        self._routes = {name: (method.server_url, method.wrapped_method)
                        for name, method in self._methods.items()}
        self._timeout, self._started = _timeout(timeout_seconds), time.monotonic()
        self._loop, self._pid = None, os.getpid()
        self._receipts, self._bytes, self._seen, self._counts = [], 0, set(), {}
        self._reserved = 0
        self._unknown = False
        self._graph, self._graph_app, self._graph_function = None, None, None
        self._graph_lookup, self._graph_ready = False, False
        self._graph_lock = threading.Lock()
        self._facade = _ClientFacade(self)
        self._check_client()

    @property
    def client(self):
        return self._facade

    @property
    def receipts(self):
        return tuple(self._receipts)

    @property
    def unknown(self):
        return self._unknown

    def claim_worker_graph(self, *, app_name, environment_name, image_id,
                           expected_app_id=None, expected_function_id=None):
        """Synchronous one-use local claim, not durable external authority.

        The fixed helper claims before its first await. The claim remains used
        after failure, including if no RPC was sent. No callbacks or SDK objects.
        """
        self._check_client()
        if (any(type(value) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", value) is None
                for value in (app_name, environment_name)) or not _identifier(image_id, "im")
                or ((expected_app_id is None) != (expected_function_id is None))
                or expected_app_id is not None and not (_identifier(expected_app_id, "ap")
                                                       and _identifier(expected_function_id, "fu"))):
            raise DeploymentTransportError("worker_graph_binding_invalid")
        with self._graph_lock:  # tiny local claim only; never held across RPC/await
            if self._graph is not None or self._receipts or self._unknown:
                raise DeploymentTransportError("worker_graph_already_claimed_or_used")
            self._graph = (app_name, environment_name, image_id, expected_app_id, expected_function_id)
            self._graph_app, self._graph_function = expected_app_id, expected_function_id

    def _graph_request(self, name, request):
        if self._graph is None:
            return
        app_name, environment, image, expected_app, _ = self._graph
        valid = True
        if name == "AppGetByDeploymentName":
            valid = request.name == app_name and request.environment_name == environment
        elif name == "EnvironmentGetOrCreate":
            valid = request.deployment_name == environment
        elif name == "ImageFromId":
            valid = request.image_id == image
        elif name == "MountPutFile":
            valid = self._graph_ready
        elif name == "FunctionGet":
            valid = (request.app_name == app_name and request.environment_name == environment
                     and request.object_tag == "modal_worker")
        elif name == "AppCreate":
            valid = (expected_app is None and self._graph_lookup and self._graph_app is None
                     and request.description == app_name and request.environment_name == environment
                     and request.app_state == self._api.APP_STATE_INITIALIZING)
        elif name == "AppGetLayout":
            valid = self._graph_lookup and request.app_id == self._graph_app
        elif name in {"AppHeartbeat", "AppClientDisconnect", "SecretGetOrCreate",
                      "FunctionPrecreate", "FunctionCreate", "AppPublish"} or (
                          name == "MountGetOrCreate" and request.app_id):
            valid = self._graph_ready and request.app_id == self._graph_app
            if name == "SecretGetOrCreate":
                valid &= request.environment_name == environment
            elif name == "FunctionPrecreate":
                valid &= (request.function_name == "modal_worker"
                          and request.existing_function_id == (self._graph_function or ""))
            elif name == "FunctionCreate":
                valid &= (request.existing_function_id == self._graph_function
                          and request.function.module_name == "research_lab.modal_tiny_worker"
                          and request.function.function_name == "modal_worker"
                          and request.function.app_name == app_name and request.function.image_id == image)
            elif name == "AppPublish":
                valid &= (request.name == app_name and not request.class_ids
                          and dict(request.function_ids) == {"modal_worker": self._graph_function})
        if not valid:
            # Do not let SDK exception cleanup mutate a mismatched target.
            self._unknown = True
            raise DeploymentTransportError("worker_graph_request_binding_mismatch")

    def _graph_ack(self, name, response):
        if self._graph is None:
            return None
        _, _, _, expected_app, expected_function = self._graph
        if name == "AppGetByDeploymentName":
            if ((expected_app is not None and response.app_id != expected_app)
                    or self._graph_app is not None and response.app_id != self._graph_app):
                return "worker_graph_app_lookup_mismatch"
            self._graph_lookup = True
            self._graph_app = response.app_id or None
        elif name == "AppGetLayout":
            functions = dict(response.app_layout.function_ids)
            if response.app_layout.class_ids or (expected_function is not None and
                    functions != {"modal_worker": expected_function}):
                return "worker_graph_layout_mismatch"
            if functions and (set(functions) != {"modal_worker"}
                              or not _identifier(functions["modal_worker"], "fu")):
                return "worker_graph_layout_mismatch"
            self._graph_function = functions.get("modal_worker")
            self._graph_ready = True
        elif name == "AppCreate":
            self._graph_app, self._graph_ready = response.app_id, True
        elif name in {"FunctionPrecreate", "FunctionCreate"}:
            if self._graph_function is not None and response.function_id != self._graph_function:
                return "worker_graph_function_ack_mismatch"
            self._graph_function = response.function_id
        return None

    def _check_client(self):
        if (os.getpid() != self._pid or getattr(self._client, "_snapshotted", None) is not False
                or getattr(self._client, "_owner_pid", self._pid) not in (None, self._pid)
                or getattr(self._client, "_closed", False) or self._client.stub is not self._stub
                or self._wrapper_type.__call__ is not self._wrapper_call
                or self._wrapper_type.direct is not self._wrapper_direct):
            raise ModalCompatibilityError("Deployment client ownership changed")
        for name, method in self._methods.items():
            if (type(method) is not self._wrapper_type or getattr(self._stub, name) is not method
                    or method.client is not self._client
                    or method.server_url != self._routes[name][0]
                    or method.wrapped_method is not self._routes[name][1]
                    or method.name != "/modal.client.ModalClient/" + name):
                raise ModalCompatibilityError("Deployment RPC wrapper changed")

    async def _call(self, name, request, caller_timeout):
        self._check_client()
        loop = asyncio.get_running_loop()
        if self._loop is None:
            self._loop = loop
        if self._loop is not loop:
            raise DeploymentTransportError("phase_event_loop_changed")
        task = asyncio.current_task()
        if task is None or task.cancelling():
            raise DeploymentTransportError("caller_already_cancelling")
        if self._unknown or len(self._receipts) >= MAX_CALLS:
            raise DeploymentTransportError("phase_unknown_or_exhausted")
        remaining = MAX_PHASE_SECONDS - (time.monotonic() - self._started)
        timeout = min(self._timeout, remaining)
        if caller_timeout is not None:
            timeout = min(timeout, _timeout(caller_timeout))
        if timeout <= 0:
            raise DeploymentTransportError("phase_deadline_exceeded")
        request_type, response_type = self._types[name]
        if type(request) is not request_type or request.ByteSize() > MAX_REQUEST_BYTES:
            raise DeploymentTransportError("request_type_or_size")
        raw_request = request.SerializeToString(deterministic=True)
        # Freeze caller-owned mutable protobuf before any await.
        request = request_type.FromString(raw_request)
        _request_policy(self._api, name, request)
        self._graph_request(name, request)
        key = (name, hashlib.sha256(raw_request).hexdigest())
        count = self._counts.get(name, 0)
        if ((name not in READ_METHODS and key in self._seen)
                or name in READ_METHODS and count >= MAX_READ_CALLS):
            raise DeploymentTransportError("repeat_outside_phase_bound")
        if self._bytes + self._reserved + len(raw_request) + MAX_RESPONSE_BYTES > MAX_CAPTURE_BYTES:
            raise DeploymentTransportError("phase_capture_bound")
        self._seen.add(key)
        self._counts[name] = count + 1
        ordinal = len(self._receipts)
        started = time.monotonic()
        self._receipts.append(DeploymentReceipt(ordinal, name, "unknown", "in_flight", key[1], raw_request))
        self._bytes += len(raw_request)
        self._reserved += MAX_RESPONSE_BYTES

        def finish(reason, raw=None, size=None):
            state = "response_received" if reason == "bounded_response_received" else "unknown"
            receipt = DeploymentReceipt(ordinal, name, state, reason, key[1], raw_request,
                                        raw, size, time.monotonic() - started)
            self._receipts[ordinal] = receipt
            self._bytes += len(raw) if raw is not None else 0
            self._reserved -= MAX_RESPONSE_BYTES
            self._unknown |= state == "unknown"
            return receipt

        deadline = loop.time() + timeout
        timeout_scope = asyncio.timeout_at(deadline)
        try:
            # Cooperative cancellation, not a hard deadline for arbitrary
            # injected code. Keep the timeout scope to detect suppressed timeout
            # cancellation, and inspect task cancellation on a returned ACK.
            async with timeout_scope:
                response = await self._methods[name](request, retry=None, timeout=timeout)
        except asyncio.CancelledError:
            raise DeploymentTransportCancelled(finish("rpc_cancelled")) from None
        except Exception:
            if task.cancelling():
                raise DeploymentTransportCancelled(finish("rpc_cancelled")) from None
            reason = "deadline_expired" if timeout_scope.expired() or loop.time() >= deadline else "rpc_exception"
            raise DeploymentTransportError(reason, finish(reason)) from None
        cancelled = bool(task.cancelling())
        expired = timeout_scope.expired() or loop.time() >= deadline
        # Preserve a bounded ACK even if cancellation/deadline was suppressed.
        # These classifications take priority over malformed-ACK diagnostics.
        if cancelled or expired:
            size = response.ByteSize() if type(response) is response_type else None
            raw = response.SerializeToString() if size is not None and size <= MAX_RESPONSE_BYTES else None
            if cancelled:
                raise DeploymentTransportCancelled(finish("rpc_cancelled", raw, size)) from None
            raise DeploymentTransportError("deadline_expired", finish("deadline_expired", raw, size))
        if type(response) is not response_type:
            raise DeploymentTransportError("response_type", finish("response_type"))
        size = response.ByteSize()
        if size > MAX_RESPONSE_BYTES:
            raise DeploymentTransportError("response_size", finish("response_size", size=size))
        raw = response.SerializeToString()
        try:
            self._check_client()
        except Exception:
            raise DeploymentTransportError("late_client_change", finish("late_client_change", raw, size)) from None
        reason = _ack_policy(name, request, response)
        if reason is None:
            reason = self._graph_ack(name, response)
        if reason:
            raise DeploymentTransportError(reason, finish(reason, raw, size))
        finish("bounded_response_received", raw, size)
        return response
