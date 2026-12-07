"""Fixed public-SDK registry import, not durable authority or image qualification.

No import-time SDK/client/credential discovery. Private bounded receipts contain
secrets and logs; callers retain them in finally. One-use process-local custody
does not authorize recovery, repeat creation, settlement or scientific claims.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
import hashlib
import os
import re
import threading
import time

from .contracts import ContractError
from .modal_rpc import _sdk, _timeout, ModalCompatibilityError

UNARY = ("AppGetOrCreate", "SecretGetOrCreate", "EnvironmentGetOrCreate", "ImageGetOrCreate")
STREAM = "ImageJoinStreaming"
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 1024 * 1024
MAX_CAPTURE = 8 * 1024 * 1024
MAX_MESSAGES = 64
MAX_PHASE_SECONDS = 300


class ImageImportError(ContractError):
    def __init__(self, reason):
        super().__init__("Fixed Modal image operation refused or incomplete: " + reason)


@dataclass(frozen=True, slots=True)
class ImageImportConfig:
    app_name: str
    environment_name: str
    registry_image: str
    registry_password: str = field(repr=False)
    expected_app_id: str | None = None
    create_if_missing: bool = False


@dataclass(frozen=True, slots=True)
class ImageImportReceipt:
    ordinal: int
    method: str
    request_sha256: str
    request_bytes: bytes = field(repr=False)
    responses: tuple[bytes, ...] = field(default=(), repr=False)
    state: str = "unknown"
    reason: str = "in_flight"
    stream_complete: bool = False
    elapsed_seconds: float = 0.0
    wire_attempted: bool = False


@dataclass(frozen=True, slots=True)
class ImageImportObservation:
    app_id: str | None
    image_id: str
    provider_status: int | None
    stream_complete: bool
    observation_complete: bool
    receipt_ordinals: tuple[int, ...]
    image_qualified: bool = False
    cost_known: bool = False
    dispatch_authorized: bool = False


def _need(condition, reason):
    if not condition:
        raise ImageImportError(reason)


def _id(value, prefix):
    return type(value) is str and re.fullmatch(prefix + r"-[A-Za-z0-9_-]{1,120}", value) is not None


def _registry(value):
    return type(value) is str and len(value) <= 512 and re.fullmatch(
        r"[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/"
        r"[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}", value) is not None


def _image_request(api, app_id, registry_image, secret_id):
    return api.ImageGetOrCreateRequest(app_id=app_id, builder_version="2025.06",
        namespace=api.DEPLOYMENT_NAMESPACE_WORKSPACE,
        image=api.Image(dockerfile_commands=["FROM " + registry_image], gpu_config=api.GPUConfig(),
            image_registry_config=api.ImageRegistryConfig(
                registry_auth_type=api.REGISTRY_AUTH_TYPE_STATIC_CREDS, secret_id=secret_id)))


def _validate(config):
    _need(type(config) is ImageImportConfig, "config_type")
    _need(all(type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", v)
              for v in (config.app_name, config.environment_name)), "explicit_names")
    _need(_registry(config.registry_image), "exact_ecr_digest")
    _need(type(config.registry_password) is str and 16 <= len(config.registry_password) <= 16384
          and all(33 <= ord(c) <= 126 for c in config.registry_password), "private_registry_password")
    _need(type(config.create_if_missing) is bool and
          ((config.create_if_missing and config.expected_app_id is None)
           or (not config.create_if_missing and _id(config.expected_app_id, "ap"))), "explicit_app_creation_or_identity")


def _public_settings(environment):
    # Read only required keys; do not mutate SDK global settings or caches.
    from modal.config import config
    from modal.environments import ENVIRONMENT_CACHE
    from modal._output.manager import OutputManager
    _need(config.get("image_builder_version") == "2025.06"
          and not config.get("force_build") and not config.get("ignore_cache")
          and config.get("function_runtime") in (None, "") and not config.get("function_runtime_debug")
          and os.environ.get("MODAL_IMAGE_ALLOW_GLOBAL_DEPLOYMENT") != "1", "explicit_from_only_settings")
    _need(not OutputManager.get().is_enabled, "sdk_output_must_be_disabled")
    _need(environment not in ENVIRONMENT_CACHE, "fresh_environment_context_required")


class _Method:
    def __init__(self, owner, name):
        self.owner, self.name = owner, name

    async def __call__(self, request, *, retry=None, timeout=None, metadata=None):
        _need(metadata is None, "caller_metadata_excluded")
        return await self.owner._unary(self.name, request, timeout)

    def unary_stream(self, request, metadata=None):
        _need(self.name == STREAM and metadata is None, "stream_profile")
        return self.owner._stream(request)


class _Stub:
    def __init__(self, owner):
        self.owner = owner
        self.methods = {name: _Method(owner, name) for name in (*UNARY, STREAM)}

    def __getattr__(self, name):
        if name not in self.methods:
            self.owner._unknown = True
            raise ImageImportError("rpc_outside_profile")
        return self.methods[name]


class _Facade:
    def __init__(self, owner):
        self.owner, self.stub = owner, _Stub(owner)

    @property
    def _snapshotted(self):
        self.owner._check()
        return False


class ModalImageImportTransport:
    """Fresh scalar graph only; one stream per instance, never an automatic resend.

    The injected authenticated client and its loop/account are trusted operator
    boundaries. No registry credential discovery occurs. Raw receipt bytes are
    protobuf reserialization, not original HTTP/2 ordering or OCI attestation.
    """
    def __init__(self, client, *, timeout_seconds=30, stream_seconds=60):
        self._api = _sdk()
        from google.protobuf.message_factory import GetMessageClass
        from modal._grpc_client import UnaryUnaryWrapper, UnaryStreamWrapper
        self._client, self._stub = client, client.stub
        self._unary_type, self._stream_type = UnaryUnaryWrapper, UnaryStreamWrapper
        self._pins = (UnaryUnaryWrapper.__call__, UnaryUnaryWrapper.direct, UnaryStreamWrapper.unary_stream)
        methods = self._api.DESCRIPTOR.services_by_name["ModalClient"].methods_by_name
        self._types = {n: (GetMessageClass(methods[n].input_type), GetMessageClass(methods[n].output_type))
                       for n in (*UNARY, STREAM)}
        self._methods = {n: getattr(self._stub, n) for n in self._types}
        self._routes = {n: (m.server_url, m.wrapped_method) for n, m in self._methods.items()}
        self._timeout, self._stream_seconds = _timeout(timeout_seconds), _timeout(stream_seconds)
        self._pid, self._loop, self._started = os.getpid(), None, time.monotonic()
        self._lock = threading.Lock()
        self._mode, self._config, self._app, self._secret, self._image = None, None, None, None, None
        self._seen, self._receipts, self._bytes, self._unknown = set(), [], 0, False
        self._status, self._terminal, self._cursor, self._stream_complete = None, None, "", False
        self._facade = _Facade(self)
        self._check()

    @property
    def receipts(self):
        return tuple(self._receipts)

    @property
    def unknown(self):
        return self._unknown

    @property
    def observation(self):
        if self._image is None:
            return None
        return ImageImportObservation(self._app, self._image, self._status, self._stream_complete,
            not self._unknown and self._status is not None, tuple(range(len(self._receipts))))

    def _check(self):
        _need(os.getpid() == self._pid and getattr(self._client, "_snapshotted", None) is False
              and getattr(self._client, "_owner_pid", self._pid) in (None, self._pid)
              and not getattr(self._client, "_closed", False) and self._client.stub is self._stub,
              "client_owner_changed")
        _need(self._pins == (self._unary_type.__call__, self._unary_type.direct, self._stream_type.unary_stream),
              "sdk_wrapper_changed")
        for n, m in self._methods.items():
            _need(type(m) is (self._stream_type if n == STREAM else self._unary_type)
                  and getattr(self._stub, n) is m and m.client is self._client
                  and m.server_url == self._routes[n][0] and m.wrapped_method is self._routes[n][1]
                  and m.name == "/modal.client.ModalClient/" + n, "rpc_owner_changed")

    def _claim(self, mode, config=None):
        self._check()
        with self._lock:
            _need(self._mode is None and not self._receipts and not self._unknown, "already_used")
            self._mode, self._config = mode, config

    def _enter(self, name, request, seconds):
        self._check()
        loop = asyncio.get_running_loop()
        if self._loop is None:
            self._loop = loop
        _need(self._loop is loop and asyncio.current_task() is not None
              and not asyncio.current_task().cancelling(), "loop_or_cancellation")
        _need(self._mode is not None and not self._unknown and name not in self._seen, "unknown_or_repeat")
        _need(type(request) is self._types[name][0] and request.ByteSize() <= MAX_REQUEST, "request_bound")
        raw = request.SerializeToString(deterministic=True)
        _need(self._bytes + len(raw) + MAX_RESPONSE <= MAX_CAPTURE, "capture_bound")
        remaining = MAX_PHASE_SECONDS - (time.monotonic() - self._started)
        _need(remaining > 0, "phase_deadline")
        self._seen.add(name)
        receipt = ImageImportReceipt(len(self._receipts), name, hashlib.sha256(raw).hexdigest(), raw)
        self._receipts.append(receipt)
        self._bytes += len(raw)
        return self._types[name][0].FromString(raw), receipt.ordinal, min(seconds, remaining)

    def _finish(self, index, reason, started, *, complete=False):
        valid = reason in {"response_received", "stream_finished"}
        self._receipts[index] = replace(self._receipts[index], state="received" if valid else "unknown",
            reason=reason, stream_complete=complete, elapsed_seconds=time.monotonic() - started)
        self._unknown |= not valid

    def _capture(self, index, response):
        n = self._receipts[index].method
        _need(type(response) is self._types[n][1] and response.ByteSize() <= MAX_RESPONSE, "response_bound")
        raw = response.SerializeToString()
        receipt = self._receipts[index]
        _need(len(receipt.responses) < MAX_MESSAGES and self._bytes + len(raw) <= MAX_CAPTURE, "capture_bound")
        self._bytes += len(raw)
        self._receipts[index] = replace(receipt, responses=(*receipt.responses, raw))

    def _request(self, name, request):
        a, c = self._api, self._config
        _need(self._mode == "import" and c is not None, "unary_outside_import")
        if name == "AppGetOrCreate":
            expected = a.AppGetOrCreateRequest(app_name=c.app_name, environment_name=c.environment_name,
                object_creation_type=a.OBJECT_CREATION_TYPE_CREATE_IF_MISSING if c.create_if_missing else 0)
        elif name == "SecretGetOrCreate":
            _need(self._app is not None, "app_not_bound")
            expected = a.SecretGetOrCreateRequest(app_id=self._app, environment_name=c.environment_name,
                object_creation_type=a.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP,
                env_dict={"REGISTRY_USERNAME": "AWS", "REGISTRY_PASSWORD": c.registry_password})
        elif name == "EnvironmentGetOrCreate":
            _need(self._app is not None, "app_not_bound")
            expected = a.EnvironmentGetOrCreateRequest(deployment_name=c.environment_name)
        else:
            _need(self._app is not None and self._secret is not None and "EnvironmentGetOrCreate" in self._seen,
                  "import_dependencies_missing")
            expected = _image_request(a, self._app, c.registry_image, self._secret)
        _need(request.SerializeToString(deterministic=True) == expected.SerializeToString(deterministic=True),
              "request_profile_changed")

    def _result(self, response):
        status = response.result.status
        _need(status in (0, self._api.GenericResult.GENERIC_STATUS_SUCCESS,
                        self._api.GenericResult.GENERIC_STATUS_FAILURE,
                        self._api.GenericResult.GENERIC_STATUS_TERMINATED,
                        self._api.GenericResult.GENERIC_STATUS_TIMEOUT), "unknown_build_status")
        if status:
            terminal = response.result.SerializeToString(deterministic=True)
            _need(self._terminal is None or self._terminal == terminal, "conflicting_build_result")
            if status == self._api.GenericResult.GENERIC_STATUS_SUCCESS:
                _need(response.HasField("metadata") and response.metadata.image_builder_version == "2025.06",
                      "builder_metadata_mismatch")
            self._terminal, self._status = terminal, status

    def _ack(self, name, response):
        if name == "AppGetOrCreate":
            _need(_id(response.app_id, "ap") and (self._config.expected_app_id is None
                  or response.app_id == self._config.expected_app_id), "app_identity_mismatch")
            self._app = response.app_id
        elif name == "SecretGetOrCreate":
            _need(_id(response.secret_id, "st"), "secret_identity_missing")
            self._secret = response.secret_id
        elif name == "EnvironmentGetOrCreate":
            _need(_id(response.environment_id, "en"), "environment_identity_missing")
        else:
            _need(_id(response.image_id, "im"), "image_identity_missing")
            self._image = response.image_id
            self._result(response)

    def _scrub(self, response):
        clean = type(response).FromString(response.SerializeToString())
        if "result" in clean.DESCRIPTOR.fields_by_name:
            status = clean.result.status
            clean.result.Clear()
            clean.result.status = status
        if "task_logs" in clean.DESCRIPTOR.fields_by_name:
            del clean.task_logs[:]
        return clean

    async def _unary(self, name, request, caller_timeout):
        request, index, seconds = self._enter(name, request,
            min(self._timeout, _timeout(caller_timeout)) if caller_timeout is not None else self._timeout)
        started = time.monotonic()
        scope = asyncio.timeout(seconds)
        task = asyncio.current_task()
        try:
            self._request(name, request)
            async with scope:
                self._receipts[index] = replace(self._receipts[index], wire_attempted=True)
                response = await self._methods[name](request, retry=None, timeout=seconds)
            self._capture(index, response)
            if task.cancelling():
                raise asyncio.CancelledError()
            _need(not scope.expired() and time.monotonic() - started < seconds, "rpc_deadline")
            self._check()
            self._ack(name, response)
        except asyncio.CancelledError:
            self._finish(index, "cancelled", started)
            raise
        except Exception:
            # Capture/type/size validation and an injected replacement exception
            # cannot erase an already pending external cancellation. Any valid
            # bounded response was captured above; rejected bytes stay rejected.
            if task.cancelling():
                self._finish(index, "cancelled", started)
                raise asyncio.CancelledError() from None
            self._finish(index, "refused_or_unknown", started)
            raise ImageImportError("rpc_refused_or_unknown") from None
        self._finish(index, "response_received", started)
        return self._scrub(response)

    async def _stream(self, request):
        request, index, seconds = self._enter(STREAM, request, self._stream_seconds)
        started = time.monotonic()
        scope, task = asyncio.timeout(seconds), asyncio.current_task()
        stream, primary_error = None, None
        try:
            expected = self._api.ImageJoinStreamingRequest(image_id=self._image or "", timeout=55,
                                                          last_entry_id=self._cursor)
            _need(self._image is not None and self._status is None
                  and request.SerializeToString(deterministic=True) == expected.SerializeToString(deterministic=True),
                  "existing_image_stream_binding")
            stream = self._methods[STREAM].unary_stream(request)
            async with scope:
                self._receipts[index] = replace(self._receipts[index], wire_attempted=True)
                async for response in stream:
                    self._capture(index, response)
                    if task.cancelling():
                        raise asyncio.CancelledError()
                    _need(not scope.expired() and time.monotonic() - started < seconds, "stream_deadline")
                    self._check()
                    _need(len(response.entry_id) <= 256, "stream_cursor_bound")
                    self._cursor = response.entry_id or self._cursor
                    self._result(response)
                    yield self._scrub(response)
            if task.cancelling():
                raise asyncio.CancelledError()
            _need(not scope.expired() and time.monotonic() - started < seconds, "stream_deadline")
            self._check()
        except BaseException as error:
            primary_error = error
            self._finish(index, "stream_incomplete", started)
            if isinstance(error, (asyncio.CancelledError, GeneratorExit, KeyboardInterrupt, SystemExit)):
                raise
            if task.cancelling():
                primary_error = asyncio.CancelledError()
                raise primary_error from None
            raise ImageImportError("stream_incomplete") from None
        finally:
            if stream is not None:
                try:
                    await stream.aclose()
                except BaseException as cleanup_error:
                    self._finish(index, "stream_cleanup_incomplete", started)
                    if primary_error is None:
                        if isinstance(cleanup_error, (asyncio.CancelledError, GeneratorExit,
                                                      KeyboardInterrupt, SystemExit)):
                            raise
                        if task.cancelling():
                            raise asyncio.CancelledError() from None
                        raise ImageImportError("stream_cleanup_incomplete") from None
        self._stream_complete = True
        self._finish(index, "stream_finished", started, complete=True)


async def import_registry_image(config: ImageImportConfig, *, transport: ModalImageImportTransport):
    """One fresh public graph; caller must retain transport.receipts in finally."""
    _validate(config)
    _need(type(transport) is ModalImageImportTransport, "exact_transport")
    _sdk()
    _public_settings(config.environment_name)
    transport._claim("import", config)
    try:
        import modal
        app = await modal.App.lookup.aio(config.app_name, client=transport._facade,
            environment_name=config.environment_name, create_if_missing=config.create_if_missing)
        image = modal.Image.from_registry(config.registry_image,
            secret=modal.Secret.from_dict({"REGISTRY_USERNAME": "AWS", "REGISTRY_PASSWORD": config.registry_password}),
            setup_dockerfile_commands=[], add_python=None, force_build=False)
        await image.build.aio(app)
        _need(not transport.unknown and transport._status == transport._api.GenericResult.GENERIC_STATUS_SUCCESS
              and image.object_id == transport._image and app.app_id == transport._app, "build_result_binding")
        return transport.observation
    except asyncio.CancelledError:
        transport._unknown = True
        raise
    except Exception:
        transport._unknown = True
        raise ImageImportError("import_not_completed_inspect_private_receipts") from None


async def observe_existing_image(creation: ImageImportReceipt, *, transport: ModalImageImportTransport):
    """Read only the image bound by an earlier private create receipt; no resend.

    Receipt custody/authority remains the caller's responsibility. This is not a
    persisted Runtime join or a claim that callers cannot fabricate a receipt.
    """
    _need(type(transport) is ModalImageImportTransport and type(creation) is ImageImportReceipt
          and creation.method == "ImageGetOrCreate" and type(creation.request_bytes) is bytes
          and creation.wire_attempted is True and type(creation.responses) is tuple
          and len(creation.request_bytes) <= MAX_REQUEST and len(creation.responses) == 1
          and type(creation.responses[0]) is bytes and len(creation.responses[0]) <= MAX_RESPONSE
          and hashlib.sha256(creation.request_bytes).hexdigest() == creation.request_sha256, "original_create_receipt")
    a = transport._api
    try:
        request = a.ImageGetOrCreateRequest.FromString(creation.request_bytes)
        response = a.ImageGetOrCreateResponse.FromString(creation.responses[0])
    except Exception:
        raise ImageImportError("original_create_protobuf") from None
    _need(_id(response.image_id, "im") and _id(request.app_id, "ap") and request.builder_version == "2025.06"
          and request.SerializeToString(deterministic=True) == creation.request_bytes, "original_create_identity")
    commands = list(request.image.dockerfile_commands)
    secret_id = request.image.image_registry_config.secret_id
    _need(len(commands) == 1 and commands[0].startswith("FROM ") and _registry(commands[0][5:])
          and _id(secret_id, "st"), "original_from_only_recipe")
    _need(_image_request(a, request.app_id, commands[0][5:], secret_id).SerializeToString(deterministic=True)
          == creation.request_bytes, "original_from_only_request")
    transport._claim("observe")
    transport._image, transport._app = response.image_id, request.app_id
    transport._result(response)
    if transport._status is None:
        async for _ in transport._stream(a.ImageJoinStreamingRequest(image_id=response.image_id, timeout=55)):
            pass
    return transport.observation
