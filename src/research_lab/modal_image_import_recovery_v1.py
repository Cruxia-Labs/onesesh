"""Fixed app-ACK continuation: three unary calls and one optional stream.

No AppGetOrCreate, SDK graph hydration, credential discovery or durable grant.
The separate Runtime adapter supplies custody and a synchronous before-call gate.
"""
from __future__ import annotations

import asyncio
import hashlib

from . import modal_image_import as prior

UNARY = prior.UNARY[1:]
_ENTER = prior.ModalImageImportTransport._enter
_REQUEST = prior.ModalImageImportTransport._request


class RecoveryTransport(prior.ModalImageImportTransport):
    def __init__(self, client):
        super().__init__(client, timeout_seconds=60, stream_seconds=60)
        self._before_call = None

    def _enter(self, name, request, seconds):
        prior._need(name in (*UNARY, prior.STREAM) and callable(self._before_call), "recovery_closed_profile")
        self._before_call()  # Synchronous current Runtime gate; no lock survives return.
        return _ENTER(self, name, request, seconds)

    def _request(self, name, request):
        prior._need(name in UNARY, "app_creation_excluded")
        return _REQUEST(self, name, request)


def _fresh(transport, before_call):
    prior._need(type(transport) is RecoveryTransport and callable(before_call)
        and transport._before_call is None and transport._mode is None and not transport.receipts and not transport.unknown
        and transport._timeout == transport._stream_seconds == 60,
        "fresh_recovery_transport")
    transport._check()


async def continue_import(config, app_id, *, transport, before_call):
    prior._validate(config)
    prior._need(config.expected_app_id == app_id and not config.create_if_missing, "retained_app_required")
    prior._public_settings(config.environment_name)
    _fresh(transport, before_call)
    transport._claim("import", config)
    transport._before_call = before_call
    transport._app = app_id  # Validated historical identity, not a fabricated new ACK.
    a = transport._api
    try:
        await transport._unary("SecretGetOrCreate", a.SecretGetOrCreateRequest(app_id=app_id,
            environment_name=config.environment_name, object_creation_type=a.OBJECT_CREATION_TYPE_ANONYMOUS_OWNED_BY_APP,
            env_dict={"REGISTRY_USERNAME": "AWS", "REGISTRY_PASSWORD": config.registry_password}), 60)
        await transport._unary("EnvironmentGetOrCreate", a.EnvironmentGetOrCreateRequest(deployment_name=config.environment_name), 60)
        await transport._unary("ImageGetOrCreate", prior._image_request(a, app_id, config.registry_image, transport._secret), 60)
        if transport._status is None:
            async for _ in transport._stream(a.ImageJoinStreamingRequest(image_id=transport._image, timeout=55)):
                pass
        prior._need(not transport.unknown and transport._status == a.GenericResult.GENERIC_STATUS_SUCCESS,
                    "recovered_import_incomplete")
        return transport.observation
    except BaseException:
        transport._unknown = True
        raise


async def observe_image(creation, *, transport, before_call):
    """Only the original recovered create ACK chooses the image; no new creation."""
    _fresh(transport, before_call)
    prior._need(type(creation) is prior.ImageImportReceipt and creation.method == "ImageGetOrCreate"
        and creation.state == "received" and creation.reason == "response_received" and creation.wire_attempted
        and len(creation.responses) == 1 and len(creation.request_bytes) <= prior.MAX_REQUEST
        and len(creation.responses[0]) <= prior.MAX_RESPONSE
        and hashlib.sha256(creation.request_bytes).hexdigest() == creation.request_sha256, "original_recovery_create")
    a = transport._api
    request = a.ImageGetOrCreateRequest.FromString(creation.request_bytes)
    response = a.ImageGetOrCreateResponse.FromString(creation.responses[0])
    commands = list(request.image.dockerfile_commands)
    secret = request.image.image_registry_config.secret_id
    prior._need(len(commands) == 1 and commands[0].startswith("FROM ") and prior._registry(commands[0][5:])
        and prior._id(secret, "st") and prior._id(request.app_id, "ap") and prior._id(response.image_id, "im")
        and creation.request_bytes == prior._image_request(a, request.app_id, commands[0][5:], secret).SerializeToString(deterministic=True),
        "exact_recovery_create")
    transport._claim("observe")
    transport._before_call = before_call
    transport._app, transport._image = request.app_id, response.image_id
    transport._result(response)
    if transport._status is None:
        async for _ in transport._stream(a.ImageJoinStreamingRequest(image_id=response.image_id, timeout=55)):
            pass
    return transport.observation
