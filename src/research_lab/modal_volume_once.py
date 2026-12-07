"""Prospective pinned Modal volume RPCs; no client discovery or effect authority.

Caller durably owns each operation before sending and serializes volume access.
Reload can commit local changes: it is not a read-only observer. Fresh-reader
mount qualification and byte verification are required separately. No SDK
convenience commit/reload, implicit follow-up, retry or volume creation.
"""
import asyncio
from dataclasses import dataclass, field
import hashlib

from .contracts import require
from .modal_rpc import _sdk, _id, _timeout


@dataclass(frozen=True)
class VolumeReceipt:
    operation: str
    volume_id: str
    request_sha256: str
    state: str
    reason: str
    skip_reload: bool | None = None
    private_response: bytes | None = field(default=None, repr=False)
    checkpoint_verified: bool = False


class VolumeCancelled(asyncio.CancelledError):
    def __init__(self, receipt):
        super().__init__("Volume operation cancelled; outcome unknown, reconcile before another effect")
        self.receipt = receipt


def prepare_volume_request(operation, volume_id):
    api = _sdk()
    require(operation in ("commit", "reload"), "Unsupported volume operation")
    cls = api.VolumeCommitRequest if operation == "commit" else api.VolumeReloadRequest
    return cls(volume_id=_id(volume_id, "vo")).SerializeToString(deterministic=True)


async def send_volume_once(client, operation, prepared_request, *, timeout_seconds):
    """One caller-authenticated RPC. Unknown outcomes retain their obligation.

    Response bytes are private protobuf receipts, not original wire attestation.
    The transport itself has no persistent deduplication; calling again can have
    another effect. External admission/reservation must precede this function.
    """
    api = _sdk()
    timeout = _timeout(timeout_seconds)
    require(type(operation) is str and operation in ("commit", "reload"), "Unsupported volume operation")
    require(type(prepared_request) is bytes and 0 < len(prepared_request) <= 512, "Invalid prepared request")
    cls = api.VolumeCommitRequest if operation == "commit" else api.VolumeReloadRequest
    request = cls.FromString(prepared_request)
    require(prepare_volume_request(operation, request.volume_id) == prepared_request,
            "Request is not exact canonical volume operation")
    sha = hashlib.sha256(prepared_request).hexdigest()
    def receipt(state, reason, **kwargs):
        return VolumeReceipt(operation, request.volume_id, sha, state, reason, **kwargs)
    method = client.stub.VolumeCommit if operation == "commit" else client.stub.VolumeReload
    try:
        response = await method(request, retry=None, timeout=timeout)
        from google.protobuf.empty_pb2 import Empty
        expected = api.VolumeCommitResponse if operation == "commit" else Empty
        require(type(response) is expected, "Unexpected volume response type")
        raw = response.SerializeToString()
        require(len(raw) <= 65536, "Volume response exceeds bound")
    except asyncio.CancelledError:
        raise VolumeCancelled(receipt("unknown", "cancelled")) from None
    except Exception:
        return receipt("unknown", "rpc_or_response_error")
    return receipt("acknowledged", "provider_response", private_response=raw,
                   skip_reload=response.skip_reload if operation == "commit" else None)
