"""Primitive-only CBOR wire for a fixed Modal worker(bytes) -> bytes.

Modal 1.4.2 supports CBOR arguments and same-format successful returns. The
adapter MUST explicitly qualify that format at deployment, request CBOR, and
check successful output status/data_format before decoding. No pickle fallback,
generic CBOR object decoder, provider authority, artifact acceptance or dispatch
permission is supplied by this module. Errors/exception payloads stay opaque.
"""
from __future__ import annotations

from .contracts import ContractError

MAX_WIRE_PAYLOAD = 1024 * 1024


def encode_bytes(value: bytes) -> bytes:
    """Canonical definite-length major-type2 only."""
    if type(value) is not bytes or len(value) > MAX_WIRE_PAYLOAD:
        raise ContractError("Modal wire requires bounded bytes")
    size = len(value)
    if size < 24:
        header = bytes([0x40 + size])
    elif size < 256:
        header = b"\x58" + size.to_bytes(1, "big")
    elif size < 65536:
        header = b"\x59" + size.to_bytes(2, "big")
    else:
        header = b"\x5a" + size.to_bytes(4, "big")
    return header + value


def encode_arguments(request_bytes: bytes) -> bytes:
    """Encode ((request_bytes,), {}) as Modal's (args, kwargs) CBOR pair.

The request must already be owned, validated and hash-bound by the coordinator.
This deliberately cannot encode arbitrary Python objects or caller arguments.
"""
    return b"\x82\x81" + encode_bytes(request_bytes) + b"\xa0"


def decode_return_bytes(blob: bytes) -> bytes:
    """Extract one canonical bytes value; reject tags, containers and trailing data."""
    if type(blob) is not bytes or not blob or len(blob) > MAX_WIRE_PAYLOAD + 9:
        raise ContractError("Modal return envelope is not bounded bytes")
    first = blob[0]
    if first >> 5 != 2:
        raise ContractError("Modal return must be a CBOR byte string")
    extra = first & 31
    if extra < 24:
        size, offset = extra, 1
    elif extra in (24, 25, 26, 27):
        width = 1 << (extra - 24)
        offset = 1 + width
        if len(blob) < offset:
            raise ContractError("Truncated Modal return length")
        size = int.from_bytes(blob[1:offset], "big")
    else:
        raise ContractError("Indefinite or reserved CBOR is not supported")
    if size > MAX_WIRE_PAYLOAD or len(blob) != offset + size:
        raise ContractError("Modal return length mismatch or bound exceeded")
    payload = blob[offset:]
    if encode_bytes(payload) != blob:
        raise ContractError("Noncanonical Modal return length")
    return payload
