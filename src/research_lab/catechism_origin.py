"""Stable Codex bridge identifiers shared by intake, capture and receipt lookup."""

import hashlib
import re
from uuid import UUID

from .rust_client_v1 import canonical_bytes


def _name(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,120}", value):
        raise ValueError("Invalid origin or artifact identifier")
    return value


def _id(kind: str, *parts: str) -> str:
    digest = hashlib.sha256(canonical_bytes(["catechism-codex/1", kind, *parts])).hexdigest()
    return f"cx-{kind}-{digest}"


def session_id(generation: str, host: str, thread: str) -> str:
    if str(UUID(thread)) != thread:
        raise ValueError("Expected the canonical UUID of the originating chat")
    return _id("session", _name(generation), _name(host), thread)
