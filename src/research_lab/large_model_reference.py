"""Prospective metadata-only references for backend-held checkpoints.

Validation is not proof of publication, custody, loading, or paid eligibility.
An authenticated worker must verify bytes and a separate admission path must
bind its receipt. This module performs no IO and changes no existing transport.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re

from .contracts import canonical_json, digest, require, require_digest

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_ROLES = {"model", "optimizer", "rng", "sampler", "manifest"}


@dataclass(frozen=True)
class CheckpointObject:
    role: str
    sha256: str
    size_bytes: int

    @property
    def relative_path(self) -> str:
        return f"objects/sha256/{self.sha256[:2]}/{self.sha256}"


@dataclass(frozen=True)
class BackendCheckpointReference:
    checkpoint_format: str
    volume: str
    execution_id: str
    attempt_id: str
    runtime_sha256: str
    plan_sha256: str
    parent_sha256: str
    data_sha256: str
    completed_updates: int
    objects: tuple[CheckpointObject, ...]

    @property
    def id(self) -> str:
        return "backend_checkpoint_" + digest(self)

    @property
    def document(self) -> dict:
        value = asdict(self)
        value["schema"] = value.pop("checkpoint_format")
        value["backend"] = "modal-volume"
        value["objects"] = [asdict(obj) for obj in self.objects]
        return value


def validate_reference(value: object, *, expected_context: dict,
                       max_total_bytes: int) -> BackendCheckpointReference:
    """Check an untrusted, already JSON-decoded reference against caller pins.

    Caller must reject duplicate JSON keys at the decoding boundary. No locator
    is accepted from a worker: paths are derived exclusively from SHA-256. The
    expected context must originate from the authorized execution, not its result.
    Multiple model shards are allowed; each other role has exactly one object.
    All roles are private model material, never investigator-visible evidence.
    """
    context_fields = {"volume", "execution_id", "attempt_id", "runtime_sha256",
                      "plan_sha256", "parent_sha256", "data_sha256"}
    require(type(expected_context) is dict and set(expected_context) == context_fields,
            "Exact trusted context required")
    require(type(value) is dict and set(value) == context_fields | {
        "schema", "backend", "completed_updates", "objects"}, "Invalid reference fields")
    joint = value["schema"] == "backend-checkpoint-joint/1"
    require(value["schema"] in {"backend-checkpoint/1", "backend-checkpoint-joint/1"} and
            value["backend"] == "modal-volume", "Unsupported reference route")
    for name in context_fields:
        actual, expected = value[name], expected_context[name]
        require(type(actual) is str and type(expected) is str and actual == expected,
                f"Context mismatch: {name}")
        if name.endswith("sha256"):
            require_digest(actual)
        else:
            require(_ID.fullmatch(actual) is not None, f"Invalid identifier: {name}")
    require(type(max_total_bytes) is int and max_total_bytes > 0, "Invalid size envelope")
    updates = value["completed_updates"]
    require(type(updates) is int and 0 <= updates < 2**63, "Invalid update boundary")
    rows = value["objects"]
    require(type(rows) is list and (len(rows) == 2 if joint else 5 <= len(rows) <= 64), "Invalid object count")
    objects = []
    seen = set()
    roles = []
    total = 0
    for row in rows:
        require(type(row) is dict and set(row) == {"role", "sha256", "size_bytes"},
                "Invalid object fields")
        role, sha, size = row["role"], row["sha256"], row["size_bytes"]
        require(type(role) is str and role in ({"payload", "manifest"} if joint else _ROLES), "Invalid object role")
        require_digest(sha)
        require(type(size) is int and 0 < size <= max_total_bytes, "Invalid object size")
        require(sha not in seen, "Duplicate object digest")
        seen.add(sha)
        roles.append(role)
        total += size
        require(total <= max_total_bytes, "Checkpoint exceeds size envelope")
        objects.append(CheckpointObject(role, sha, size))
    require((sorted(roles) == ["manifest", "payload"]) if joint else
            (roles.count("model") >= 1 and all(roles.count(r) == 1
            for r in _ROLES - {"model"})), "Incomplete checkpoint roles")
    require(len(canonical_json(value)) <= 32768, "Reference metadata too large")
    return BackendCheckpointReference(checkpoint_format=value["schema"], **expected_context, completed_updates=updates,
        objects=tuple(sorted(objects, key=lambda obj: (obj.role, obj.sha256))))
