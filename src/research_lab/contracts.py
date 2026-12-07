"""Version-one scientific contracts. No provider, storage or historical imports.

IDs identify exact canonical specifications, not provider execution or attempts.
Money is integer nano-USD (1 dollar = 1_000_000_000 units).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields, is_dataclass
from enum import StrEnum
import hashlib
import json
import math
import re
from typing import Any, Mapping

SCHEMA_VERSION = 1
USD = 1_000_000_000
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ContractError(ValueError):
    """A scientific or operational contract failed before an effect."""


class Conflict(ContractError):
    """Expected state changed; inspect it rather than replaying an effect."""


def canonical_json(value: Any) -> bytes:
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def specification_id(value: Any) -> str:
    return "spec_" + digest(value)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)


def require_digest(value: str) -> None:
    require(isinstance(value, str) and SHA256.fullmatch(value) is not None,
            "Expected a lowercase SHA-256 digest")


def strict_fields(cls: type, value: Mapping[str, Any]) -> None:
    require(set(value) <= {f.name for f in fields(cls)},
            f"Unknown fields in {cls.__name__}")


class ExecutionStatus(StrEnum):
    QUEUED = "queued"
    DISPATCHING = "dispatching"
    RUNNING = "running"
    UNCERTAIN = "uncertain"
    COMPLETED = "completed"
    FAILED = "failed"
    REFUSED = "refused"
    CANCELLED_UNSENT = "cancelled_unsent"


class Visibility(StrEnum):
    EVIDENCE = "evidence"
    TRAINING = "training"
    DEVELOPMENT = "development"
    CONFIRMATION = "confirmation"
    PRIVATE_CONTINUATION = "private_continuation"
    MODEL = "model"


@dataclass(frozen=True)
class ArtifactRef:
    sha256: str
    size_bytes: int
    media_type: str
    visibility: Visibility = Visibility.EVIDENCE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_digest(self.sha256)
        require(type(self.size_bytes) is int and self.size_bytes >= 0, "Invalid artifact size")
        require(bool(self.media_type), "Artifact media type required")
        require(self.schema_version == SCHEMA_VERSION, "Unsupported artifact schema")
        object.__setattr__(self, "visibility", Visibility(self.visibility))


@dataclass(frozen=True)
class ResourceBounds:
    max_cost_nusd: int
    timeout_seconds: int
    cpu: int = 1
    memory_mib: int = 1024
    gpu: str | None = None

    def __post_init__(self) -> None:
        require(type(self.max_cost_nusd) is int and self.max_cost_nusd >= 0, "Invalid cost bound")
        for name in ("timeout_seconds", "cpu", "memory_mib"):
            value = getattr(self, name)
            require(type(value) is int and value > 0, f"Invalid resource bound: {name}")


@dataclass(frozen=True)
class ResearchIntervention:
    hypothesis_id: str
    evidence: tuple[ArtifactRef, ...]
    parent_model_id: str
    backend: str
    permitted_change: Mapping[str, Any]
    training_data: ArtifactRef
    objective: Mapping[str, Any]
    resources: ResourceBounds
    evaluation_spec_id: str
    runtime_digest: str
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require(self.schema_version == SCHEMA_VERSION, "Unsupported intervention schema")
        require(all((self.hypothesis_id, self.parent_model_id, self.backend,
                     self.evaluation_spec_id)), "Intervention identity is incomplete")
        require(self.training_data.visibility == Visibility.TRAINING, "Training data must have training scope")
        require(all(e.visibility in {Visibility.EVIDENCE, Visibility.DEVELOPMENT}
                    for e in self.evidence), "Intervention evidence contains restricted material")
        require_digest(self.runtime_digest)
        canonical_json(self)

    @property
    def id(self) -> str:
        return specification_id(self)


@dataclass(frozen=True)
class ModelArtifact:
    backend: str
    parents: tuple[str, ...]
    tensor_digest: str
    runtime_digest: str
    trainable_scope: tuple[str, ...]
    payload: ArtifactRef | None
    backend_reference: Mapping[str, Any] | None
    provenance: tuple[str, ...]
    verified_load_receipt: ArtifactRef | None = None
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require(self.schema_version == SCHEMA_VERSION and bool(self.backend), "Invalid model contract")
        require_digest(self.tensor_digest)
        require_digest(self.runtime_digest)
        require((self.payload is None) != (self.backend_reference is None), "Use exactly one model storage route")
        if self.payload:
            require(self.payload.visibility == Visibility.MODEL, "Model bytes must not be visible evidence")
        canonical_json(self)

    @property
    def id(self) -> str:
        return "model_" + digest(self)


@dataclass(frozen=True)
class TrainingCheckpoint:
    model_id: str
    backend: str
    intervention_id: str
    runtime_digest: str
    tensor_layout_digest: str
    training_data_digest: str
    completed_updates: int
    model_state: ArtifactRef
    optimizer_state: ArtifactRef
    rng_state: ArtifactRef
    sampler_state: ArtifactRef
    optimizer_policy: str = "continue"
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require(self.schema_version == SCHEMA_VERSION, "Unsupported checkpoint schema")
        require(type(self.completed_updates) is int and self.completed_updates >= 0, "Invalid update boundary")
        require(self.optimizer_policy in {"continue", "reset_for_new_intervention"}, "Invalid optimizer policy")
        for value in (self.runtime_digest, self.tensor_layout_digest, self.training_data_digest):
            require_digest(value)
        require(all(a.visibility == Visibility.MODEL for a in
                    (self.model_state, self.optimizer_state, self.rng_state, self.sampler_state)),
                "Checkpoint state must have model visibility")


@dataclass(frozen=True)
class EvaluationResult:
    execution_id: str
    model_id: str
    data: ArtifactRef
    checker_digest: str
    raw_outputs: ArtifactRef
    metrics: Mapping[str, float]
    failures: tuple[str, ...]
    limitations: tuple[str, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require(self.schema_version == SCHEMA_VERSION, "Unsupported evaluation schema")
        require_digest(self.checker_digest)
        require(bool(self.execution_id) and bool(self.model_id), "Evaluation identity is incomplete")
        require(all(type(v) in {int, float} and math.isfinite(v) for v in self.metrics.values()), "Non-finite evaluation metric")
        require(bool(self.limitations), "Evaluation must state claim limitations")


@dataclass(frozen=True)
class ScientificRecord:
    kind: str
    branch_id: str
    statement: str
    evidence: tuple[ArtifactRef, ...] = ()
    dependencies: tuple[str, ...] = ()
    revises: str | None = None
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require(self.schema_version == SCHEMA_VERSION, "Unsupported record schema")
        require(self.kind in {"observation", "hypothesis", "interpretation", "contradiction", "revision"}, "Unknown scientific record kind")
        require(bool(self.branch_id) and bool(self.statement.strip()), "Record needs branch and statement")
        require(all(a.visibility in {Visibility.EVIDENCE, Visibility.DEVELOPMENT}
                    for a in self.evidence), "Scientific record contains restricted evidence")
        require(self.kind != "revision" or self.revises is not None, "Revision must name its predecessor")

