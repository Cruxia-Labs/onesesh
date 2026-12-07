"""Portable instrument descriptions, not execution or qualification authority.

Import performs no I/O. ``catalog`` reads only three fixed local source files,
bounded to 2 MiB each; it never imports checkers or opens lab state.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import math
from pathlib import Path
import re


@dataclass(frozen=True)
class Instrument:
    instrument_id: str
    checker_id: str
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    applicability: str
    limitations: tuple[str, ...]
    readiness: str
    source_reference: str | None = None
    source_sha256: str | None = None
    source_status: str = "not_applicable"
    qualification_status: str = "unqualified"
    schema_version: int = 1

    def __post_init__(self):
        if self.schema_version != 1 or self.qualification_status != "unqualified":
            raise ValueError("Catalog descriptors cannot grant qualification")
        for value in (self.instrument_id, self.checker_id, self.applicability):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("Nonempty identities and applicability required")
        for values in (self.inputs, self.outputs, self.limitations):
            if (type(values) is not tuple or not values or
                    any(not isinstance(v, str) or not v.strip() for v in values) or
                    len(set(values)) != len(values)):
                raise ValueError("Nonempty unique immutable strings required")
        if self.readiness not in {"existing_adapter", "source_only", "prospective"}:
            raise ValueError("Unknown readiness")
        if self.source_status not in {"available", "unavailable", "external_not_packaged", "not_applicable"}:
            raise ValueError("Unknown source status")
        if self.source_reference is not None and (
            not isinstance(self.source_reference, str) or not self.source_reference or
            self.source_reference.startswith("/") or ".." in self.source_reference.split("/")
        ):
            raise ValueError("Source references must be portable logical identifiers")
        if self.source_status == "available":
            if (self.source_reference is None or not isinstance(self.source_sha256, str) or
                    not re.fullmatch(r"[0-9a-f]{64}", self.source_sha256)):
                raise ValueError("Available source requires an exact digest")
        elif self.source_sha256 is not None:
            raise ValueError("Unavailable sources cannot claim a digest")

    def record(self) -> dict:
        """Detached serializable view; editing it cannot alter this descriptor."""
        return asdict(self)


@dataclass(frozen=True)
class Measurement:
    """Explicit scalar observation; missing is never represented as zero.

    This record validates shape, not scientific provenance or metric correctness.
    """
    instrument_id: str
    metric: str
    status: str
    value: float | int | None
    evidence_refs: tuple[str, ...]
    reason: str | None = None

    def __post_init__(self):
        if any(not isinstance(v, str) or not v.strip() for v in (self.instrument_id, self.metric)):
            raise ValueError("Instrument and metric required")
        if type(self.evidence_refs) is not tuple or any(
            not isinstance(v, str) or not v.strip() for v in self.evidence_refs
        ):
            raise ValueError("Immutable evidence references required")
        if self.status == "observed":
            if (type(self.value) not in (int, float) or not math.isfinite(self.value) or
                    not self.evidence_refs or self.reason is not None):
                raise ValueError("Observed scalar needs finite value and evidence")
        elif self.status in {"unknown", "not_applicable"}:
            if self.value is not None or not isinstance(self.reason, str) or not self.reason.strip():
                raise ValueError("Unmeasured scalar needs null value and explanation")
        else:
            raise ValueError("Unknown measurement status")


def _source(filename: str) -> dict:
    # Only called with the fixed filenames below; no caller-selected filesystem roots.
    try:
        with Path(__file__).with_name(filename).open("rb") as stream:
            source = stream.read(2 * 1024 * 1024 + 1)
        if len(source) > 2 * 1024 * 1024:
            raise ValueError("Oversized source")
    except (OSError, ValueError):
        return dict(source_reference="research_lab/" + filename, source_status="unavailable")
    return dict(source_reference="research_lab/" + filename, source_status="available",
                source_sha256=hashlib.sha256(source).hexdigest())


def catalog() -> tuple[Instrument, ...]:
    """Read bounded local source identities, with no dataset/DB/provider access."""
    return (
        Instrument("tiny_evaluation_v1", "tiny_fp64_metrics_v1",
                   ("bound evaluation request", "raw prediction arrays", "oracle labels", "release identity"),
                   ("post_edit_mse", "addressed_mse", "unrelated_mse", "overall_mse"),
                   "Tiny revision evaluation with exact shapes, runtime and release bindings.",
                   ("Existing checker recomputes metrics, not model inference.",
                    "This descriptor does not qualify a release or prove learning.",
                    "Composition-specific metrics are outside this initial common metric inventory."),
                   "existing_adapter", **_source("evaluation_catalog.py")),
        Instrument("native_procedure_v1", "historical_fresh_procedure_scoring",
                   ("generated procedure", "declared task environment", "checker identity"),
                   ("procedure validity", "procedure execution correctness"),
                   "Historical native procedure tasks only; adapter unavailable in this package.",
                   ("Reference only: no historical import, execution or source qualification.",
                    "No claim of general procedure correctness."), "source_only",
                   "native-learning-cycle-20260925/fresh_procedure_scoring.py",
                   source_status="external_not_packaged"),
        Instrument("evidence_delivery_v1", "investigators_delivery_contract",
                   ("investigator session", "owned tool results", "delivery records"),
                   ("evidence exposure", "tool-result delivery"),
                   "Existing investigator records; no aggregate measurement adapter here.",
                   ("Delivery does not establish understanding or use.",
                    "Private continuation must not be exposed by a future projection."),
                   "source_only", **_source("investigators.py")),
        Instrument("execution_resources_v1", "runtime_accounting_contract",
                   ("execution records", "reservations", "settlement records"),
                   ("reservation_nano_usd", "settled_spend_nano_usd"),
                   "Existing coordinator accounting; descriptor does not open its ledger.",
                   ("Reservations are not invoices.", "Unknown settlement is not zero cost.",
                    "Stage timing and GPU utilization require separate instrumentation."),
                   "source_only", **_source("runtime.py")),
        Instrument("human_continuity_v1", "prospective_owner_observation",
                   ("owner observations", "bounded workflow episode", "measurement protocol"),
                   ("manual_interventions", "rebrief_seconds", "missed_obligations"),
                   "Prospective owner-use study; no automatic scoring implementation.",
                   ("No calibrated population inference.", "Missing observations remain unknown.",
                    "Owner judgment is distinct from mechanical execution evidence."), "prospective"),
    )


def validate_measurement(measurement: Measurement, instrument: Instrument) -> None:
    """Validate catalog membership without claiming verification of the value."""
    if measurement.instrument_id != instrument.instrument_id or measurement.metric not in instrument.outputs:
        raise ValueError("Measurement is not declared by this instrument")
