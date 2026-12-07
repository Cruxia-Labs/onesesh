"""Immutable experience boundary, not a corpus generator or admission certificate.

Generators/checkers own semantic truth and semantic-equivalence grouping. This
module enforces structural separation: a prediction sees initial sources and
declarations, the explicitly observed prefix, its question and proposed action.
Targets, checker records, split keys and future observations are never serialized
into that packet. Arbitrary source prose still needs an independent leakage audit.

The same packet/serialization is the permitted information boundary for both
experience-text and native-state arms. Neither serializer calculates Horn closure.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any


SCHEMA_VERSION = "foundation-experience-v1"


def _text(value: str, name: str) -> None:
    if type(value) is not str or not value.strip():
        raise ValueError(f"{name} must be a nonempty string")


def _integer(value: int, name: str, minimum: int = 0) -> None:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")


def _tuple(value: tuple, item_type: type, name: str) -> None:
    if type(value) is not tuple or any(type(item) is not item_type for item in value):
        raise ValueError(f"{name} must be an immutable tuple of {item_type.__name__}")


def _unique(values: tuple[str, ...], name: str) -> None:
    if len(values) != len(set(values)):
        raise ValueError(f"duplicate {name}")


def _fields(value: Any, expected: set[str], name: str) -> dict:
    if type(value) is not dict or set(value) != expected:
        raise ValueError(f"{name} requires exactly fields {sorted(expected)}")
    return value


def _list(value: Any, name: str) -> list:
    if type(value) is not list:
        raise ValueError(f"{name} must be a JSON array")
    return value


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _identity(kind: str, value: Any) -> str:
    return kind + ":" + hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SourceNode:
    source_id: str
    version: str
    text: str

    def __post_init__(self) -> None:
        for name in ("source_id", "version", "text"):
            _text(getattr(self, name), name)

    def to_dict(self) -> dict:
        return {"source_id": self.source_id, "version": self.version, "text": self.text}

    @classmethod
    def from_dict(cls, value: Any) -> SourceNode:
        return cls(**_fields(value, {"source_id", "version", "text"}, "source"))


@dataclass(frozen=True)
class Declaration:
    """Permitted primitive: a source-bound premise or explicit joint route.

    Alternatives are separate route declarations with the same conclusion.
    Process-world rules can instead be supplied as source text; there is no
    requirement to falsely represent arbitrary program semantics as Horn rules.
    """

    declaration_id: str
    source_id: str
    kind: str
    conclusion: str
    prerequisites: tuple[str, ...] = ()
    available: bool | None = None

    def __post_init__(self) -> None:
        for name in ("declaration_id", "source_id", "conclusion"):
            _text(getattr(self, name), name)
        _tuple(self.prerequisites, str, "prerequisites")
        for item in self.prerequisites:
            _text(item, "prerequisite")
        _unique(self.prerequisites, "prerequisites")
        if self.kind == "premise":
            if self.prerequisites or type(self.available) is not bool:
                raise ValueError("premise requires availability and no prerequisites")
        elif self.kind == "route":
            if not self.prerequisites or self.available is not None:
                raise ValueError("route requires joint prerequisites and no availability verdict")
        else:
            raise ValueError("declaration kind must be premise or route")

    def to_dict(self) -> dict:
        return {"declaration_id": self.declaration_id, "source_id": self.source_id,
                "kind": self.kind, "conclusion": self.conclusion,
                "prerequisites": list(self.prerequisites), "available": self.available}

    @classmethod
    def from_dict(cls, value: Any) -> Declaration:
        data = dict(_fields(value, {"declaration_id", "source_id", "kind", "conclusion",
                                   "prerequisites", "available"}, "declaration"))
        data["prerequisites"] = tuple(_list(data["prerequisites"], "prerequisites"))
        return cls(**data)


@dataclass(frozen=True)
class World:
    sources: tuple[SourceNode, ...]
    declarations: tuple[Declaration, ...]
    semantic_group: str

    def __post_init__(self) -> None:
        _tuple(self.sources, SourceNode, "sources")
        _tuple(self.declarations, Declaration, "declarations")
        _text(self.semantic_group, "semantic_group")
        if not self.sources:
            raise ValueError("a world requires initial sources")
        source_ids = tuple(source.source_id for source in self.sources)
        _unique(source_ids, "source IDs")
        _unique(tuple(d.declaration_id for d in self.declarations), "declaration IDs")
        if any(d.source_id not in source_ids for d in self.declarations):
            raise ValueError("declaration references an unknown source")

    def visible_dict(self) -> dict:
        return {"sources": [source.to_dict() for source in self.sources],
                "declarations": [d.to_dict() for d in self.declarations]}

    def to_dict(self) -> dict:
        return {**self.visible_dict(), "semantic_group": self.semantic_group}

    @property
    def world_id(self) -> str:
        return _identity("world", self.visible_dict())

    @property
    def split_group_id(self) -> str:
        # The generator must supply an independently checked canonical mechanism
        # or family key BEFORE wording/naming/counterfactual variants are made.
        return _identity("semantic-group", self.semantic_group)

    @classmethod
    def from_dict(cls, value: Any) -> World:
        data = _fields(value, {"sources", "declarations", "semantic_group"}, "world")
        return cls(tuple(SourceNode.from_dict(v) for v in _list(data["sources"], "sources")),
                   tuple(Declaration.from_dict(v) for v in _list(data["declarations"], "declarations")),
                   data["semantic_group"])


@dataclass(frozen=True)
class InferenceEvent:
    """Observed input with no reference to evaluation-only records."""

    index: int
    kind: str
    text: str
    source_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _integer(self.index, "inference event index", 1)
        _text(self.text, "inference event text")
        if self.kind not in {"observation", "source_change", "action", "feedback"}:
            raise ValueError("unknown inference event kind")
        _tuple(self.source_ids, str, "inference event source_ids")
        for source_id in self.source_ids:
            _text(source_id, "inference event source_id")
        _unique(self.source_ids, "inference event source IDs")

    def visible_dict(self) -> dict:
        return {"index": self.index, "kind": self.kind, "text": self.text,
                "source_ids": list(self.source_ids)}


@dataclass(frozen=True)
class ObservedEvent:
    index: int
    kind: str
    text: str
    source_ids: tuple[str, ...] = ()
    revealed_outcome_id: str | None = None

    def __post_init__(self) -> None:
        _integer(self.index, "event index", 1)
        _text(self.text, "event text")
        if self.kind not in {"observation", "source_change", "action", "feedback"}:
            raise ValueError("unknown observed event kind")
        _tuple(self.source_ids, str, "event source_ids")
        for source_id in self.source_ids:
            _text(source_id, "event source_id")
        _unique(self.source_ids, "event source IDs")
        if self.kind == "feedback":
            _text(self.revealed_outcome_id, "revealed_outcome_id")
        elif self.revealed_outcome_id is not None:
            raise ValueError("only explicit feedback may refer to a target outcome")

    def visible_dict(self) -> dict:
        # A target's identity/provenance is evaluation-only even after its value
        # is explicitly revealed as feedback. The observed value itself is input.
        return {"index": self.index, "kind": self.kind, "text": self.text,
                "source_ids": list(self.source_ids)}

    def for_inference(self) -> InferenceEvent:
        return InferenceEvent(self.index, self.kind, self.text, self.source_ids)

    def to_dict(self) -> dict:
        return {**self.visible_dict(), "revealed_outcome_id": self.revealed_outcome_id}

    @classmethod
    def from_dict(cls, value: Any) -> ObservedEvent:
        data = dict(_fields(value, {"index", "kind", "text", "source_ids",
                                   "revealed_outcome_id"}, "event"))
        data["source_ids"] = tuple(_list(data["source_ids"], "source_ids"))
        return cls(**data)


@dataclass(frozen=True)
class ProposedAction:
    kind: str
    text: str

    def __post_init__(self) -> None:
        _text(self.kind, "action kind")
        _text(self.text, "action text")

    def to_dict(self) -> dict:
        return {"kind": self.kind, "text": self.text}

    @classmethod
    def from_dict(cls, value: Any) -> ProposedAction:
        return cls(**_fields(value, {"kind", "text"}, "proposed action"))


@dataclass(frozen=True)
class Question:
    request_id: str
    after_event: int
    text: str
    proposed_action: ProposedAction | None = None

    def __post_init__(self) -> None:
        _text(self.request_id, "request_id")
        _integer(self.after_event, "after_event")
        _text(self.text, "question text")
        if self.proposed_action is not None and type(self.proposed_action) is not ProposedAction:
            raise ValueError("proposed_action must be ProposedAction or None")

    def to_dict(self) -> dict:
        return {"request_id": self.request_id, "after_event": self.after_event,
                "text": self.text, "proposed_action": (
                    self.proposed_action.to_dict() if self.proposed_action else None)}

    @classmethod
    def from_dict(cls, value: Any) -> Question:
        data = dict(_fields(value, {"request_id", "after_event", "text", "proposed_action"}, "question"))
        if data["proposed_action"] is not None:
            data["proposed_action"] = ProposedAction.from_dict(data["proposed_action"])
        return cls(**data)


@dataclass(frozen=True)
class VerifiedOutcome:
    """Evaluation-only record; identity asserts provenance, not checker execution."""

    outcome_id: str
    request_id: str
    value: str
    checker_id: str

    def __post_init__(self) -> None:
        for name in ("outcome_id", "request_id", "value", "checker_id"):
            _text(getattr(self, name), name)

    def to_dict(self) -> dict:
        return {"outcome_id": self.outcome_id, "request_id": self.request_id,
                "value": self.value, "checker_id": self.checker_id}

    @classmethod
    def from_dict(cls, value: Any) -> VerifiedOutcome:
        return cls(**_fields(value, {"outcome_id", "request_id", "value", "checker_id"}, "outcome"))


@dataclass(frozen=True)
class InferencePacket:
    """Query-independent prefix plus a separate query/hypothetical action."""

    sources: tuple[SourceNode, ...]
    declarations: tuple[Declaration, ...]
    observed_events: tuple[InferenceEvent, ...]
    question: str
    proposed_action: ProposedAction | None

    def __post_init__(self) -> None:
        _tuple(self.sources, SourceNode, "packet sources")
        _tuple(self.declarations, Declaration, "packet declarations")
        _tuple(self.observed_events, InferenceEvent, "packet observed_events")
        _text(self.question, "packet question")
        if self.proposed_action is not None and type(self.proposed_action) is not ProposedAction:
            raise ValueError("packet action must be ProposedAction or None")

    def prefix_dict(self) -> dict:
        return {"schema": SCHEMA_VERSION,
                "sources": [s.to_dict() for s in self.sources],
                "declarations": [d.to_dict() for d in self.declarations],
                "observed_events": [e.visible_dict() for e in self.observed_events]}

    @property
    def prefix_id(self) -> str:
        return _identity("prefix", self.prefix_dict())

    def serialize_prefix(self) -> str:
        return _canonical(self.prefix_dict())

    def serialize(self) -> str:
        return _canonical({**self.prefix_dict(), "question": self.question,
                           "proposed_action": self.proposed_action.to_dict()
                           if self.proposed_action else None})


@dataclass(frozen=True)
class Episode:
    world: World
    events: tuple[ObservedEvent, ...]
    questions: tuple[Question, ...]
    outcomes: tuple[VerifiedOutcome, ...]

    def __post_init__(self) -> None:
        if type(self.world) is not World:
            raise ValueError("world must be World")
        _tuple(self.events, ObservedEvent, "events")
        _tuple(self.questions, Question, "questions")
        _tuple(self.outcomes, VerifiedOutcome, "outcomes")
        if tuple(e.index for e in self.events) != tuple(range(1, len(self.events) + 1)):
            raise ValueError("events must be a contiguous ordered observed sequence starting at 1")
        _unique(tuple(q.request_id for q in self.questions), "request IDs")
        _unique(tuple(o.outcome_id for o in self.outcomes), "outcome IDs")
        _unique(tuple(o.request_id for o in self.outcomes), "outcome request IDs")
        questions = {q.request_id: q for q in self.questions}
        if set(questions) != {o.request_id for o in self.outcomes}:
            raise ValueError("every question requires exactly one outcome; orphan outcomes forbidden")
        if any(q.after_event > len(self.events) for q in self.questions):
            raise ValueError("question cutoff exceeds observed events")
        sources = {s.source_id for s in self.world.sources}
        outcomes = {o.outcome_id: o for o in self.outcomes}
        for event in self.events:
            if any(source_id not in sources for source_id in event.source_ids):
                raise ValueError("event references unknown source")
            if event.kind == "feedback":
                outcome = outcomes.get(event.revealed_outcome_id)
                if outcome is None or outcome.value != event.text:
                    raise ValueError("feedback must explicitly reveal its recorded outcome value")
                if event.index <= questions[outcome.request_id].after_event:
                    raise ValueError("an outcome cannot be feedback before its own prediction")

    def to_dict(self) -> dict:
        return {"schema": SCHEMA_VERSION, "world": self.world.to_dict(),
                "events": [e.to_dict() for e in self.events],
                "questions": [q.to_dict() for q in self.questions],
                "outcomes": [o.to_dict() for o in self.outcomes]}

    @property
    def episode_id(self) -> str:
        # Archive identity covers all records; NEVER expose it to the model.
        return _identity("episode", self.to_dict())

    def inference_view(self, request_id: str) -> InferencePacket:
        question = next((q for q in self.questions if q.request_id == request_id), None)
        if question is None:
            raise ValueError("unknown request ID")
        return InferencePacket(self.world.sources, self.world.declarations,
                               tuple(e.for_inference() for e in self.events[:question.after_event]), question.text,
                               question.proposed_action)

    @classmethod
    def from_dict(cls, value: Any) -> Episode:
        data = _fields(value, {"schema", "world", "events", "questions", "outcomes"}, "episode")
        if data["schema"] != SCHEMA_VERSION:
            raise ValueError("unsupported experience schema")
        return cls(World.from_dict(data["world"]),
                   tuple(ObservedEvent.from_dict(v) for v in _list(data["events"], "events")),
                   tuple(Question.from_dict(v) for v in _list(data["questions"], "questions")),
                   tuple(VerifiedOutcome.from_dict(v) for v in _list(data["outcomes"], "outcomes")))


def split_for(world: World, *, seed: str = "foundation-split-v1") -> str:
    """Deterministic 80/10/10 allocation, not a guarantee of balanced finite data.

    Split only on the generator-supplied semantic group, never episode/world ID,
    outcomes, names, mutations or wording. Admission must separately check semantic
    grouping and family isolation; no generic schema can infer equivalence.
    """
    _text(seed, "split seed")
    digest = _identity("split", [seed, world.split_group_id]).split(":")[1]
    bucket = int(digest[:16], 16) % 100
    return "train" if bucket < 80 else "development" if bucket < 90 else "evaluation"


def assert_split_isolation(assignments: tuple[tuple[Episode, str], ...], *,
                           seed: str = "foundation-split-v1") -> None:
    """Reject arbitrary split assignments as well as separated siblings."""
    for episode, split in assignments:
        if split != split_for(episode.world, seed=seed):
            raise ValueError("split assignment disagrees with immutable semantic-group policy")
