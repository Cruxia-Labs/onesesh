"""Complete-input bridge from the experience boundary to model inputs.

This adapter performs syntactic grouping, not consequence calculation. Native and
experience-text arms receive exactly the same complete decoder prompt. Native
state is additional access to those same visible primitives. No text truncation,
source retrieval, answer checks, or outcome execution takes place here.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any

from .experience import InferencePacket


POLICY = "complete-experience-input-v2-content-bound-node-identities"
CLAIM, JOINT_ROUTE, ALTERNATIVES, SOURCE, OBSERVATION = range(5)
PREREQUISITE, SUPPORT_ROUTE, SOURCE_BINDING = range(3)


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def _node_id(kind: str, value: Any) -> str:
    return kind + ":" + _digest(value)


@dataclass(frozen=True)
class InputLimits:
    max_nodes: int
    max_node_tokens: int
    max_context: int
    vocab_size: int

    def __post_init__(self):
        if any(type(value) is not int or value < 1 for value in asdict(self).values()):
            raise ValueError("all input limits must be explicit positive integers")

    @classmethod
    def from_model(cls, model) -> InputLimits:
        return cls(model.settings.max_nodes, model.settings.max_node_tokens,
                   model.settings.max_context, model.backbone.config.vocab_size)


@dataclass(frozen=True)
class InputNode:
    node_id: str
    node_type: int
    text: str
    tokens: tuple[int, ...]


@dataclass(frozen=True)
class AdaptedInput:
    preparation_id: str
    visible_prefix_id: str
    policy_identity: str
    nodes: tuple[InputNode, ...]
    edges: tuple[tuple[int, int, int], ...]
    observations: tuple[InputNode, ...]
    decoder_text: str
    decoder_tokens: tuple[int, ...]
    reserved_output_tokens: int

    @property
    def node_ids(self) -> tuple[str, ...]:
        return tuple(node.node_id for node in self.nodes)

    @property
    def total_state_nodes(self) -> int:
        return len(self.nodes) + len(self.observations)


@dataclass(frozen=True)
class RetainedState:
    """Input identity envelope around NativeModel's immutable state version."""

    state: Any
    preparation_id: str
    policy_identity: str
    initial_node_ids: tuple[str, ...]
    observation_ids: tuple[str, ...]
    visible_prefix_id: str


class InputAdapter:
    def __init__(self, tokenizer, *, tokenizer_identity: str, limits: InputLimits):
        if (type(tokenizer_identity) is not str or len(tokenizer_identity) != 64
                or any(c not in "0123456789abcdef" for c in tokenizer_identity)):
            raise ValueError("tokenizer identity must be an exact lowercase SHA-256")
        if type(limits) is not InputLimits:
            raise ValueError("explicit InputLimits required")
        self.tokenizer, self.tokenizer_identity, self.limits = tokenizer, tokenizer_identity, limits
        self.policy_identity = _digest([POLICY, tokenizer_identity, asdict(limits)])

    def _encode(self, text: str, bound: int) -> tuple[int, ...]:
        # Explicitly disable tokenizer truncation and automatic template tokens.
        encoded = self.tokenizer.encode(text, add_special_tokens=False, truncation=False)
        if (not isinstance(encoded, (list, tuple)) or not encoded or len(encoded) > bound
                or any(type(t) is not int or not 0 <= t < self.limits.vocab_size for t in encoded)):
            raise ValueError("complete tokenization exceeds bounds or contains invalid token IDs")
        return tuple(encoded)

    def _node(self, kind: str, identity: Any, node_type: int, content: Any) -> InputNode:
        text = _json(content)
        # Persisted NativeModel history binds node IDs and token IDs. Bind exact
        # source text/version and input policy here too: tokenizer normalization
        # must not let distinct provenance silently restore the same envelope.
        return InputNode(_node_id(kind, [self.policy_identity, identity, content]), node_type, text,
                         self._encode(text, self.limits.max_node_tokens))

    def compile(self, packet: InferencePacket, *, reserved_output_tokens: int) -> AdaptedInput:
        """Validate every path before model preparation/update; never truncate."""
        if type(packet) is not InferencePacket:
            raise ValueError("only a target-free InferencePacket may cross this boundary")
        if type(reserved_output_tokens) is not int or reserved_output_tokens < 1:
            raise ValueError("reserve at least one output token before admission")
        if reserved_output_tokens >= self.limits.max_context:
            raise ValueError("output reserve leaves no complete decoder input capacity")
        source_ids = tuple(source.source_id for source in packet.sources)
        if not source_ids or len(source_ids) != len(set(source_ids)):
            raise ValueError("complete unique initial sources required")
        declarations = packet.declarations
        if (len({d.declaration_id for d in declarations}) != len(declarations)
                or any(d.source_id not in source_ids for d in declarations)):
            raise ValueError("declarations require unique identities and known sources")
        if tuple(event.index for event in packet.observed_events) != tuple(range(1, len(packet.observed_events) + 1)):
            raise ValueError("observations must be a complete contiguous prefix")
        if any(source_id not in source_ids for event in packet.observed_events for source_id in event.source_ids):
            raise ValueError("observations reference an unknown source")

        # Decoder access is intentionally identical in native and text arms.
        decoder_text = packet.serialize() + "\nAnswer:"
        decoder_tokens = self._encode(decoder_text, self.limits.max_context - reserved_output_tokens)

        nodes: list[InputNode] = []
        edges: list[tuple[int, int, int]] = []
        source_indices = {}
        for source in sorted(packet.sources, key=lambda item: item.source_id):
            source_indices[source.source_id] = len(nodes)
            nodes.append(self._node("source", source.source_id, SOURCE, source.to_dict()))

        # Every named claim remains addressable; premise availability remains an
        # observed primitive in its exact declaration, never a derived verdict.
        atoms = {d.conclusion for d in declarations}
        atoms.update(p for d in declarations for p in d.prerequisites)
        claim_indices = {}
        for atom in sorted(atoms):
            premises = sorted((d for d in declarations if d.kind == "premise" and d.conclusion == atom),
                              key=lambda d: d.declaration_id)
            claim_indices[atom] = len(nodes)
            nodes.append(self._node("claim", atom, CLAIM,
                                    {"atom": atom, "premise_declarations": [d.to_dict() for d in premises]}))
            for premise in premises:
                edges.append((source_indices[premise.source_id], claim_indices[atom], SOURCE_BINDING))

        route_indices = {}
        routes_by_conclusion: dict[str, list] = {}
        for declaration in sorted((d for d in declarations if d.kind == "route"), key=lambda d: d.declaration_id):
            route_indices[declaration.declaration_id] = len(nodes)
            nodes.append(self._node("route", declaration.declaration_id, JOINT_ROUTE, declaration.to_dict()))
            edges.append((source_indices[declaration.source_id], route_indices[declaration.declaration_id], SOURCE_BINDING))
            for prerequisite in declaration.prerequisites:
                edges.append((claim_indices[prerequisite], route_indices[declaration.declaration_id], PREREQUISITE))
            routes_by_conclusion.setdefault(declaration.conclusion, []).append(declaration)

        for conclusion, routes in sorted(routes_by_conclusion.items()):
            if len(routes) == 1:
                edges.append((route_indices[routes[0].declaration_id], claim_indices[conclusion], SUPPORT_ROUTE))
            else:
                # This is grouping already-explicit alternatives, not a computed
                # support closure or a compatibility/execution outcome.
                alternative_index = len(nodes)
                route_ids = [route.declaration_id for route in routes]
                nodes.append(self._node("alternatives", conclusion, ALTERNATIVES,
                                        {"conclusion": conclusion, "declared_alternative_routes": route_ids}))
                for route in routes:
                    edges.append((route_indices[route.declaration_id], alternative_index, SUPPORT_ROUTE))
                edges.append((alternative_index, claim_indices[conclusion], SUPPORT_ROUTE))

        observations = tuple(self._node("observation", event.visible_dict(), OBSERVATION, event.visible_dict())
                             for event in packet.observed_events)
        if len(nodes) + len(observations) > self.limits.max_nodes:
            raise ValueError("complete retained graph/history exceeds max_nodes")
        edges_tuple = tuple(sorted(set(edges)))
        preparation_id = _digest([self.policy_identity,
                                  [[n.node_id, n.node_type, n.text, n.tokens] for n in nodes], edges_tuple])
        return AdaptedInput(preparation_id, packet.prefix_id, self.policy_identity, tuple(nodes),
                            edges_tuple, observations, decoder_text, decoder_tokens, reserved_output_tokens)

    def _model_contract(self, model, inputs: AdaptedInput) -> None:
        if (inputs.policy_identity != self.policy_identity or InputLimits.from_model(model) != self.limits
                or model.settings.node_types < 5 or model.settings.edge_types < 3):
            raise ValueError("model/tokenizer/input-policy contract mismatch")

    def prepare(self, model, inputs: AdaptedInput) -> RetainedState:
        """Query-independent preparation followed by ordered observed updates."""
        self._model_contract(model, inputs)
        state = model.prepare(inputs.node_ids, tuple(n.tokens for n in inputs.nodes),
                              tuple(n.node_type for n in inputs.nodes), inputs.edges)
        for event in inputs.observations:
            # Source references describe provenance, not semantic dependencies.
            # Therefore no event edges are invented from source_ids or ordering.
            state = model.observe(state, event.node_id, event.tokens, declared_edges=())
        return RetainedState(state, inputs.preparation_id, self.policy_identity, inputs.node_ids,
                             tuple(event.node_id for event in inputs.observations), inputs.visible_prefix_id)

    def restore(self, model, state, inputs: AdaptedInput) -> RetainedState:
        """Restore an exact saved prefix without neural source reconstruction.

        Load the expected-hash-verified local state through NativeModel
        first. This method reconstructs only its adapter envelope, checking the
        complete native history identity. A later input prefix must be appended
        by advance AFTER restoration against the saved prefix; it is not silently
        accepted here. A new question on the same prefix is allowed.
        """
        from .history_identity import digest as native_history_digest

        if type(inputs) is not AdaptedInput:
            raise ValueError("restore requires a compiled AdaptedInput")
        self._model_contract(model, inputs)
        model.receipt(state)  # Reject another model or stale weights before reuse.
        initial_ids = inputs.node_ids
        observation_ids = tuple(event.node_id for event in inputs.observations)
        if (tuple(state.node_ids) != initial_ids + observation_ids
                or state.observations != len(observation_ids)):
            raise ValueError("saved state is not the exact requested source/observation prefix")
        preparation = _digest([self.policy_identity,
                               [[n.node_id, n.node_type, n.text, n.tokens] for n in inputs.nodes],
                               inputs.edges])
        if preparation != inputs.preparation_id:
            raise ValueError("compiled preparation identity is inconsistent")
        history = native_history_digest([initial_ids, tuple(n.tokens for n in inputs.nodes),
                                         tuple(n.node_type for n in inputs.nodes), inputs.edges])
        for event in inputs.observations:
            # This adapter declares no event-derived graph edges.
            history = native_history_digest([history, event.node_id, event.tokens, ()])
        if history != state.history_identity:
            raise ValueError("saved state history differs from the exact compiled inputs")
        return RetainedState(state, inputs.preparation_id, self.policy_identity, initial_ids,
                             observation_ids, inputs.visible_prefix_id)

    def advance(self, model, retained: RetainedState, inputs: AdaptedInput) -> RetainedState:
        """Reuse equal history or append its exact extension, never silently rewind."""
        self._model_contract(model, inputs)
        model.receipt(retained.state)  # Native freshness check even for zero new events.
        expected_ids = retained.initial_node_ids + retained.observation_ids
        if (retained.policy_identity != self.policy_identity or
                retained.preparation_id != inputs.preparation_id or
                retained.initial_node_ids != inputs.node_ids or
                tuple(retained.state.node_ids) != expected_ids):
            raise ValueError("retained state does not match the initial source/policy identity")
        new_ids = tuple(event.node_id for event in inputs.observations)
        count = len(retained.observation_ids)
        if new_ids[:count] != retained.observation_ids:
            raise ValueError("history diverges or rewinds; branch explicitly from a retained common prefix")
        state = retained.state
        for event in inputs.observations[count:]:
            state = model.observe(state, event.node_id, event.tokens, declared_edges=())
        return RetainedState(state, retained.preparation_id, retained.policy_identity,
                             retained.initial_node_ids, new_ids, inputs.visible_prefix_id)

    def branch(self, model, ancestor: RetainedState, inputs: AdaptedInput) -> RetainedState:
        """Fork an explicit retained ancestor and append one hypothetical history.

        A proposed action in the question is NOT automatically an observed event.
        A later state cannot be rewound without a retained ancestor or an explicitly
        charged reconstruction. The original branch is never changed.
        """
        self._model_contract(model, inputs)
        fork = RetainedState(model.branch(ancestor.state), ancestor.preparation_id,
                             ancestor.policy_identity, ancestor.initial_node_ids,
                             ancestor.observation_ids, ancestor.visible_prefix_id)
        return self.advance(model, fork, inputs)
