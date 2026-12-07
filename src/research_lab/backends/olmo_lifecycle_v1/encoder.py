"""Native relational encoder over source-representation node tensors.

The encoder consumes a batch of small typed, directed graphs whose nodes are
*already encoded* source representations (sentence/span/token-pool vectors
produced upstream) and whose edges carry a type and a direction.  It runs a
fixed number of bounded message-passing blocks (four by default) and returns
one state vector per node.  Node outputs stay individually addressable so the
existing cross-attention reader can attend over them with the returned mask.
Nothing is pooled globally.

Tensor schema (all tensors share one device; ``B`` = batch, ``N`` = nodes per
graph after padding, ``E`` = edges per graph after padding, ``F`` = input
feature width, ``D`` = encoder width):

==================  ==========  ============  ==========================================
name                dtype       shape         meaning
==================  ==========  ============  ==========================================
node_features       float       [B, N, F]     source-representation vectors, finite,
                                              ``abs <= config.max_abs_feature``
node_types          int64       [B, N]        node type id in ``[0, num_node_types)``;
                                              ``route_and_type`` / ``route_or_type`` mark
                                              explicit route nodes
node_epoch          int64       [B, N]        ``EPOCH_CURRENT`` (0) or ``EPOCH_HISTORY``
                                              (1); explicit current/history metadata
node_mask           bool        [B, N]        True for real nodes, False for padding
                                              (optional; default all True)
edges               int64       [B, E, 3]     columns ``(src, dst, edge_type)``;
                                              ``src``/``dst`` index into ``N``;
                                              ``edge_type`` in ``[0, num_edge_types)``.
                                              Padded rows must be in range; use
                                              ``(0, 0, 0)`` and mask them.
edge_mask           bool        [B, E]        True for real edges (optional; default
                                              all True)
node_project        int64       [B, N]        optional project id per node.  Used only
                                              to reject edges that cross projects; it is
                                              never embedded.
==================  ==========  ============  ==========================================

Output (``EncoderOutput``):

* ``node_states``  float ``[B, N, D]`` -- per-node states; padding rows are exactly zero.
* ``node_mask``    bool  ``[B, N]``    -- passthrough of the validated node mask.
* ``current_mask`` / ``history_mask`` -- ``node_mask`` split by ``node_epoch``.
* ``route_and_mask`` / ``route_or_mask`` -- valid nodes whose type is a route type.
* ``param_fingerprint`` -- the encoder parameter fingerprint at forward time.

Joint prerequisites are grouped by explicit route nodes. Alternative routes
converge on a claim node. Typed edges and direction embeddings preserve these
different structures. Message passing learns their use; it does not compute
logical truth or multiply premise probabilities.

What the encoder deliberately does not do:

* no global mean/max pooling and no graph-level vector;
* no entity-id or node-index embeddings (outputs are permutation equivariant);
* no oracle facts and no answer head -- node types, epochs and project ids are
  conditioning metadata or validation inputs only, never learned answer labels;
* no in-place mutation of inputs, parameters or previously returned outputs.

Parameter freshness rule.  Every output records ``param_fingerprint``.  An
output is *stale* as soon as ``encoder.parameter_fingerprint()`` differs from
the recorded one (any optimizer step, ``load_state_dict`` or explicit
``mark_weights_updated()`` changes it).  Stale node states must not be read;
recompute them with a new forward pass.  ``RelationalStateCache`` implements
this rule and never mutates the tensors of an earlier output.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, Mapping, NamedTuple, Optional, Sequence, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch import Tensor

__all__ = [
    "EPOCH_CURRENT",
    "EPOCH_HISTORY",
    "DIR_FORWARD",
    "DIR_BACKWARD",
    "EDGE_SRC",
    "EDGE_DST",
    "EDGE_TYPE",
    "EncoderInputError",
    "EncoderStateError",
    "ParameterFingerprint",
    "RelationalEncoderConfig",
    "EncoderOutput",
    "MessagePassingBlock",
    "RelationalEncoder",
    "RelationalStateCache",
]

EPOCH_CURRENT = 0
EPOCH_HISTORY = 1
EPOCH_UNVERSIONED = 2
NUM_EPOCHS = 3

DIR_FORWARD = 0
DIR_BACKWARD = 1
NUM_DIRECTIONS = 2

EDGE_SRC = 0
EDGE_DST = 1
EDGE_TYPE = 2
EDGE_COLUMNS = 3


class EncoderInputError(ValueError):
    """Raised when an input tensor violates the documented schema."""


class EncoderStateError(RuntimeError):
    """Raised when the encoder produced or was asked to serve invalid state."""


class ParameterFingerprint(NamedTuple):
    """Cheap identity of the current parameter values.

    ``weights_epoch`` is bumped explicitly by :meth:`RelationalEncoder.mark_weights_updated`
    and by ``load_state_dict``.  ``versions`` are the in-place version counters
    of every parameter (bumped by optimizer steps).  ``checksum`` is the
    (sum, sum of squares) of all parameters in float64 and catches updates that
    bypass version counters (for example writes through ``.data``).  It is a
    freshness check, not a cryptographic hash.
    """

    weights_epoch: int
    versions: Tuple[int, ...]
    checksum: Tuple[float, float]


# --------------------------------------------------------------------------- config


_WIDTH_KEYS: Tuple[str, ...] = (
    "memory_width",
    "width",
    "d_model",
    "model_dim",
    "hidden_dim",
    "hidden_size",
    "embed_dim",
    "memory_dim",
    "dim",
)
_HEAD_KEYS: Tuple[str, ...] = (
    "heads",
    "n_heads",
    "num_heads",
    "nhead",
    "attention_heads",
    "n_head",
)


def _lookup(obj: Any, keys: Sequence[str]) -> Tuple[Optional[Any], Optional[str]]:
    for key in keys:
        if isinstance(obj, Mapping):
            if key in obj:
                return obj[key], key
        elif hasattr(obj, key):
            return getattr(obj, key), key
    return None, None


@dataclass(frozen=True)
class RelationalEncoderConfig:
    """Static configuration of :class:`RelationalEncoder`.

    ``route_and_type`` / ``route_or_type`` default to the last two node type
    ids when left at ``-1``.
    """

    input_dim: int
    width: int = 256
    heads: int = 4
    num_layers: int = 4
    num_node_types: int = 8
    num_edge_types: int = 8
    route_and_type: int = -1
    route_or_type: int = -1
    max_nodes: int = 4096
    max_edges: int = 65536
    max_abs_feature: float = 1.0e4
    dropout: float = 0.0
    ffn_mult: int = 2
    layer_norm_eps: float = 1.0e-5
    score_bound: float = 8.0

    def __post_init__(self) -> None:
        if self.route_and_type < 0:
            object.__setattr__(self, "route_and_type", self.num_node_types - 2)
        if self.route_or_type < 0:
            object.__setattr__(self, "route_or_type", self.num_node_types - 1)
        self._validate()

    def _validate(self) -> None:
        def positive_int(name: str, minimum: int = 1) -> None:
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
                raise ValueError(f"{name} must be an int >= {minimum}, got {value!r}")

        for name in ("input_dim", "width", "heads", "num_layers", "num_edge_types",
                     "max_nodes", "max_edges", "ffn_mult"):
            positive_int(name)
        positive_int("num_node_types", minimum=2)
        if self.width % self.heads != 0:
            raise ValueError(f"width {self.width} must be divisible by heads {self.heads}")
        for name in ("route_and_type", "route_or_type"):
            value = getattr(self, name)
            if not isinstance(value, int) or not (0 <= value < self.num_node_types):
                raise ValueError(f"{name} must lie in [0, {self.num_node_types}), got {value!r}")
        if self.route_and_type == self.route_or_type:
            raise ValueError("route_and_type and route_or_type must be distinct node types")
        if not (math.isfinite(self.max_abs_feature) and self.max_abs_feature > 0):
            raise ValueError("max_abs_feature must be a finite positive float")
        if not (0.0 <= self.dropout < 1.0):
            raise ValueError("dropout must lie in [0, 1)")
        if not (self.layer_norm_eps > 0):
            raise ValueError("layer_norm_eps must be positive")
        if not (math.isfinite(self.score_bound) and self.score_bound > 0):
            raise ValueError("score_bound must be a finite positive float")

    @property
    def head_dim(self) -> int:
        return self.width // self.heads

    @classmethod
    def from_memory_config(
        cls,
        memory_config: Any,
        *,
        input_dim: int,
        width_key: Optional[str] = None,
        heads_key: Optional[str] = None,
        **overrides: Any,
    ) -> "RelationalEncoderConfig":
        """Build a config whose ``width``/``heads`` follow an existing memory config.

        ``memory_config`` may be a mapping or any object with attributes.  The
        width is read from ``width_key`` if given, else the first present key
        among ``_WIDTH_KEYS``; heads likewise with ``_HEAD_KEYS``.  Explicit
        ``overrides`` win over the memory config.  The exact attribute names of
        the project's memory config were not verifiable from this directory;
        pass ``width_key``/``heads_key`` explicitly if the defaults do not match.
        """
        if "width" not in overrides:
            keys = (width_key,) if width_key else _WIDTH_KEYS
            width, found = _lookup(memory_config, keys)
            if found is None:
                raise ValueError(f"memory config exposes none of the width keys {keys}")
            overrides["width"] = int(width)
        if "heads" not in overrides:
            keys = (heads_key,) if heads_key else _HEAD_KEYS
            heads, found = _lookup(memory_config, keys)
            if found is None:
                raise ValueError(f"memory config exposes none of the head keys {keys}")
            overrides["heads"] = int(heads)
        return cls(input_dim=input_dim, **overrides)


# --------------------------------------------------------------------------- output


@dataclass(frozen=True, eq=False)
class EncoderOutput:
    """Per-node encoder states plus the masks a reader needs to address them.

    ``eq=False``: outputs compare by identity; tensor fields are never compared
    with ``==``.  Callers must treat the tensors as read-only.
    """

    node_states: Tensor
    node_mask: Tensor
    node_types: Tensor
    node_epoch: Tensor
    current_mask: Tensor
    history_mask: Tensor
    route_and_mask: Tensor
    route_or_mask: Tensor
    param_fingerprint: ParameterFingerprint

    @property
    def num_nodes(self) -> int:
        return int(self.node_states.shape[1])

    @property
    def width(self) -> int:
        return int(self.node_states.shape[2])


# --------------------------------------------------------------------------- helpers


def _gather_nodes(values: Tensor, index: Tensor) -> Tensor:
    """values [B, N, C], index [B, M] -> [B, M, C]."""
    channels = values.shape[-1]
    return torch.gather(values, 1, index.unsqueeze(-1).expand(-1, -1, channels))


def _scatter_add_nodes(values: Tensor, index: Tensor, num_nodes: int) -> Tensor:
    """values [B, M, C], index [B, M] -> [B, N, C] (out-of-place sum per node)."""
    batch, _, channels = values.shape
    out = values.new_zeros((batch, num_nodes, channels))
    return out.scatter_add(1, index.unsqueeze(-1).expand(-1, -1, channels), values)


def _scatter_max_nodes(values: Tensor, index: Tensor, num_nodes: int) -> Tensor:
    """values [B, M, C], index [B, M] -> [B, N, C] max per node (-inf where empty)."""
    batch, _, channels = values.shape
    out = values.new_full((batch, num_nodes, channels), float("-inf"))
    return out.scatter_reduce(
        1, index.unsqueeze(-1).expand(-1, -1, channels), values, reduce="amax", include_self=True
    )


# --------------------------------------------------------------------------- block


class MessagePassingBlock(nn.Module):
    """One bounded, typed, directed message-passing step.

    Every edge produces two messages: forward (src -> dst, ``DIR_FORWARD``) and
    backward (dst -> src, ``DIR_BACKWARD``).  Message content is a tanh-bounded
    MLP of the sender state plus the edge-type and direction embeddings.  The
    receiver aggregates with multi-head attention over its incoming messages
    (weights in [0, 1] summing to at most 1, values tanh-bounded),
    and updates through a sigmoid-gated bounded residual followed
    by LayerNorm and a bounded feed-forward residual.
    """

    def __init__(self, config: RelationalEncoderConfig) -> None:
        super().__init__()
        width = config.width
        self.heads = config.heads
        self.head_dim = config.head_dim
        self.score_bound = float(config.score_bound)
        self.message = nn.Sequential(
            nn.Linear(2 * width, width),
            nn.GELU(),
            nn.Linear(width, width),
        )
        self.query = nn.Linear(width, width)
        self.key = nn.Linear(width, width)
        self.value = nn.Linear(width, width)
        self.out = nn.Linear(width, width)
        self.update_gate = nn.Linear(2 * width, width)
        self.norm1 = nn.LayerNorm(width, eps=config.layer_norm_eps)
        self.ffn = nn.Sequential(
            nn.Linear(width, config.ffn_mult * width),
            nn.GELU(),
            nn.Linear(config.ffn_mult * width, width),
        )
        self.norm2 = nn.LayerNorm(width, eps=config.layer_norm_eps)
        self.dropout = nn.Dropout(config.dropout)

    def forward(
        self,
        h: Tensor,               # [B, N, D]
        node_mask_f: Tensor,     # [B, N, 1] float
        senders: Tensor,         # [B, M] int64
        receivers: Tensor,       # [B, M] int64
        message_context: Tensor, # [B, M, D] edge-type + direction embedding
        message_mask: Tensor,    # [B, M, 1] bool
        message_mask_f: Tensor,  # [B, M, 1] float
    ) -> Tensor:
        batch, num_nodes, width = h.shape
        num_messages = senders.shape[1]
        heads, head_dim = self.heads, self.head_dim

        # message content ---------------------------------------------------
        h_send = _gather_nodes(h, senders)                                   # [B, M, D]
        m = torch.tanh(self.message(torch.cat([h_send, message_context], dim=-1)))
        m = self.dropout(m)

        # attention over incoming messages ---------------------------------
        q_recv = _gather_nodes(self.query(h), receivers).view(batch, num_messages, heads, head_dim)
        k = self.key(m).view(batch, num_messages, heads, head_dim)
        v = torch.tanh(self.value(m)).view(batch, num_messages, heads, head_dim)
        score = (q_recv * k).sum(dim=-1) / math.sqrt(head_dim)               # [B, M, H]
        score = self.score_bound * torch.tanh(score / self.score_bound)

        neg_inf = torch.full_like(score, float("-inf"))
        masked_score = torch.where(message_mask, score, neg_inf)
        node_max = _scatter_max_nodes(masked_score, receivers, num_nodes).detach()   # [B, N, H]
        node_max = torch.where(torch.isfinite(node_max), node_max, torch.zeros_like(node_max))
        shift = _gather_nodes(node_max, receivers)                            # [B, M, H]
        safe_score = torch.where(message_mask, score, torch.zeros_like(score))
        exp_score = torch.exp(safe_score - shift) * message_mask_f            # [B, M, H] in [0, 1]
        denom = _scatter_add_nodes(exp_score, receivers, num_nodes)           # [B, N, H]
        alpha = exp_score / _gather_nodes(denom, receivers).clamp_min(1.0e-12)  # [B, M, H]
        weighted = (alpha.unsqueeze(-1) * v).reshape(batch, num_messages, width)
        aggregate = _scatter_add_nodes(weighted, receivers, num_nodes)        # [B, N, D] in [-1, 1]

        # bounded gated residual update -------------------------------------
        update = torch.tanh(self.out(aggregate))
        z = torch.sigmoid(self.update_gate(torch.cat([h, update], dim=-1)))
        h1 = self.norm1(h + z * update)
        h2 = self.norm2(h1 + torch.tanh(self.ffn(h1)))
        return h2 * node_mask_f


# --------------------------------------------------------------------------- encoder


class RelationalEncoder(nn.Module):
    """Typed, directed relational encoder with explicit route nodes.

    See the module docstring for the tensor schema and the freshness rule.
    """

    def __init__(self, config: RelationalEncoderConfig) -> None:
        super().__init__()
        self.config = config
        width = config.width
        self.input_proj = nn.Linear(config.input_dim, width)
        self.node_type_emb = nn.Embedding(config.num_node_types, width)
        self.epoch_emb = nn.Embedding(NUM_EPOCHS, width)
        self.edge_type_emb = nn.Embedding(config.num_edge_types, width)
        self.direction_emb = nn.Embedding(NUM_DIRECTIONS, width)
        self.input_norm = nn.LayerNorm(width, eps=config.layer_norm_eps)
        self.blocks = nn.ModuleList(MessagePassingBlock(config) for _ in range(config.num_layers))
        self._weights_epoch: int = 0

    # -- freshness -----------------------------------------------------------

    @property
    def weights_epoch(self) -> int:
        return self._weights_epoch

    def mark_weights_updated(self) -> int:
        """Explicitly declare that parameters changed; all earlier outputs become stale."""
        self._weights_epoch += 1
        return self._weights_epoch

    def load_state_dict(self, state_dict: Mapping[str, Any], *args: Any, **kwargs: Any):  # type: ignore[override]
        result = super().load_state_dict(state_dict, *args, **kwargs)
        self.mark_weights_updated()
        return result

    def parameter_fingerprint(self) -> ParameterFingerprint:
        params = list(self.parameters())
        versions = tuple(int(p._version) for p in params)
        with torch.no_grad():
            if params:
                flat = torch.cat([p.detach().reshape(-1).double() for p in params])
                total = float(flat.sum().item())
                total_sq = float((flat * flat).sum().item())
            else:
                total = total_sq = 0.0
        return ParameterFingerprint(self._weights_epoch, versions, (total, total_sq))

    def is_fresh(self, output: EncoderOutput) -> bool:
        return output.param_fingerprint == self.parameter_fingerprint()

    def state_bound(self) -> float:
        """Upper bound on ``abs(node_states)`` implied by the final LayerNorm."""
        norm = self.blocks[-1].norm2 if len(self.blocks) > 0 else self.input_norm
        with torch.no_grad():
            gamma = float(norm.weight.detach().abs().max().item())
            beta = float(norm.bias.detach().abs().max().item())
        return math.sqrt(self.config.width) * gamma + beta

    # -- validation ------------------------------------------------------------

    def _validate(
        self,
        node_features: Tensor,
        node_types: Tensor,
        edges: Tensor,
        node_epoch: Tensor,
        node_mask: Optional[Tensor],
        edge_mask: Optional[Tensor],
        node_project: Optional[Tensor],
    ) -> Tuple[Tensor, Tensor]:
        cfg = self.config

        def require(condition: bool, message: str) -> None:
            if not condition:
                raise EncoderInputError(message)

        require(isinstance(node_features, Tensor), "node_features must be a Tensor")
        require(node_features.is_floating_point(), f"node_features must be floating point, got {node_features.dtype}")
        require(node_features.dim() == 3, f"node_features must be [B, N, F], got shape {tuple(node_features.shape)}")
        batch, num_nodes, feat = node_features.shape
        require(batch >= 1, "batch must be >= 1")
        require(num_nodes >= 1, "N must be >= 1")
        require(num_nodes <= cfg.max_nodes, f"N={num_nodes} exceeds max_nodes={cfg.max_nodes}")
        require(feat == cfg.input_dim, f"node_features last dim {feat} != input_dim {cfg.input_dim}")
        device = node_features.device
        require(bool(torch.isfinite(node_features).all().item()), "node_features contains NaN or Inf")
        if node_features.numel() > 0:
            max_abs = float(node_features.detach().abs().max().item())
            require(max_abs <= cfg.max_abs_feature, f"node_features abs max {max_abs} exceeds max_abs_feature {cfg.max_abs_feature}")

        def check_index_tensor(t: Any, name: str, shape: Tuple[int, ...]) -> None:
            require(isinstance(t, Tensor), f"{name} must be a Tensor")
            require(t.dtype == torch.int64, f"{name} must be int64, got {t.dtype}")
            require(tuple(t.shape) == shape, f"{name} must have shape {shape}, got {tuple(t.shape)}")
            require(t.device == device, f"{name} must be on {device}, got {t.device}")

        def check_bool_tensor(t: Any, name: str, shape: Tuple[int, ...]) -> None:
            require(isinstance(t, Tensor), f"{name} must be a Tensor")
            require(t.dtype == torch.bool, f"{name} must be bool, got {t.dtype}")
            require(tuple(t.shape) == shape, f"{name} must have shape {shape}, got {tuple(t.shape)}")
            require(t.device == device, f"{name} must be on {device}, got {t.device}")

        check_index_tensor(node_types, "node_types", (batch, num_nodes))
        require(int(node_types.min().item()) >= 0, "node_types contains negative ids")
        require(int(node_types.max().item()) < cfg.num_node_types,
                f"node_types max {int(node_types.max().item())} >= num_node_types {cfg.num_node_types}")

        check_index_tensor(node_epoch, "node_epoch", (batch, num_nodes))
        require(int(node_epoch.min().item()) >= 0 and int(node_epoch.max().item()) < NUM_EPOCHS,
                "node_epoch must be current (0), history (1), or unversioned (2)")

        if node_mask is None:
            node_mask = torch.ones((batch, num_nodes), dtype=torch.bool, device=device)
        else:
            check_bool_tensor(node_mask, "node_mask", (batch, num_nodes))

        require(isinstance(edges, Tensor), "edges must be a Tensor")
        require(edges.dtype == torch.int64, f"edges must be int64, got {edges.dtype}")
        require(edges.dim() == 3 and edges.shape[0] == batch and edges.shape[2] == EDGE_COLUMNS,
                f"edges must be [B={batch}, E, 3], got shape {tuple(edges.shape)}")
        require(edges.device == device, f"edges must be on {device}, got {edges.device}")
        num_edges = edges.shape[1]
        require(num_edges <= cfg.max_edges, f"E={num_edges} exceeds max_edges={cfg.max_edges}")

        if edge_mask is None:
            edge_mask = torch.ones((batch, num_edges), dtype=torch.bool, device=device)
        else:
            check_bool_tensor(edge_mask, "edge_mask", (batch, num_edges))

        if num_edges > 0:
            src = edges[..., EDGE_SRC]
            dst = edges[..., EDGE_DST]
            etype = edges[..., EDGE_TYPE]
            require(int(src.min().item()) >= 0 and int(dst.min().item()) >= 0, "edge endpoints contain negative indices")
            require(int(src.max().item()) < num_nodes and int(dst.max().item()) < num_nodes,
                    f"edge endpoints must be < N={num_nodes} (including padded edges)")
            require(int(etype.min().item()) >= 0, "edge types contain negative ids")
            require(int(etype.max().item()) < cfg.num_edge_types,
                    f"edge type max {int(etype.max().item())} >= num_edge_types {cfg.num_edge_types}")
            src_valid = torch.gather(node_mask, 1, src)
            dst_valid = torch.gather(node_mask, 1, dst)
            require(bool((src_valid | ~edge_mask).all().item()) and bool((dst_valid | ~edge_mask).all().item()),
                    "a valid edge references a padding node")
            require(not bool(((src == dst) & edge_mask).any().item()), "self-loops are not allowed on valid edges")
            if node_project is not None:
                check_index_tensor(node_project, "node_project", (batch, num_nodes))
                same = torch.gather(node_project, 1, src) == torch.gather(node_project, 1, dst)
                require(bool((same | ~edge_mask).all().item()), "a valid edge crosses two projects")
        elif node_project is not None:
            check_index_tensor(node_project, "node_project", (batch, num_nodes))

        return node_mask, edge_mask

    # -- forward ---------------------------------------------------------------

    def forward(
        self,
        node_features: Tensor,
        node_types: Tensor,
        edges: Tensor,
        *,
        node_epoch: Tensor,
        node_mask: Optional[Tensor] = None,
        edge_mask: Optional[Tensor] = None,
        node_project: Optional[Tensor] = None,
    ) -> EncoderOutput:
        """Encode a batch of graphs.  See the module docstring for the schema.

        Inputs are never modified.  Raises :class:`EncoderInputError` on any
        schema violation and :class:`EncoderStateError` if the produced state is
        not finite.
        """
        fingerprint = self.parameter_fingerprint()
        node_mask, edge_mask = self._validate(
            node_features, node_types, edges, node_epoch, node_mask, edge_mask, node_project
        )
        cfg = self.config
        batch, num_nodes, _ = node_features.shape
        num_edges = edges.shape[1]
        device = node_features.device
        dtype = self.input_proj.weight.dtype

        node_mask_f = node_mask.to(dtype).unsqueeze(-1)                          # [B, N, 1]
        x = self.input_proj(node_features.to(dtype) * node_mask_f)
        h = x + self.node_type_emb(node_types) + self.epoch_emb(node_epoch)
        h = self.input_norm(h) * node_mask_f

        src = edges[..., EDGE_SRC]
        dst = edges[..., EDGE_DST]
        etype_emb = self.edge_type_emb(edges[..., EDGE_TYPE])                      # [B, E, D]
        senders = torch.cat([src, dst], dim=1)                                    # [B, 2E]
        receivers = torch.cat([dst, src], dim=1)
        direction = torch.cat([
            torch.full((num_edges,), DIR_FORWARD, dtype=torch.int64, device=device),
            torch.full((num_edges,), DIR_BACKWARD, dtype=torch.int64, device=device),
        ])
        dir_emb = self.direction_emb(direction).unsqueeze(0).expand(batch, -1, -1)
        message_context = torch.cat([etype_emb, etype_emb], dim=1) + dir_emb      # [B, 2E, D]
        message_mask = torch.cat([edge_mask, edge_mask], dim=1).unsqueeze(-1)      # [B, 2E, 1]
        message_mask_f = message_mask.to(dtype)

        route_and_mask = (node_types == cfg.route_and_type) & node_mask
        route_or_mask = (node_types == cfg.route_or_type) & node_mask
        for block in self.blocks:
            h = block(h, node_mask_f, senders, receivers, message_context,
                      message_mask, message_mask_f)

        if not bool(torch.isfinite(h).all().item()):
            raise EncoderStateError("encoder produced non-finite node states")

        current_mask = node_mask & (node_epoch != EPOCH_HISTORY)
        history_mask = node_mask & (node_epoch != EPOCH_CURRENT)
        return EncoderOutput(
            node_states=h,
            node_mask=node_mask,
            node_types=node_types,
            node_epoch=node_epoch,
            current_mask=current_mask,
            history_mask=history_mask,
            route_and_mask=route_and_mask,
            route_or_mask=route_or_mask,
            param_fingerprint=fingerprint,
        )


# --------------------------------------------------------------------------- cache


class RelationalStateCache:
    """Keeps encoder outputs keyed by caller-chosen ids and rebuilds stale ones.

    Rules: an entry is served only if its fingerprint equals the encoder's
    current fingerprint; otherwise a fresh forward pass replaces the entry with
    a *new* :class:`EncoderOutput`.  Earlier output objects are never mutated,
    so tensors a caller already holds stay exactly as they were.
    """

    def __init__(self, encoder: RelationalEncoder) -> None:
        self._encoder = encoder
        self._entries: Dict[Any, EncoderOutput] = {}
        self._inputs: Dict[Any, Dict[str, Any]] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, key: Any) -> bool:
        return key in self._entries

    def peek(self, key: Any) -> Optional[EncoderOutput]:
        return self._entries.get(key)

    def is_fresh(self, key: Any) -> bool:
        entry = self._entries.get(key)
        return entry is not None and self._encoder.is_fresh(entry)

    def get(self, key: Any, **inputs: Any) -> EncoderOutput:
        entry = self._entries.get(key)
        previous = self._inputs.get(key, {})
        same_inputs = set(previous) == set(inputs) and all(
            torch.equal(previous[k], v) if isinstance(v, Tensor)
            and isinstance(previous[k], Tensor) else previous[k] == v
            for k, v in inputs.items())
        if entry is not None and same_inputs and self._encoder.is_fresh(entry):
            return entry
        rebuilt = self._encoder(**inputs)
        self._entries[key] = rebuilt
        self._inputs[key] = {k: v.detach().clone() if isinstance(v, Tensor) else v
                             for k, v in inputs.items()}
        return rebuilt

    def invalidate(self, key: Any) -> None:
        self._entries.pop(key, None)
        self._inputs.pop(key, None)

    def invalidate_all(self) -> None:
        self._entries = {}
        self._inputs = {}
