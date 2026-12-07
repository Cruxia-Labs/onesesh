"""Experimental source + learned recurrent state, read by a causal language model.

Reuses the hash-pinned relational encoder and bounded cached decoder. No checker,
label generator, executor, or support-closure algorithm is imported. Callers must
construct visible tokens through the separately reviewed experience boundary.
Each observed event is retained as an addressable source vector and updates a
separate learned dynamic channel. This is growing bounded memory, NOT fixed-size
compression. All retained vectors and graph metadata are counted in receipts.
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import time

import torch
from torch import nn

ROOT = Path(__file__).resolve().parent
# This package extraction deliberately has a new implementation identity.
# These reviewed local files must be available even in a read-only deployment.
_DEPENDENCIES = (
    ('encoder.py', 'f79f137ad5b5f93c164777b8c8b78b4a123f4a8df2ab2b7228044b780f98a199'),
    ('decode.py', '6887582a21a45a1a4b365bf6a2c2fe313cba5ea323d19a80b8f700f34c7faa8d'),
    ('history_identity.py', '2155a5537ee98e48528ceeb4fdd29644ea2166260ef49d7762da2db9d0abb56e'),
)


def _source_hashes():
    sources = [('native_model.py', hashlib.sha256(Path(__file__).read_bytes()).hexdigest())]
    for name, expected in _DEPENDENCIES:
        actual = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        if actual != expected:
            raise RuntimeError(f'reviewed package dependency changed: {name}')
        sources.append((name, actual))
    return tuple(sources)


# Verify before importing executable collaborators. This is local source
# integrity, not an authenticated release or a concurrent-filesystem guarantee.
_SOURCE_HASHES = _source_hashes()
from . import encoder as graph
from . import decode
from .history_identity import digest

IMPLEMENTATION_SHA256 = digest(['olmo-lifecycle-native-package/1', _SOURCE_HASHES])


def _implementation_identity():
    # Do not relabel already imported Python code with newly edited source bytes.
    if _source_hashes() != _SOURCE_HASHES:
        raise RuntimeError('native implementation source changed after import')
    return IMPLEMENTATION_SHA256


@dataclass(frozen=True)
class Config:
    feature_layer: int = 7
    read_layers: tuple = (3, 7, 11, 15)
    width: int = 256
    heads: int = 8
    blocks: int = 8
    max_nodes: int = 128
    max_node_tokens: int = 512
    max_context: int = 4096
    node_types: int = 5  # claim, conjunction route, alternative route, source, observation
    edge_types: int = 3


@dataclass(frozen=True)
class State:
    # Tensors are caller-read-only. Operations never mutate earlier states.
    source: torch.Tensor
    dynamic: torch.Tensor
    types: torch.Tensor
    epochs: torch.Tensor
    edges: torch.Tensor
    node_ids: tuple
    history_identity: str
    versions: tuple
    owner: int
    compute_policy: tuple
    observations: int
    source_calls: int
    relational_calls: int
    preparation_seconds: float
    update_seconds: float

    def tensor_bytes(self):
        return sum(t.numel() * t.element_size() for t in
                   (self.source, self.dynamic, self.types, self.epochs, self.edges))


class Reader(nn.Module):
    def __init__(self, hidden, width, heads):
        super().__init__()
        self.norm = nn.LayerNorm(hidden)
        self.query = nn.Linear(hidden, width)
        self.source_attention = nn.MultiheadAttention(width, heads, batch_first=True)
        self.dynamic_attention = nn.MultiheadAttention(width, heads, batch_first=True)
        self.source_out = nn.Linear(width, hidden)
        self.dynamic_out = nn.Linear(width, hidden)
        self.source_gate = nn.Parameter(torch.tensor(.1))
        self.dynamic_gate = nn.Parameter(torch.tensor(.1))

    def forward(self, hidden, state, access):
        query = self.query(self.norm(hidden))
        result = hidden
        if access in ('both', 'source'):
            source = state.source.to(query.dtype)
            value, _ = self.source_attention(query, source, source, need_weights=False)
            result = result + self.source_gate.tanh().to(hidden.dtype) * self.source_out(value).to(hidden.dtype)
        if access in ('both', 'dynamic'):
            dynamic = state.dynamic.to(query.dtype)
            value, _ = self.dynamic_attention(query, dynamic, dynamic, need_weights=False)
            result = result + self.dynamic_gate.tanh().to(hidden.dtype) * self.dynamic_out(value).to(hidden.dtype)
        return result


class _Captured(Exception):
    pass


class NativeModel(nn.Module):
    """Eager single-device or outer-episode DDP; FSDP/compile are not supported.

    Reader parameters/gates are deliberately shared across all insertion layers.
    Source capture occurs inside the outer training forward, not a separately
    DDP-wrapped backbone; that wrapper must handle conditional unused parameters.
    """
    def __init__(self, backbone, config=Config()):
        _implementation_identity()
        super().__init__()
        self.backbone, self.settings = backbone, config
        layers = backbone.model.layers
        if (not isinstance(layers, nn.ModuleList) or
                not 0 <= config.feature_layer < len(layers) or
                not config.read_layers or
                tuple(sorted(set(config.read_layers))) != config.read_layers or
                any(type(i) is not int or not 0 <= i < len(layers) for i in config.read_layers)):
            raise ValueError('invalid decoder layer binding')
        if any(type(n) is not int or n < 1 for n in
               (config.max_nodes, config.max_node_tokens, config.max_context)):
            raise ValueError('positive explicit bounds required')
        positions = getattr(backbone.config, 'max_position_embeddings', None)
        if type(positions) is not int or config.max_context > positions:
            raise ValueError('configured context exceeds explicit backbone position bound')
        self._validate_hooks()
        hidden = backbone.config.hidden_size
        self.source_projection = nn.Sequential(nn.Linear(hidden, config.width), nn.LayerNorm(config.width))
        self.encoder = graph.RelationalEncoder(graph.RelationalEncoderConfig(
            input_dim=config.width, width=config.width, heads=config.heads,
            num_layers=config.blocks, num_node_types=config.node_types,
            num_edge_types=config.edge_types, route_and_type=1, route_or_type=2,
            max_nodes=config.max_nodes))
        self.event_input = nn.Linear(2 * config.width, config.width)
        self.updater = nn.GRUCell(config.width, config.width)
        self.reader = Reader(hidden, config.width, config.heads)
        self._reading = False
        for parameter in self.parameters():
            parameter.requires_grad_(True)

    @property
    def device(self):
        return next(self.parameters()).device

    def versions(self):
        # Normal optimizer/load_state_dict changes invalidate state. Direct .data
        # mutation is unsupported. Cross-process restoration uses content hashes.
        values = [('parameter:' + name, p) for name, p in self.named_parameters()]
        values += [('buffer:' + name, p) for name, p in self.named_buffers()]
        return tuple((name, id(p), p._version, str(p.dtype), str(p.device), p.data_ptr())
                     for name, p in values)

    def _validate_hooks(self):
        layers = self.backbone.model.layers
        if (getattr(self.backbone, 'is_gradient_checkpointing', False) or
                any(getattr(layer, 'gradient_checkpointing', False) for layer in layers)):
            raise ValueError('replayed decoder hooks are not yet supported')
        if len({id(layers[i]) for i in self.settings.read_layers}) != len(self.settings.read_layers):
            raise ValueError('aliased reader layers are not supported')

    def _edges(self, rows):
        if (not isinstance(rows, (list, tuple)) or any(
                not isinstance(row, (list, tuple)) or len(row) != 3 or
                any(type(x) is not int for x in row) for row in rows)):
            raise ValueError('explicit integer edge triples required')
        return torch.tensor(rows, dtype=torch.long, device=self.device).reshape(1, -1, 3)

    def _fresh(self, state):
        if state.owner != id(self) or state.versions != self.versions():
            raise ValueError('state belongs to different or stale model weights')

    def _sync(self):
        if self.device.type == 'cuda':
            torch.cuda.synchronize(self.device)

    def _compute_policy(self):
        device_type = self.device.type
        enabled = torch.is_autocast_enabled(device_type)
        return (device_type, enabled,
                str(torch.get_autocast_dtype(device_type)) if enabled else 'none')

    def _tokens(self, tokens, bound):
        if (not isinstance(tokens, (list, tuple)) or not tokens or len(tokens) > bound or
                any(type(i) is not int or not 0 <= i < self.backbone.config.vocab_size for i in tokens)):
            raise ValueError('complete nonempty token sequence must fit the explicit bound')
        return tuple(tokens)

    def _features(self, sequences):
        self._validate_hooks()
        if self._reading:
            raise ValueError('source encoding cannot occur inside a decoder read')
        sequences = [self._tokens(row, self.settings.max_node_tokens) for row in sequences]
        ids = torch.zeros((len(sequences), max(map(len, sequences))), dtype=torch.long, device=self.device)
        mask = torch.zeros_like(ids)
        for i, row in enumerate(sequences):
            ids[i, :len(row)] = torch.tensor(row, device=self.device)
            mask[i, :len(row)] = 1
        captured = []

        def capture(_module, _args, output):
            captured.append(output[0] if isinstance(output, (tuple, list)) else output)
            raise _Captured()

        handle = self.backbone.model.layers[self.settings.feature_layer].register_forward_hook(capture)
        try:
            try:
                self.backbone(input_ids=ids, attention_mask=mask, use_cache=False)
            except _Captured:
                pass
        finally:
            handle.remove()
        if len(captured) != 1:
            raise ValueError('source capture count mismatch')
        weights = mask.to(captured[0].dtype).unsqueeze(-1)
        return (captured[0] * weights).sum(1) / weights.sum(1)

    def _process(self, features, types, edges, epochs):
        return self.encoder(features, types, edges, node_epoch=epochs).node_states

    def prepare(self, node_ids, node_tokens, node_types, edges=()):
        """Only visible source facts; no questions/targets/outcomes accepted."""
        n = len(node_ids)
        if (not 1 <= n <= self.settings.max_nodes or len(node_tokens) != n or
                len(node_types) != n or len(set(node_ids)) != n or
                any(not isinstance(x, str) or not x for x in node_ids) or
                any(type(x) is not int for x in node_types)):
            raise ValueError('invalid complete source node packet')
        for row in node_tokens:
            self._tokens(row, self.settings.max_node_tokens)
        self._sync(); start = time.perf_counter()
        source = self.source_projection(self._features(node_tokens)).unsqueeze(0)
        types = torch.tensor([node_types], dtype=torch.long, device=self.device)
        epochs = torch.full_like(types, 2)  # unversioned; no invented temporal verdicts
        edge_tensor = self._edges(edges)
        dynamic = self._process(source, types, edge_tensor, epochs)
        self._sync()
        return State(source, dynamic, types, epochs, edge_tensor, tuple(node_ids),
                     digest([node_ids, node_tokens, node_types, edges]), self.versions(), id(self),
                     self._compute_policy(),
                     0, 1, 1, time.perf_counter() - start, 0.)

    def observe(self, state, observation_id, observation_tokens, declared_edges=()):
        """Append an observed event, then learn its consequences without rereading.

        Every event is charged as a new addressable source node. Optional new edges
        must be source-declared, not derived target relations. Existing declarations
        remain historical inputs; their implications are not symbolically revised.
        """
        self._fresh(state)
        if state.compute_policy != self._compute_policy():
            raise ValueError('state update compute policy differs from preparation')
        if (not isinstance(observation_id, str) or not observation_id or
                observation_id in state.node_ids or len(state.node_ids) >= self.settings.max_nodes):
            raise ValueError('new observed identity and available capacity required')
        tokens = self._tokens(observation_tokens, self.settings.max_node_tokens)
        self._sync(); start = time.perf_counter()
        event = self.source_projection(self._features([tokens])).unsqueeze(0)
        source = torch.cat((state.source, event), dim=1)
        previous = torch.cat((state.dynamic, event), dim=1)
        inputs = self.event_input(torch.cat((source, event.expand_as(source)), dim=-1))
        learned = self.updater(inputs.reshape(-1, self.settings.width),
                               previous.reshape(-1, self.settings.width)).unsqueeze(0)
        types = torch.cat((state.types, state.types.new_tensor([[4]])), dim=1)
        epochs = torch.cat((state.epochs, state.epochs.new_tensor([[2]])), dim=1)
        additions = self._edges(declared_edges)
        edges = torch.cat((state.edges, additions), dim=1)
        dynamic = self._process(learned, types, edges, epochs)
        self._sync()
        return State(source, dynamic, types, epochs, edges, state.node_ids + (observation_id,),
                     digest([state.history_identity, observation_id, tokens, declared_edges]),
                     self.versions(), id(self), state.compute_policy, state.observations + 1,
                     state.source_calls + 1, state.relational_calls + 1,
                     state.preparation_seconds, state.update_seconds + time.perf_counter() - start)

    @contextmanager
    def reading(self, state, access='both'):
        self._fresh(state)
        if state.compute_policy != self._compute_policy():
            raise ValueError('state read compute policy differs from preparation')
        self._validate_hooks()
        if access not in ('both', 'source', 'dynamic', 'disabled') or self._reading:
            raise ValueError('invalid access or nested/concurrent decoder read')
        handles = []
        cache_binding = (id(self), state.history_identity, access, state.versions)

        def guard_cache(_module, args, kwargs):
            self._fresh(state)
            # Our supported surface supplies model inputs by keyword. Reject
            # positional cache arguments rather than silently missing a binding.
            if len(args) > 1:
                raise ValueError('cached reader calls require keyword model inputs')
            cache = kwargs.get('past_key_values')
            if cache is not None:
                bound = getattr(cache, '_foundation_state_binding', None)
                if bound != cache_binding:
                    # A brand-new empty HF Cache can be admitted; populated
                    # unbound or differently bound caches can never be reused.
                    if bound is not None or not hasattr(cache, 'get_seq_length') or cache.get_seq_length() != 0:
                        raise ValueError('decoder cache belongs to different state/access/weights')
                    cache._foundation_state_binding = cache_binding

        def bind_cache(_module, _args, output):
            cache = getattr(output, 'past_key_values', None)
            if cache is not None:
                if not hasattr(cache, 'get_seq_length'):
                    raise ValueError('only state-bindable HF Cache outputs are supported')
                cache._foundation_state_binding = cache_binding

        def read(_module, _args, output):
            hidden = output[0] if isinstance(output, (tuple, list)) else output
            value = self.reader(hidden, state, access)
            if isinstance(output, tuple):
                return type(output)(value, *output[1:]) if hasattr(output, '_fields') else (value, *output[1:])
            return [value, *output[1:]] if isinstance(output, list) else value

        self._reading = True
        try:
            handles.append(self.backbone.register_forward_pre_hook(guard_cache, with_kwargs=True))
            handles.append(self.backbone.register_forward_hook(bind_cache))
            if access != 'disabled':
                for i in self.settings.read_layers:
                    handles.append(self.backbone.model.layers[i].register_forward_hook(read))
            yield
        finally:
            for handle in handles:
                handle.remove()
            self._reading = False

    def logits(self, state, tokens, *, access='both'):
        ids = self._tokens(tokens, self.settings.max_context)
        with self.reading(state, access):
            return self.backbone(input_ids=torch.tensor([ids], device=self.device), use_cache=False).logits

    @torch.no_grad()
    def generate(self, state, prefix, *, eos_id, max_new_tokens=32, access='both'):
        self._tokens(prefix, self.settings.max_context)
        was_training = self.training
        self.eval()
        try:
            with self.reading(state, access):
                result = decode.generate_tokens(self.backbone, list(prefix), eos_id=eos_id,
                    limits=decode.DecodeLimits(max_new_tokens=max_new_tokens,
                                               max_total_tokens=self.settings.max_context))
        finally:
            self.train(was_training)
        result.update(self.receipt(state))
        result['decoder_access'] = access
        return result

    def branch(self, state):
        self._fresh(state)
        return replace(state, **{key: getattr(state, key).clone() for key in
                                 ('source', 'dynamic', 'types', 'epochs', 'edges')})

    def receipt(self, state):
        self._fresh(state)
        return dict(state_tensor_bytes=state.tensor_bytes(),
                    metadata_bytes=len(json.dumps([state.node_ids, state.history_identity]).encode()),
                    state_nodes=len(state.node_ids), observations=state.observations,
                    history_identity=state.history_identity,
                    compute_policy=state.compute_policy,
                    source_forward_calls_in_history=state.source_calls,
                    relational_forward_calls_in_history=state.relational_calls,
                    preparation_seconds=state.preparation_seconds, update_seconds=state.update_seconds,
                    representation='addressable-source-and-learned-dynamic; grows-per-observation')

    def content_identity(self):
        hasher = hashlib.sha256()
        hasher.update(digest([asdict(self.settings), self.backbone.config.to_dict(),
            _implementation_identity(), torch.__version__, importlib.metadata.version('transformers'),
            type(self.backbone).__module__, type(self.backbone).__qualname__,
            _SOURCE_HASHES]).encode())
        for name, value in self.state_dict().items():
            hasher.update(digest([name, str(value.dtype), list(value.shape)]).encode())
            hasher.update(value.detach().cpu().contiguous().reshape(-1).view(torch.uint8).numpy().tobytes())
        return hasher.hexdigest()

    def save_state(self, state, path, *, tokenizer_identity):
        """Exclusive inference-state artifact, NOT mid-unroll training resume.

        Saving detaches historical gradients. Training resumes only at an explicit
        truncation boundary or after reconstructing its differentiable window.
        Model/optimizer checkpointing stays in the shared harness.
        """
        self._fresh(state)
        if (not isinstance(tokenizer_identity, str) or len(tokenizer_identity) != 64 or
                any(c not in '0123456789abcdef' for c in tokenizer_identity)):
            raise ValueError('explicit tokenizer content identity required')
        payload = dict(format='foundation-native-state/2', model_identity=self.content_identity(),
                       tokenizer_identity=tokenizer_identity, node_ids=state.node_ids,
                       history_identity=state.history_identity, compute_policy=state.compute_policy,
                       observations=state.observations,
                       source_calls=state.source_calls, relational_calls=state.relational_calls,
                       preparation_seconds=state.preparation_seconds, update_seconds=state.update_seconds)
        payload.update({key: getattr(state, key).detach().cpu().clone() for key in
                        ('source', 'dynamic', 'types', 'epochs', 'edges')})
        with Path(path).open('xb') as stream:
            torch.save(payload, stream)
            stream.flush()
            os.fsync(stream.fileno())
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    def load_state(self, path, *, expected_sha256, tokenizer_identity):
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != expected_sha256:
            raise ValueError('state payload hash mismatch')
        payload = torch.load(path, map_location=self.device, weights_only=True)
        expected = {'format', 'model_identity', 'tokenizer_identity', 'node_ids', 'history_identity',
                    'compute_policy',
                    'observations', 'source_calls', 'relational_calls', 'preparation_seconds',
                    'update_seconds', 'source', 'dynamic', 'types', 'epochs', 'edges'}
        if type(payload) is not dict or set(payload) != expected:
            raise ValueError('state payload schema mismatch')
        if (payload.pop('format') != 'foundation-native-state/2' or
                payload.pop('model_identity') != self.content_identity() or
                payload.pop('tokenizer_identity') != tokenizer_identity):
            raise ValueError('state/model/tokenizer identity mismatch')
        source, dynamic = payload['source'], payload['dynamic']
        policy = payload['compute_policy']
        if (type(policy) is not tuple or len(policy) != 3 or
                type(policy[1]) is not bool or policy != self._compute_policy()):
            raise ValueError('state compute policy mismatch')
        if (not isinstance(source, torch.Tensor) or not isinstance(dynamic, torch.Tensor) or
                source.shape != dynamic.shape or not torch.isfinite(source).all() or
                not torch.isfinite(dynamic).all()):
            raise ValueError('invalid retained state tensors')
        self.encoder._validate(source, payload['types'], payload['edges'], payload['epochs'], None, None, None)
        if (type(payload['node_ids']) is not tuple or len(payload['node_ids']) != source.shape[1] or
                source.shape[0] != 1 or len(set(payload['node_ids'])) != len(payload['node_ids']) or
                any(not isinstance(x, str) or not x for x in payload['node_ids']) or
                any(type(payload[k]) is not int or payload[k] < 0 for k in
                    ('observations', 'source_calls', 'relational_calls'))):
            raise ValueError('invalid retained state metadata')
        return State(**payload, versions=self.versions(), owner=id(self))
