"""Offline constructor only; no downloader, dispatcher or qualification authority.

The pinned pretrained entrypoint requires actual CUDA BF16 availability. The
separate generated-fixture entrypoint can test CPU loader wiring, never serve
as proof that the pinned 1B asset was loaded. Caller authenticates the manifest
and owns immutable directory custody throughout HF's later pathname reads.
"""
from dataclasses import asdict, dataclass
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import random
import re
import stat


MODEL = 'allenai/OLMo-2-0425-1B'
REVISION = 'a1847dff35000b4271fa70afc5db10fd29fedbdf'
PINNED_MANIFEST_SHA256 = '1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf'
VERSIONS = {'transformers': '5.2.0', 'tokenizers': '0.22.2', 'safetensors': '0.7.0'}
_SHA = re.compile(r'[a-f0-9]{64}\Z')
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}\Z')
_SHARD = re.compile(r'model-\d{5}-of-\d{5}\.safetensors\Z')
_TEXT_FILES = {'config.json', 'tokenizer.json', 'tokenizer_config.json', 'special_tokens_map.json'}
_ROOT = Path(__file__).resolve().parent
_SOURCES = ('pretrained.py', 'native_model.py', 'encoder.py', 'decode.py', 'history_identity.py',
            'experience.py', 'input_adapter.py')
_LOADED = {name: hashlib.sha256((_ROOT / name).read_bytes()).hexdigest() for name in _SOURCES}


@dataclass(frozen=True)
class Construction:
    model: object
    adapter: object
    tokenizer: object
    eos_id: int
    evidence: dict


def _pairs(rows):
    result = {}
    for key, value in rows:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _json(raw):
    def nonfinite(_):
        raise ValueError('nonfinite JSON value')
    return json.loads(raw, object_pairs_hook=_pairs, parse_constant=nonfinite)


def _manifest(raw, expected, pinned):
    if (type(raw) is not bytes or not 0 < len(raw) <= 65536 or type(expected) is not str
            or not _SHA.fullmatch(expected) or hashlib.sha256(raw).hexdigest() != expected):
        raise ValueError('explicit exact bounded manifest bytes/hash required')
    if pinned and expected != PINNED_MANIFEST_SHA256:
        raise ValueError('not the reviewed pinned pretrained manifest')
    value = _json(raw)
    schema, model, revision = (('olmo-local-assets/1', MODEL, REVISION) if pinned else
                              ('olmo-generated-fixture-assets/1', 'generated-tiny-olmo2', 'generated'))
    if (type(value) is not dict or set(value) != {'schema', 'model', 'revision', 'files'}
            or (value['schema'], value['model'], value['revision']) != (schema, model, revision)
            or type(value['files']) is not list or not 5 <= len(value['files']) <= 32):
        raise ValueError('wrong explicit asset profile')
    names = set()
    for row in value['files']:
        if (type(row) is not dict or set(row) != {'path', 'size_bytes', 'sha256'}
                or type(row['path']) is not str or not _NAME.fullmatch(row['path'])
                or row['path'] in names or type(row['size_bytes']) is not int
                or not 0 < row['size_bytes'] <= 8 * 1024**3
                or type(row['sha256']) is not str or not _SHA.fullmatch(row['sha256'])):
            raise ValueError('invalid closed asset entry')
        names.add(row['path'])
    if not _TEXT_FILES <= names:
        raise ValueError('complete configuration/tokenizer inventory required')
    weights = names - _TEXT_FILES
    if weights != {'model.safetensors'} and not (
            'model.safetensors.index.json' in weights and len(weights) >= 2
            and all(_SHARD.fullmatch(n) for n in weights - {'model.safetensors.index.json'})):
        raise ValueError('only complete safetensors weights/index allowed; no optional files')
    if not pinned and sum(x['size_bytes'] for x in value['files']) > 16 * 1024**2:
        raise ValueError('generated-fixture byte bound exceeded')
    return value


def _verify(root, entries):
    """Adapted from deploy/verify_language_assets_v1; no deploy-time import.

    Descriptor-walk no-follow/single-link streaming checks, plus exact directory
    membership and bounded same-verified-body metadata parsing. Not a lock that
    makes subsequent third-party pathname reads immutable.
    """
    path = Path(root)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('absolute local root without traversal required')
    directory = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
    captured = {}
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        names = {entry['path'] for entry in entries}
        if set(os.listdir(directory)) != names:
            raise ValueError('asset directory differs from exact declared inventory')
        for entry in entries:
            name, size = entry['path'], entry['size_bytes']
            capture = name.endswith('.json') and name != 'tokenizer.json'
            if capture and size > 1024**2:
                raise ValueError('asset metadata exceeds bound')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size != size:
                    raise ValueError('asset type, links or size mismatch')
                digest, total, body = hashlib.sha256(), 0, bytearray()
                while True:
                    block = os.read(fd, min(8 * 1024**2, size - total + 1))
                    if not block:
                        break
                    total += len(block)
                    if total > size:
                        raise ValueError('asset grew during verification')
                    digest.update(block)
                    if capture:
                        body.extend(block)
                after = os.fstat(fd)
                named = os.stat(name, dir_fd=directory, follow_symlinks=False)
                fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink')
                if (any(getattr(before, f) != getattr(after, f) or getattr(before, f) != getattr(named, f)
                        for f in fields) or total != size or digest.hexdigest() != entry['sha256']):
                    raise ValueError('asset changed or digest mismatch')
                if capture:
                    captured[name] = _json(bytes(body))
            finally:
                os.close(fd)
        if set(os.listdir(directory)) != names:
            raise ValueError('asset inventory changed during verification')
    finally:
        os.close(directory)
    return captured


def _metadata(captured, manifest, pinned):
    config = captured['config.json']
    for body in captured.values():
        if type(body) is not dict or any(key in body for key in
                ('auto_map', 'custom_pipelines', 'quantization_config', 'adapter_config')):
            raise ValueError('custom code/quantization/adapter metadata not permitted')
    if config.get('model_type') != 'olmo2' or config.get('architectures') != ['Olmo2ForCausalLM']:
        raise ValueError('exact OLMo2 causal architecture required')
    index = captured.get('model.safetensors.index.json')
    if index is not None:
        shards = {x['path'] for x in manifest['files'] if x['path'].endswith('.safetensors')}
        if (set(index) != {'metadata', 'weight_map'} or type(index['metadata']) is not dict
                or type(index['metadata'].get('total_size')) is not int or index['metadata']['total_size'] <= 0
                or type(index['weight_map']) is not dict or not 1 <= len(index['weight_map']) <= 100000
                or any(type(k) is not str or not k or type(v) is not str for k, v in index['weight_map'].items())
                or set(index['weight_map'].values()) != shards):
            raise ValueError('index does not bind exactly the supplied shards')
    if not pinned:
        for key, limit in {'vocab_size': 1024, 'hidden_size': 64, 'intermediate_size': 256,
                           'num_hidden_layers': 4, 'num_attention_heads': 8,
                           'num_key_value_heads': 8, 'max_position_embeddings': 4096}.items():
            if type(config.get(key)) is not int or not 1 <= config[key] <= limit:
                raise ValueError('generated tiny architecture exceeds bounded fixture profile')
    return config


def _source_identity():
    actual = {name: hashlib.sha256((_ROOT / name).read_bytes()).hexdigest() for name in _SOURCES}
    if actual != _LOADED:
        raise ValueError('constructor package source changed after import')
    return actual


def _construct(root, *, manifest_bytes, expected_manifest_sha256, expected_torch_version,
               seed, device, bf16, pinned, native_config):
    manifest = _manifest(manifest_bytes, expected_manifest_sha256, pinned)
    if type(seed) is not int or not 0 <= seed < 2**63:
        raise ValueError('explicit bounded integer seed required')
    sources = _source_identity()
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, Olmo2ForCausalLM
    from .native_model import Config, NativeModel
    from .input_adapter import InputAdapter, InputLimits
    if (type(expected_torch_version) is not str or expected_torch_version != str(torch.__version__)
            or any(importlib.metadata.version(k) != v for k, v in VERSIONS.items())):
        raise ValueError('unqualified installed loader version')
    if torch.get_default_dtype() != torch.float32 or torch.get_default_device() != torch.device('cpu'):
        raise ValueError('CPU default construction with FP32 masters required')
    device = torch.device(device)
    if pinned:
        if (bf16 is not True or device.type != 'cuda' or device.index is None
                or torch.version.cuda is None or torch.version.hip is not None
                or not torch.cuda.is_available() or not 0 <= device.index < torch.cuda.device_count()):
            raise ValueError('real explicit CUDA BF16 device required for pretrained construction')
        with torch.cuda.device(device):
            if not torch.cuda.is_bf16_supported(including_emulation=False):
                raise ValueError('native CUDA BF16 support required')
        settings = Config()
    else:
        if device != torch.device('cpu') or bf16 is not False or type(native_config) is not Config:
            raise ValueError('generated fixture requires explicit CPU FP32/native config')
        settings = native_config
        caps = {'feature_layer': 3, 'width': 32, 'heads': 8, 'blocks': 2, 'max_nodes': 32,
                'max_node_tokens': 128, 'max_context': 1024, 'node_types': 5, 'edge_types': 3}
        if (any(type(getattr(settings, k)) is not int or not (0 if k == 'feature_layer' else 1) <= getattr(settings, k) <= cap
                for k, cap in caps.items()) or type(settings.read_layers) is not tuple
                or not settings.read_layers or any(type(x) is not int or not 0 <= x < 4 for x in settings.read_layers)):
            raise ValueError('generated native fixture exceeds bounded profile')
    if torch.is_autocast_enabled(device.type):
        raise ValueError('constructor requires autocast disabled')
    captured = _verify(root, manifest['files'])
    config = _metadata(captured, manifest, pinned)
    if settings.feature_layer >= config['num_hidden_layers'] or any(x >= config['num_hidden_layers'] for x in settings.read_layers):
        raise ValueError('native readout layer exceeds supplied backbone')
    torch.manual_seed(seed)
    random.seed(seed)
    # Fixed local-only public loader path. No custom kwargs, device map, remote
    # code, pickle fallback, generation-config file or adapter are admitted.
    tokenizer = AutoTokenizer.from_pretrained(Path(root), local_files_only=True, trust_remote_code=False, token=False)
    backbone, loading = AutoModelForCausalLM.from_pretrained(Path(root), local_files_only=True,
        trust_remote_code=False, token=False, dtype=torch.float32, attn_implementation='sdpa',
        use_safetensors=True, weights_only=True, output_loading_info=True)
    if type(backbone) is not Olmo2ForCausalLM or any(loading.values()):
        raise ValueError('backbone type or complete weight loading failed')
    if (type(tokenizer.eos_token_id) is not int or not 0 <= tokenizer.eos_token_id < config['vocab_size']
            or tokenizer.eos_token_id != config['eos_token_id']):
        raise ValueError('tokenizer/backbone EOS differs')
    backbone = backbone.to(device)
    backbone.config.use_cache = False
    model = NativeModel(backbone, settings).to(device)
    if any(p.dtype != torch.float32 or p.device != device or not p.requires_grad for p in model.parameters()):
        raise ValueError('full FP32 master model construction failed')
    tokenizer_sha = next(x['sha256'] for x in manifest['files'] if x['path'] == 'tokenizer.json')
    adapter = InputAdapter(tokenizer, tokenizer_identity=tokenizer_sha, limits=InputLimits.from_model(model))
    if _source_identity() != sources:
        raise ValueError('constructor source drift')
    native_values = asdict(settings)
    native_values['read_layers'] = list(native_values['read_layers'])
    evidence = dict(schema='olmo-offline-construction/1', profile=manifest['schema'],
        model=manifest['model'], revision=manifest['revision'], manifest_sha256=expected_manifest_sha256,
        files=manifest['files'], source_sha256=sources, torch_version=str(torch.__version__),
        loader_versions=dict(VERSIONS), device=str(device), bf16=bf16, master_dtype='torch.float32',
        seed=seed, native_config=native_values, attention_implementation=backbone.config._attn_implementation,
        eos_id=tokenizer.eos_token_id, parameters=sum(p.numel() for p in model.parameters()),
        pinned_pretrained_bytes_loaded=pinned, generated_fixture_only=not pinned,
        scientific_capability=False, provider_qualified=False, deployment_authorized=False,
        limitation='caller-authenticated manifest and immutable custody required across later HF pathname reads; no training or qualification')
    return Construction(model, adapter, tokenizer, tokenizer.eos_token_id, evidence)


def construct_pretrained(root, *, manifest_bytes, expected_manifest_sha256,
                         expected_torch_version, device, bf16, seed):
    """Only the exact reviewed seven-file OLMo asset and real CUDA/BF16 profile."""
    return _construct(root, manifest_bytes=manifest_bytes, expected_manifest_sha256=expected_manifest_sha256,
        expected_torch_version=expected_torch_version, device=device, bf16=bf16, seed=seed,
        pinned=True, native_config=None)


def construct_tiny_fixture(root, *, manifest_bytes, expected_manifest_sha256,
                          expected_torch_version, seed, native_config):
    """Explicitly generated local fixture, never pinned-pretrained acceptance."""
    return _construct(root, manifest_bytes=manifest_bytes, expected_manifest_sha256=expected_manifest_sha256,
        expected_torch_version=expected_torch_version, seed=seed, native_config=native_config,
        device='cpu', bf16=False, pinned=False)
