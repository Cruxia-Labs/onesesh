"""Bounded single-process local engineering lifecycle, not a launch service.

An owner supplies the already assembled model/tokenizer and frozen workload.
No assets, providers, historical paths or canonical research records are read.
Every output root is exclusive; an incomplete root is never resumed implicitly.
Caller serializes access to the model, tokenizer, input artifacts and source.
"""
from dataclasses import dataclass
from contextlib import nullcontext
import hashlib
import importlib.metadata
import os
from pathlib import Path
import platform
import re
import resource
import time

import torch

from . import decode, episode_checkpoint, full_checkpoint_v2 as shared
from . import native_model as native, training
from .distributed import DistributedEpisodeTrainer
from .experience import Episode
from .input_adapter import InputAdapter, InputLimits


FORMAT = 'olmo-local-lifecycle/1'
SOURCE_FILES = ('lifecycle.py', 'episode_checkpoint.py', 'full_checkpoint_v2.py',
                'native_model.py', 'encoder.py', 'decode.py', 'history_identity.py',
                'input_adapter.py', 'experience.py', 'training.py', 'distributed.py',
                'distributed_helpers.py')
_ROOT = Path(__file__).resolve().parent
_LOADED_SOURCES = tuple((name, hashlib.sha256((_ROOT / name).read_bytes()).hexdigest())
                        for name in SOURCE_FILES)
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/@+\-]{0,255}\Z')
_SHA = re.compile(r'[a-f0-9]{64}\Z')


@dataclass(frozen=True)
class ResumeBoundary:
    path: Path
    manifest_sha256: str


def _hash(value):
    return hashlib.sha256(shared._json_bytes(value)).hexdigest()


def _sources():
    actual = tuple((name, hashlib.sha256((_ROOT / name).read_bytes()).hexdigest())
                   for name in SOURCE_FILES)
    if actual != _LOADED_SOURCES:
        raise ValueError('lifecycle source changed after import')
    native._implementation_identity()
    return dict(actual)


def _device_profile(device, bf16):
    if type(bf16) is not bool:
        raise ValueError('explicit boolean precision profile required')
    if device.type == 'cpu' and not bf16:
        return 'single-process CPU FP32; no DDP'
    if device.type != 'cuda' or not bf16:
        raise ValueError('only CPU FP32 or single-device CUDA BF16 is supported')
    if (torch.version.cuda is None or torch.version.hip is not None
            or not torch.cuda.is_available() or device.index is None
            or not 0 <= device.index < torch.cuda.device_count()):
        raise ValueError('actual available explicit CUDA device required')
    with torch.cuda.device(device):
        if not torch.cuda.is_bf16_supported(including_emulation=False):
            raise ValueError('native CUDA BF16 support required; no emulation fallback')
    return 'single-process single-device CUDA BF16 with FP32 masters; no DDP'


def _admit_compute(model, bf16):
    profile = _device_profile(model.device, bf16)
    if torch.is_autocast_enabled(model.device.type):
        raise ValueError('caller ambient autocast must be disabled; lifecycle owns compute contexts')
    if any(value.device != model.device for value in tuple(model.parameters()) + tuple(model.buffers())):
        raise ValueError('all model parameters and buffers must reside on the selected device')
    if any(value.dtype != torch.float32 for value in model.parameters()):
        raise ValueError('FP32 master parameters required; lifecycle never casts or moves the model')
    return profile


def _runtime(model, bf16=False):
    backend = dict(
        float32_matmul_precision=torch.get_float32_matmul_precision(),
        cudnn_enabled=torch.backends.cudnn.enabled,
        cudnn_benchmark=torch.backends.cudnn.benchmark,
        cudnn_benchmark_limit=torch.backends.cudnn.benchmark_limit,
        cudnn_deterministic=torch.backends.cudnn.deterministic,
        cudnn_allow_tf32=torch.backends.cudnn.allow_tf32,
        matmul_allow_tf32=torch.backends.cuda.matmul.allow_tf32,
        matmul_allow_fp16_reduced_precision_reduction=torch.backends.cuda.matmul.allow_fp16_reduced_precision_reduction,
        matmul_allow_bf16_reduced_precision_reduction=torch.backends.cuda.matmul.allow_bf16_reduced_precision_reduction,
        matmul_allow_fp16_accumulation=torch.backends.cuda.matmul.allow_fp16_accumulation,
        flash_sdp_enabled=torch.backends.cuda.flash_sdp_enabled(),
        math_sdp_enabled=torch.backends.cuda.math_sdp_enabled(),
        mem_efficient_sdp_enabled=torch.backends.cuda.mem_efficient_sdp_enabled(),
        cudnn_sdp_enabled=torch.backends.cuda.cudnn_sdp_enabled(),
        math_sdp_fp16_bf16_reduction=torch.backends.cuda.fp16_bf16_reduction_math_sdp_allowed(),
        autocast_cache_enabled=torch.is_autocast_cache_enabled())
    cuda = None
    if model.device.type == 'cuda':
        properties = torch.cuda.get_device_properties(model.device)
        cuda = dict(selected_device_index=model.device.index, visible_device_count=torch.cuda.device_count(),
            name=properties.name, capability=list(torch.cuda.get_device_capability(model.device)),
            total_memory_bytes=properties.total_memory, multiprocessors=properties.multi_processor_count,
            compiled_architectures=torch.cuda.get_arch_list(),
            rng_scope='shared checkpoint captures every visible CUDA generator; caller owns visibility/concurrency')
    return dict(python=platform.python_version(), system=platform.system(),
                release=platform.release(), machine=platform.machine(),
                torch=str(torch.__version__), transformers=importlib.metadata.version('transformers'),
                numpy=importlib.metadata.version('numpy'), device=str(model.device),
                torch_threads=torch.get_num_threads(), torch_interop_threads=torch.get_num_interop_threads(),
                deterministic_algorithms=torch.are_deterministic_algorithms_enabled(),
                deterministic_warn_only=torch.is_deterministic_algorithms_warn_only_enabled(),
                torch_git_version=torch.version.git_version, cuda_version=torch.version.cuda,
                cudnn_version=torch.backends.cudnn.version(), cuda_device=cuda, backend_flags=backend,
                autocast_policy=list(model._compute_policy()),
                operation_compute_policy=[model.device.type, bf16, str(torch.bfloat16) if bf16 else 'none'])


def _memory(device=None):
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    gpu = None
    if device is not None and device.type == 'cuda':
        gpu = dict(device=str(device), allocated_bytes=torch.cuda.memory_allocated(device),
            reserved_bytes=torch.cuda.memory_reserved(device),
            peak_allocated_bytes=torch.cuda.max_memory_allocated(device),
            peak_reserved_bytes=torch.cuda.max_memory_reserved(device),
            scope='selected-device PyTorch allocator; peaks since process initialization or caller last reset; lifecycle never resets',
            excludes='non-PyTorch GPU allocations and other processes; not isolated stage allocation')
    return dict(process_peak_rss_bytes=int(peak if platform.system() == 'Darwin' else peak * 1024),
                scope='host process-lifetime high-water; not isolated stage allocation', gpu=gpu)


def _synchronize(device):
    if device.type == 'cuda':
        torch.cuda.synchronize(device)


def _timed(stages, name, action, *, device):
    _synchronize(device)
    wall, cpu = time.perf_counter(), time.process_time()
    before = _memory(device)
    try:
        value = action()
    except BaseException:
        # Preserve the operation's exception even if GPU cleanup also fails.
        try:
            _synchronize(device)
        except BaseException:
            pass
        raise
    _synchronize(device)
    stages.append(dict(stage=name, wall_seconds=time.perf_counter()-wall,
                       process_cpu_seconds=time.process_time()-cpu,
                       timing_scope='host wall including selected-device completion; process CPU excludes GPU execution',
                       memory_before=before, memory_after=_memory(device)))
    return value


def _write_json(path, value):
    raw = shared._json_bytes(value)
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return dict(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw))


def _selected_sha(model, arm):
    selected = model if arm == 'native' else model.backbone
    tensors, _, _ = shared._model(selected, torch.nn.Identity())
    return shared._tensor_hash(tensors)


def _native_receipt_json(value):
    # The native receipt owns this one tuple field. Do not coerce caller input
    # or unexpected non-JSON values elsewhere in a result.
    policy = value['compute_policy']
    if (type(policy) is not tuple or len(policy) != 3 or type(policy[0]) is not str
            or type(policy[1]) is not bool or type(policy[2]) is not str):
        raise ValueError('unexpected native compute policy receipt')
    return shared._json(dict(value, compute_policy=list(policy)))


def _training_receipt_json(value):
    episodes = [dict(item, state_receipt=_native_receipt_json(item['state_receipt']))
                if 'state_receipt' in item else item for item in value['episode_receipts']]
    return shared._json(dict(value, episode_receipts=episodes))


def _cursor(step):
    return dict(global_update=step, global_batches_completed=step, within_episode=0)


def _checkpoint_descriptor(path, metadata, origin):
    raw = (path / 'manifest.json').read_bytes()
    return dict(path=str(path), origin=origin, manifest_sha256=hashlib.sha256(raw).hexdigest(),
                manifest_bytes=len(raw), payload_sha256=metadata['payload_sha256'],
                payload_bytes=metadata['payload_bytes'], tensor_sha256=metadata['tensor_sha256'],
                step=metadata['step'], cursor=metadata['cursor'])


def _resume_metadata(boundary, bindings, config):
    if type(boundary) is not ResumeBoundary or type(boundary.manifest_sha256) is not str or not _SHA.fullmatch(boundary.manifest_sha256):
        raise ValueError('explicit ResumeBoundary with exact manifest SHA required')
    path = Path(boundary.path)
    manifest = path / 'manifest.json'
    if path.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 1024*1024:
        raise ValueError('resume manifest missing, symlinked or oversized')
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != boundary.manifest_sha256:
        raise ValueError('resume manifest identity mismatch')
    metadata = shared._parse_json(raw)
    if (type(metadata) is not dict or type(metadata.get('step')) is not int or metadata['step'] != 2
            or type(metadata.get('generation')) is not int or metadata['generation'] != 2
            or shared._json_bytes(metadata.get('cursor')) != shared._json_bytes(_cursor(2))):
        raise ValueError('only explicit completed global update two may resume')
    expected = dict(bindings, selected_model_sha256=metadata.get('tensor_sha256'))
    if (type(expected['selected_model_sha256']) is not str or not _SHA.fullmatch(expected['selected_model_sha256'])
            or shared._json_bytes(metadata.get('bindings')) != shared._json_bytes(expected)
            or shared._json_bytes(metadata.get('config')) != shared._json_bytes(config)):
        raise ValueError('resume workload, model, configuration or producing content differs')
    return path, metadata, expected


def _diagnostics(root, model, adapter, episodes, arm, eos_id, *, bf16=False):
    model.eval()
    results = []
    persistence = None
    # State preparation, serialized policy, load, advance and every read share
    # one compute policy. A BF16 state is never read under an FP32 context.
    context = torch.autocast(model.device.type, dtype=torch.bfloat16) if bf16 else nullcontext()
    with torch.no_grad(), context:
        for episode_index, episode in enumerate(episodes):
            ordered = sorted(enumerate(episode.questions), key=lambda item: (item[1].after_event, item[0]))
            retained = None
            for position, (_, question) in enumerate(ordered):
                packet = episode.inference_view(question.request_id)
                inputs = adapter.compile(packet, reserved_output_tokens=8)
                retained = adapter.prepare(model, inputs) if retained is None else adapter.advance(model, retained, inputs)
                if episode_index == 0 and position == 0:
                    path = root / 'native-inference-state.pt'
                    sha = model.save_state(retained.state, path, tokenizer_identity=adapter.tokenizer_identity)
                    restored = model.load_state(path, expected_sha256=sha, tokenizer_identity=adapter.tokenizer_identity)
                    for name in ('source', 'dynamic', 'types', 'epochs', 'edges'):
                        if not torch.equal(getattr(retained.state, name), getattr(restored, name)):
                            raise ValueError('inference state roundtrip differs')
                    retained = adapter.restore(model, restored, inputs)
                    persistence = dict(sha256=sha, size_bytes=path.stat().st_size,
                        applies_to='native interface engineering state', interface_was_trained=arm == 'native',
                        restored_history=retained.state.history_identity,
                        restored_observations=retained.state.observations, tensors_equal=True)
                if arm == 'native':
                    generated = model.generate(retained.state, inputs.decoder_tokens, eos_id=eos_id, max_new_tokens=8)
                    generated = _native_receipt_json(generated)
                else:
                    generated = decode.generate_tokens(model.backbone, list(inputs.decoder_tokens), eos_id=eos_id,
                        limits=decode.DecodeLimits(max_new_tokens=8, max_total_tokens=model.settings.max_context))
                results.append(dict(episode_id=episode.episode_id, request_id=question.request_id,
                    cutoff=question.after_event, input_token_sha256=_hash(list(inputs.decoder_tokens)),
                    generated=generated, output_complete_for_reported_stop=True, capability_confirmed=False))
            if episode_index == 0:
                persistence.update(advanced_history=retained.state.history_identity,
                    advanced_observations=retained.state.observations,
                    final_state_tensor_bytes=retained.state.tensor_bytes())
                if persistence['advanced_observations'] <= persistence['restored_observations']:
                    raise ValueError('engineering state diagnostic requires actual prefix advancement')
    return dict(max_new_tokens=8, grading='none; lifecycle only', outputs=results, inference_state=persistence)


def run_lifecycle(output_root, *, model, adapter, episodes, bindings, training_config,
                  arm, eos_id, expected_torch_version, resume_from=None):
    """Three fixed whole-batch updates or explicit update-two continuation.

    CPU FP32 or explicit CUDA BF16/FP32 masters; always single-process.
    A fresh root is required even on resume.
    Failure retains any written partial root and never retries automatically.
    Caller bindings/config are detached before tokenizer or numerical work.
    """
    bindings, training_config = shared._json(bindings), shared._json(training_config)
    if type(model) is not native.NativeModel or type(adapter) is not InputAdapter:
        raise ValueError('exact packaged model and adapter required')
    if torch.distributed.is_available() and torch.distributed.is_initialized():
        raise ValueError('this lifecycle profile is single-process only')
    shared._torch_runtime(expected_torch_version)
    if (type(bindings) is not dict or set(bindings) != {'model_id', 'data_id', 'plan_id', 'tokenizer_sha256', 'initial_model_sha256'}
            or any(type(bindings[key]) is not str or not _ID.fullmatch(bindings[key]) for key in ('model_id', 'data_id', 'plan_id'))
            or any(type(bindings[key]) is not str or not _SHA.fullmatch(bindings[key]) for key in ('tokenizer_sha256', 'initial_model_sha256'))
            or bindings['tokenizer_sha256'] != adapter.tokenizer_identity):
        raise ValueError('explicit typed identity bindings required')
    if (type(training_config) is not dict or set(training_config) != {'max_output_tokens', 'bf16'}
            or type(training_config['max_output_tokens']) is not int or not 8 <= training_config['max_output_tokens'] <= 256
            or type(training_config['bf16']) is not bool or arm not in ('native', 'experience_text')
            or type(eos_id) is not int or not 0 <= eos_id < model.backbone.config.vocab_size):
        raise ValueError('explicit bounded two-arm precision profile required')
    bf16 = training_config['bf16']
    compute_profile = _admit_compute(model, bf16)
    if (type(episodes) is not tuple or len(episodes) != 2 or any(type(item) is not Episode for item in episodes)
            or any(len(item.questions) != 4 for item in episodes)):
        raise ValueError('exact two-episode four-query-each immutable workload required')
    # Detach every nested input using the experience boundary's own explicit parser.
    workload = shared._json([item.to_dict() for item in episodes])
    episodes = tuple(Episode.from_dict(item) for item in workload)
    if len({item.episode_id for item in episodes}) != 2:
        raise ValueError('duplicate episode identity')
    if any(min(q.after_event for q in item.questions) >= max(q.after_event for q in item.questions) for item in episodes):
        raise ValueError('each episode must include earlier and later cutoffs')
    if InputLimits.from_model(model) != adapter.limits:
        raise ValueError('input adapter/model limits differ')
    sources = _sources()
    runtime = _runtime(model, bf16)
    root = Path(output_root).absolute()
    if root.exists() or root.is_symlink() or not root.parent.is_dir():
        raise FileExistsError('exclusive new output root with existing parent required')
    compiled = tuple(training.compile_episode(adapter, item, eos_id=eos_id,
        max_output_tokens=training_config['max_output_tokens']) for item in episodes)
    for queries in compiled:
        for query in queries:
            adapter._model_contract(model, query.inputs)
    training._parameter_groups(model, arm)  # Full applicable FP32 trainability before output creation.
    lifecycle_config = dict(schema=FORMAT, arm=arm, eos_id=eos_id, global_updates=3,
        global_episode_batch=2, queries_per_episode=4, training_config=training_config,
        workload_sha256=_hash(workload), episode_ids=[item.episode_id for item in episodes],
        admitted_tokens_sha256=_hash([[dict(request=q.request_id, inputs=list(q.inputs.decoder_tokens),
            targets=list(q.target_tokens)) for q in queries] for queries in compiled]),
        adapter_policy_sha256=adapter.policy_identity, runtime=runtime, sources=sources,
        diagnostic_max_new_tokens=8, capability_confirmed=False)
    checkpoint_config = episode_checkpoint._config(model, arm, lifecycle_config)
    resume = None
    if resume_from is None:
        if model.content_identity() != bindings['initial_model_sha256']:
            raise ValueError('fresh model content differs from explicit initial identity')
    else:
        resume = _resume_metadata(resume_from, bindings, checkpoint_config)
    # All declared inputs and complete token admission precede filesystem effects.
    root.mkdir(mode=0o700, exist_ok=False)
    _write_json(root / 'manifest.json', dict(format=FORMAT, status='started-not-completion',
        bindings=bindings, config=lifecycle_config, resume_manifest_sha256=(None if resume is None else resume_from.manifest_sha256)))
    stages, updates, checkpoints = [], [], {}
    trainer = DistributedEpisodeTrainer(model, adapter, arm=arm, eos_id=eos_id,
        max_output_tokens=training_config['max_output_tokens'], bf16=bf16)
    if trainer.world_size != 1 or trainer.rank != 0:
        raise ValueError('single-process trainer required')
    if resume is not None:
        path, preview, expected_bindings = resume
        metadata = _timed(stages, 'restore-boundary-two', lambda: episode_checkpoint.load(path,
            model=model, optimizer=trainer.optimizer, arm=arm, bindings=expected_bindings,
            training_config=lifecycle_config, expected_cursor=_cursor(2), expected_torch_version=expected_torch_version,
            expected_step=2, expected_generation=2, expected_manifest_sha256=resume_from.manifest_sha256), device=model.device)
        if _selected_sha(model, arm) != expected_bindings['selected_model_sha256']:
            raise ValueError('restored producing tensor identity differs')
        trainer.step = metadata['step']
        checkpoints['boundary2'] = _checkpoint_descriptor(path, metadata, 'explicit-resume')
    restored_step = trainer.step
    while trainer.step < 3:
        _sources()
        if _runtime(model, bf16) != runtime:
            raise ValueError('runtime changed during lifecycle')
        receipt = _timed(stages, 'global-update-' + str(trainer.step + 1), lambda: trainer.training_step(episodes), device=model.device)
        receipt = _training_receipt_json(receipt)
        updates.append(receipt)
        _write_json(root / ('update-' + str(trainer.step) + '.json'), receipt)
        if trainer.step in (2, 3):
            path = root / ('checkpoint-' + str(trainer.step))
            checkpoint_bindings = dict(bindings, selected_model_sha256=_selected_sha(model, arm))
            metadata = _timed(stages, 'checkpoint-' + str(trainer.step), lambda: episode_checkpoint.save(path,
                model=model, optimizer=trainer.optimizer, arm=arm, bindings=checkpoint_bindings,
                training_config=lifecycle_config, step=trainer.step, cursor=_cursor(trainer.step),
                expected_torch_version=expected_torch_version), device=model.device)
            if metadata['tensor_sha256'] != checkpoint_bindings['selected_model_sha256']:
                raise ValueError('saved producing tensor identity differs')
            checkpoints['boundary2' if trainer.step == 2 else 'final3'] = _checkpoint_descriptor(path, metadata, 'this-run')
    if _runtime(model, bf16) != runtime:
        raise ValueError('runtime changed before diagnostics')
    diagnostics = _timed(stages, 'inference-engineering', lambda: _diagnostics(root, model, adapter, episodes, arm, eos_id, bf16=bf16), device=model.device)
    if _selected_sha(model, arm) != checkpoints['final3']['tensor_sha256']:
        raise ValueError('diagnostics changed saved model tensors')
    _sources()
    result = dict(format=FORMAT, status='completed-local-engineering', arm=arm,
        capability_confirmed=False, provider_qualified=False, execution_mode=compute_profile,
        initial_trainer_step=restored_step, final_trainer_step=trainer.step,
        updates_completed_here=len(updates), bindings=bindings, config=lifecycle_config,
        update_receipts=updates, checkpoints=checkpoints, diagnostics=diagnostics, stages=stages,
        memory=_memory(model.device), limitations=['generated outputs are ungraded engineering diagnostics',
            'explicit local checkpoint custody and serialized caller required',
            'partial output roots never authorize automatic retry or resume',
            'Torch version is not full environment authenticity'])
    _write_json(root / 'result.json', result)
    return result
