"""Fixed installed-language reader process; not an OS sandbox or acceptance.

The caller authenticates source/request expectations, owns immutable storage and
an exclusive invocation parent, and constrains container mounts/network/resources.
This process boundary configures runtime flags, bounds pipes/wall time, and never
retries a consumed directory. Retained files are private operational evidence.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import time

from . import language_checkpoint_reader as reader
from .backend_checkpoint_bytes import _directory
from .contracts import canonical_json, digest, require
from .large_model_reference import validate_reference

MAX_REQUEST = 1024 * 1024
MAX_RECEIPT = 128 * 1024
MAX_LOG = 64 * 1024  # per pipe, not a filesystem/container quota
MAX_CONTROL = 16 * 1024
SOURCE_FILES = ('language_reader_supervisor.py', *reader.SOURCE_FILES)
_ROOT = Path(__file__).resolve().parent
_SHA = re.compile(r'[a-f0-9]{64}\Z')
_BOOL_FLAGS = ('cudnn_enabled', 'cudnn_benchmark', 'cudnn_deterministic',
    'cudnn_allow_tf32', 'matmul_allow_tf32', 'matmul_allow_fp16_reduced_precision_reduction',
    'matmul_allow_bf16_reduced_precision_reduction', 'matmul_allow_fp16_accumulation',
    'flash_sdp_enabled', 'math_sdp_enabled', 'mem_efficient_sdp_enabled', 'cudnn_sdp_enabled',
    'math_sdp_fp16_bf16_reduction', 'autocast_cache_enabled')


def _strict(value, depth=0):
    require(depth <= 64, 'JSON nesting bound exceeded')
    if value is None or type(value) in (str, bool, int): return
    if type(value) is float and math.isfinite(value): return
    if type(value) is list:
        for item in value: _strict(item, depth + 1)
        return
    if type(value) is dict and all(type(k) is str for k in value):
        for item in value.values(): _strict(item, depth + 1)
        return
    raise ValueError('Exact finite JSON types required')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key')
        result[key] = value
    return result


def _parse(raw, bound):
    require(type(raw) is bytes and 0 < len(raw) <= bound, 'JSON byte bound exceeded')
    value = json.loads(raw, object_pairs_hook=_pairs)
    _strict(value)
    return value


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _path(value):
    path = Path(value)
    require(path.is_absolute() and '..' not in path.parts, 'Absolute path without traversal required')
    for parent in (*reversed(path.parents), path):
        require(not parent.is_symlink(), 'Symlink path refused')
    return path


def _read(path, bound):
    path = _path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= bound,
                'Bounded regular single-link file required')
        with os.fdopen(fd, 'rb', closefd=False) as stream: raw = stream.read(bound + 1)
        after, named = os.fstat(fd), path.lstat()
        attrs = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink')
        require(len(raw) == before.st_size and all(getattr(before, k) == getattr(after, k) == getattr(named, k)
                for k in attrs), 'File changed during read')
        return raw
    finally: os.close(fd)


def _write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw); stream.flush(); os.fsync(fd)
    finally: os.close(fd)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(directory)
    finally: os.close(directory)


def source_fingerprints():
    return {name: hashlib.sha256(_read(_ROOT / name, 2 * MAX_REQUEST)).hexdigest() for name in SOURCE_FILES}


def _settings(request):
    runtime = request['lifecycle_config']['runtime']
    for key in ('torch_threads', 'torch_interop_threads'):
        require(type(runtime[key]) is int and 1 <= runtime[key] <= 64, 'Bounded explicit thread count required')
    for key in ('deterministic_algorithms', 'deterministic_warn_only'):
        require(type(runtime[key]) is bool, 'Explicit deterministic flags required')
    flags = runtime['backend_flags']
    require(type(flags) is dict and set(flags) == set(_BOOL_FLAGS) | {'float32_matmul_precision',
            'cudnn_benchmark_limit'}, 'Exact known backend flags required')
    require(all(type(flags[k]) is bool for k in _BOOL_FLAGS) and
            flags['float32_matmul_precision'] in ('highest', 'high', 'medium') and
            (flags['cudnn_benchmark_limit'] is None or
             type(flags['cudnn_benchmark_limit']) is int and 0 <= flags['cudnn_benchmark_limit'] <= 10000),
            'Invalid runtime settings')
    return {key: runtime[key] for key in ('torch_threads', 'torch_interop_threads',
            'deterministic_algorithms', 'deterministic_warn_only', 'backend_flags')}


def _configure(settings):
    import torch
    torch.set_num_threads(settings['torch_threads'])
    torch.set_num_interop_threads(settings['torch_interop_threads'])
    torch.use_deterministic_algorithms(settings['deterministic_algorithms'],
                                      warn_only=settings['deterministic_warn_only'])
    flags = settings['backend_flags']
    torch.set_float32_matmul_precision(flags['float32_matmul_precision'])
    for name in ('enabled', 'benchmark', 'benchmark_limit', 'deterministic', 'allow_tf32'):
        if name == 'benchmark_limit' and flags['cudnn_benchmark_limit'] is None:
            # CPU-only builds expose absence, not a numeric value to normalize.
            require(torch.backends.cudnn.benchmark_limit is None, 'cuDNN limit absence differs')
        else:
            setattr(torch.backends.cudnn, name, flags['cudnn_' + name])
    for name in ('allow_tf32', 'allow_fp16_reduced_precision_reduction',
                 'allow_bf16_reduced_precision_reduction', 'allow_fp16_accumulation'):
        setattr(torch.backends.cuda.matmul, name, flags['matmul_' + name])
    for name in ('flash', 'math', 'mem_efficient', 'cudnn'):
        getattr(torch.backends.cuda, 'enable_' + name + '_sdp')(flags[name + '_sdp_enabled'])
    torch.backends.cuda.allow_fp16_bf16_reduction_math_sdp(flags['math_sdp_fp16_bf16_reduction'])
    torch.set_autocast_cache_enabled(flags['autocast_cache_enabled'])


def _environment(root, settings, visibility):
    # No inherited credentials, HOME, PYTHONPATH, preload, proxies or SDK secrets.
    return dict(PATH=os.defpath, LANG='C.UTF-8', LC_ALL='C.UTF-8',
        PYTHONDONTWRITEBYTECODE='1', OMP_NUM_THREADS=str(settings['torch_threads']),
        MKL_NUM_THREADS=str(settings['torch_threads']), OPENBLAS_NUM_THREADS=str(settings['torch_threads']),
        CUDA_VISIBLE_DEVICES=visibility, TOKENIZERS_PARALLELISM='false',
        HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1', HF_HOME=str(root / 'hf'),
        TMPDIR=str(root / 'tmp'), MODAL_CONFIG_PATH='/dev/null', AWS_CONFIG_FILE='/dev/null',
        AWS_SHARED_CREDENTIALS_FILE='/dev/null', AWS_EC2_METADATA_DISABLED='true')


def _admit(root, request, expected_request, expected_sources, timeout, visibility):
    require(type(timeout) is int and 1 <= timeout <= 3600, 'Explicit 1..3600 second timeout required')
    _strict(request); raw = canonical_json(request)
    request = _parse(raw, MAX_REQUEST)
    require(type(expected_request) is str and _SHA.fullmatch(expected_request) and
            hashlib.sha256(raw).hexdigest() == expected_request, 'Request hash differs')
    require(_same(expected_sources, source_fingerprints()) and
            _same(request['source_sha256'], {k: expected_sources[k] for k in reader.SOURCE_FILES}),
            'Source pin differs')
    root = _path(root)
    require(root.parent.is_dir() and not root.exists() and
            request['materialized_root'] == str(root / 'materialized'), 'Exclusive invocation/materialization required')
    require(request['route'] in ('generated_cpu_fixture', 'pinned_pretrained'), 'Explicit reader route required')
    if request['route'] == 'generated_cpu_fixture':
        require(visibility is None and request['lifecycle_config']['runtime']['device'] == 'cpu',
                'Generated CPU route cannot select CUDA')
        visibility = ''
    else:
        require(type(visibility) is str and 0 < len(visibility) <= 512 and
                re.fullmatch(r'[A-Za-z0-9_.,/\-]+', visibility) and
                request['construction']['device'] == request['lifecycle_config']['runtime']['device'] and
                request['construction']['device'].startswith('cuda:'), 'Explicit trusted CUDA visibility required')
    settings = _settings(request)
    return root, request, raw, settings, visibility


def _stop(process):
    try: os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError: pass
    process.wait(timeout=5)


def _execute(root, settings, visibility, timeout, *, publication_fd=None):
    """One fixed subprocess. Deadline excludes up to five seconds of cleanup."""
    deadline = time.monotonic() + timeout
    command = [sys.executable, '-I', '-B', '-m', 'research_lab.language_reader_supervisor', '--child', str(root)]
    inherited = ()
    if publication_fd is not None:
        command.extend(['--publication-fd', str(publication_fd)])
        inherited = (publication_fd,)
    process = subprocess.Popen(command,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=root, env=_environment(root, settings, visibility), close_fds=True, pass_fds=inherited, start_new_session=True)
    selector = None
    logs, counts = {}, {}
    primary = None
    try:
        selector = selectors.DefaultSelector()
        for stream, name in ((process.stdout, 'stdout'), (process.stderr, 'stderr')):
            logs[name] = open(root / (name + '.bin'), 'xb', buffering=0)
            os.chmod(root / (name + '.bin'), 0o600)
            counts[name] = 0
            os.set_blocking(stream.fileno(), False); selector.register(stream, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            require(remaining > 0, 'Reader deadline expired')
            for key, _ in selector.select(min(remaining, .1)):
                name = key.data
                block = os.read(key.fileobj.fileno(), min(65536, MAX_LOG + 1 - counts[name]))
                keep = block[:MAX_LOG-counts[name]]
                logs[name].write(keep); counts[name] += len(block)
                require(counts[name] <= MAX_LOG, 'Reader pipe output exceeded bound')
                if not block: selector.unregister(key.fileobj); key.fileobj.close()
        require(process.wait(timeout=max(.001, deadline-time.monotonic())) == 0 and
                time.monotonic() <= deadline, 'Reader did not exit successfully before deadline')
        return process.pid, counts
    except BaseException as exc:
        primary = exc
        raise
    finally:
        cleanup_errors = []
        try:
            _stop(process)
        except BaseException as error: cleanup_errors.append(error)
        if selector is not None:
            try: selector.close()
            except BaseException as error: cleanup_errors.append(error)
        for stream in (process.stdout, process.stderr):
            try:
                if not stream.closed: stream.close()
            except BaseException as error: cleanup_errors.append(error)
        for stream in logs.values():
            try: os.fsync(stream.fileno())
            except BaseException as error: cleanup_errors.append(error)
            try: stream.close()
            except BaseException as error: cleanup_errors.append(error)
        # A first process-control exception during cleanup is not downgraded to
        # an ordinary failure; a previous control exception remains primary.
        if primary is None or isinstance(primary, Exception):
            for error in cleanup_errors:
                if not isinstance(error, Exception): raise error
            if primary is None and cleanup_errors: raise cleanup_errors[0]


def _receipt(value, request, pid):
    """Closed reader/constructor schema and all request-bound semantic joins."""
    fields = {'schema', 'request_sha256', 'reference_id', 'context', 'route', 'byte_verified', 'model_loaded',
        'materialization', 'verified_objects', 'verified_bytes', 'completed_updates', 'cursor', 'tensor_sha256',
        'runtime_sha256', 'model_scope', 'optimizer_loaded', 'retained_rng_loaded', 'construction',
        'source_sha256', 'execution_profile', 'reader_pid', 'timing_seconds', 'coordinator_accepted',
        'provider_qualified', 'remote_durability_verified', 'capability_confirmed', 'authorization', 'limitations'}
    require(type(value) is dict and set(value) == fields, 'Exact reader receipt required')
    reference = validate_reference(request['reference'], expected_context=request['expected_context'],
                                   max_total_bytes=request['max_total_bytes'])
    config, step = request['lifecycle_config'], reference.completed_updates
    generated = request['route'] == 'generated_cpu_fixture'
    expected = dict(schema='language-checkpoint-load-observation/1', request_sha256=digest(request),
        reference_id=reference.id, context=request['expected_context'], route=request['route'],
        byte_verified=True, model_loaded=True, optimizer_loaded=True, retained_rng_loaded=True,
        verified_objects=[dict(role=o.role, sha256=o.sha256, size_bytes=o.size_bytes) for o in reference.objects],
        verified_bytes=sum(o.size_bytes for o in reference.objects), completed_updates=step,
        cursor=dict(global_update=step, global_batches_completed=step, within_episode=0),
        tensor_sha256=request['tensor_sha256'], runtime_sha256=digest(config['runtime']),
        source_sha256=request['source_sha256'], reader_pid=pid,
        model_scope='complete NativeModel' if config['arm'] == 'native' else 'backbone only; native memory not checkpointed',
        execution_profile='single-process CPU FP32; no DDP' if generated else
                          'single-process single-device CUDA BF16 with FP32 masters; no DDP',
        coordinator_accepted=False, provider_qualified=False, remote_durability_verified=False,
        capability_confirmed=False, authorization=False,
        materialization=dict(reference_id=reference.id, path=request['materialized_root'],
            manifest_sha256=next(o.sha256 for o in reference.objects if o.role == 'manifest'), model_loaded=False))
    require(all(_same(value[key], item) for key, item in expected.items()), 'Reader receipt join differs')
    times = value['timing_seconds']
    require(type(times) is dict and set(times) == {'materialize_and_verify', 'construct_and_load'} and
            all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in times.values()), 'Invalid reader timing')
    require(type(value['limitations']) is list and len(value['limitations']) == 5 and
            value['limitations'] == [
                'caller authenticates expectations, source, mount and immutable storage custody',
                'fresh process and writer termination are caller/supervisor obligations',
                'no training or next-update/generation test is performed by this reader',
                'asset path and exact HF config must remain compatible; no implicit relocation',
                'retained RNG scope is the existing loader scope, not every external generator'], 'Reader limitations differ')
    construction = value['construction']
    keys = {'schema', 'profile', 'model', 'revision', 'manifest_sha256', 'files', 'source_sha256',
        'torch_version', 'loader_versions', 'device', 'bf16', 'master_dtype', 'seed', 'native_config',
        'attention_implementation', 'eos_id', 'parameters', 'pinned_pretrained_bytes_loaded',
        'generated_fixture_only', 'scientific_capability', 'provider_qualified', 'deployment_authorized', 'limitation'}
    require(type(construction) is dict and set(construction) == keys, 'Exact constructor receipt required')
    manifest = _parse(request['construction']['manifest_json'].encode(), 65536)
    names = ('pretrained.py', 'native_model.py', 'encoder.py', 'decode.py', 'history_identity.py',
             'experience.py', 'input_adapter.py')
    joined = dict(schema='olmo-offline-construction/1', profile=manifest['schema'], model=manifest['model'],
        revision=manifest['revision'], files=manifest['files'],
        manifest_sha256=request['construction']['expected_manifest_sha256'],
        source_sha256={name: request['source_sha256']['backends/olmo_lifecycle_v1/' + name] for name in names},
        torch_version=request['construction']['expected_torch_version'],
        loader_versions=dict(transformers='5.2.0', tokenizers='0.22.2', safetensors='0.7.0'),
        device=config['runtime']['device'], bf16=not generated, master_dtype='torch.float32',
        seed=request['construction']['seed'], eos_id=config['eos_id'], attention_implementation='sdpa',
        pinned_pretrained_bytes_loaded=not generated, generated_fixture_only=generated,
        scientific_capability=False, provider_qualified=False, deployment_authorized=False)
    joined['native_config'] = request['construction']['native_config'] if generated else dict(
        feature_layer=7, read_layers=[3, 7, 11, 15], width=256, heads=8, blocks=8, max_nodes=128,
        max_node_tokens=512, max_context=4096, node_types=5, edge_types=3)
    joined['limitation'] = 'caller-authenticated manifest and immutable custody required across later HF pathname reads; no training or qualification'
    require(all(_same(construction[key], item) for key, item in joined.items()) and
            type(construction['parameters']) is int and construction['parameters'] > 0 and
            type(construction['native_config']) is dict and type(construction['limitation']) is str,
            'Constructor receipt join differs')
    return value


def supervise_reader(invocation_root, request, *, expected_request_sha256, expected_source_sha256,
                     timeout_seconds, cuda_visible_devices=None, publication_fd=None):
    """Consume a new directory once, or refuse. No retry/replay of partial runs."""
    _strict(expected_source_sha256)
    expected_source_sha256 = _parse(canonical_json(expected_source_sha256), MAX_CONTROL)
    root, request, raw, settings, visibility = _admit(invocation_root, request, expected_request_sha256,
        expected_source_sha256, timeout_seconds, cuda_visible_devices)
    if publication_fd is not None:
        require(type(publication_fd) is int and publication_fd >= 3, 'Explicit publication directory descriptor required')
        with _directory(request['publication_root'], held_fd=publication_fd):
            pass
    control = dict(schema='language-reader-supervisor/1', request_sha256=expected_request_sha256,
        source_sha256=expected_source_sha256, timeout_seconds=timeout_seconds,
        settings=settings, cuda_visible_devices=visibility)
    require(len(canonical_json(control)) <= MAX_CONTROL, 'Control byte bound exceeded')
    # No child starts until the exclusive directory entry has been fsynced.
    # This is local filesystem consumption, not a provider/volume commit proof.
    with _directory(root.parent) as parent:
        os.mkdir(root.name, mode=0o700, dir_fd=parent)
        os.fsync(parent)
    started = time.monotonic()
    try:
        (root / 'tmp').mkdir(mode=0o700)
        _write(root / 'request.json', raw); _write(root / 'control.json', canonical_json(control))
        if publication_fd is None:
            pid, logs = _execute(root, settings, visibility, timeout_seconds)
        else:
            with _directory(request['publication_root'], held_fd=publication_fd) as publication:
                pid, logs = _execute(root, settings, visibility, timeout_seconds, publication_fd=publication)
        require(_read(root / 'request.json', MAX_REQUEST) == raw and
                _same(_parse(_read(root / 'control.json', MAX_CONTROL), MAX_CONTROL), control) and
                _same(source_fingerprints(), expected_source_sha256), 'Invocation/source changed')
        receipt_raw = _read(root / 'reader.json', MAX_RECEIPT)
        receipt = _receipt(_parse(receipt_raw, MAX_RECEIPT), request, pid)
        origin = _parse(_read(root / 'origin.json', MAX_CONTROL), MAX_CONTROL)
        require(type(origin) is dict and set(origin) == {'schema', 'request_sha256', 'source_sha256',
                'reader_pid', 'executable', 'package_root', 'installed'} and origin['installed'] is True and
                origin['schema'] == 'language-reader-origin/1' and origin['request_sha256'] == expected_request_sha256
                and _same(origin['source_sha256'], expected_source_sha256) and type(origin['reader_pid']) is int
                and origin['reader_pid'] == pid and origin['executable'] == sys.executable
                and origin['package_root'] in {str(Path(sysconfig.get_path(k)) / 'research_lab')
                                             for k in ('purelib', 'platlib')}, 'Installed child origin differs')
        result = dict(schema='language-reader-supervision/1', request_sha256=expected_request_sha256,
            source_sha256=expected_source_sha256, invocation=str(root), process_exit_code=0,
            fresh_process=True, origin=origin, reader_receipt_sha256=hashlib.sha256(receipt_raw).hexdigest(),
            reader=receipt, output_bytes=logs, elapsed_seconds=time.monotonic()-started,
            consumed=True, retry_authorized=False, authorization=False, coordinator_accepted=False,
            provider_qualified=False, os_sandbox=False)
        result_raw = canonical_json(result)
        require(len(result_raw) <= MAX_RECEIPT + 2 * MAX_CONTROL, 'Supervisor receipt exceeds bound')
        _write(root / 'success.json', result_raw)
        return result
    except BaseException as error:
        # Never let finalization replace process-control exceptions. Partial
        # retention is possible on disk/permission failure; directory stays used.
        try:
            _write(root / 'failure.json', canonical_json(dict(schema='language-reader-failure/1',
                request_sha256=expected_request_sha256, consumed=True, retry_authorized=False,
                success=False, process_cleanup_verified=False, error_type=type(error).__name__[:128])))
        except BaseException as cleanup:
            if isinstance(error, Exception) and not isinstance(cleanup, Exception): raise
        raise


def _child(root, *, publication_fd=None):
    root = _path(root)
    require(_ROOT in {Path(sysconfig.get_path(k)) / 'research_lab' for k in ('purelib', 'platlib')},
            'Reader must be installed in this interpreter')
    raw = _read(root / 'request.json', MAX_REQUEST)
    request = _parse(raw, MAX_REQUEST)
    control = _parse(_read(root / 'control.json', MAX_CONTROL), MAX_CONTROL)
    require(set(control) == {'schema', 'request_sha256', 'source_sha256', 'timeout_seconds',
                            'settings', 'cuda_visible_devices'} and
            control['schema'] == 'language-reader-supervisor/1' and
            hashlib.sha256(raw).hexdigest() == control['request_sha256'] and
            _same(source_fingerprints(), control['source_sha256']) and
            _same(_settings(request), control['settings']) and
            request['materialized_root'] == str(root / 'materialized') and
            os.environ.get('CUDA_VISIBLE_DEVICES') == control['cuda_visible_devices'], 'Child declaration differs')
    _configure(control['settings'])
    receipt = reader.verify_checkpoint(request, publication_fd=publication_fd)
    require(_same(source_fingerprints(), control['source_sha256']), 'Child sources changed')
    _write(root / 'reader.json', canonical_json(receipt))
    _write(root / 'origin.json', canonical_json(dict(schema='language-reader-origin/1',
        request_sha256=control['request_sha256'], source_sha256=control['source_sha256'],
        reader_pid=os.getpid(), executable=sys.executable, package_root=str(_ROOT), installed=True)))
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    require(len(argv) in (2, 4) and argv[0] == '--child', 'Fixed child entrypoint only')
    if len(argv) == 2:
        return _child(argv[1])
    require(argv[2] == '--publication-fd' and re.fullmatch(r'[0-9]{1,10}', argv[3])
            and int(argv[3]) >= 3, 'Invalid inherited publication directory')
    return _child(argv[1], publication_fd=int(argv[3]))


if __name__ == '__main__':
    raise SystemExit(main())
