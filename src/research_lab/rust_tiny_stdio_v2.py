"""One immutable-image entrypoint, two explicit and separately enrollable releases.

The V1 release retains its original training/evaluation adapter and receipts. The
prospective release only evaluates a frozen draw, using two fresh processes.
`--describe-draw` reports installed bytes. No argument consumes one bounded
bridge-v1 packet through stdin and returns its complete candidate through EOF.
"""
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
import time

from . import rust_tiny_bridge_v1 as bridge, rust_tiny_local_v1 as legacy, rust_tiny_stdio_v1 as stdio
from .contracts import canonical_json, digest, require

ADAPTER = 'rust_tiny_prospective_stdio_v1'
EXTRA_SOURCES = ('rust_tiny_stdio_v1.py', 'rust_tiny_stdio_v2.py', 'rust_tiny_package_v1.py',
                 'backends/tiny_prospective_development_v1.py', 'backends/tiny_draw_worker_v1.py',
                 'backends/tiny_draw_metrics_v1.py')
CHECKER = 'tiny_local_prospective_metrics_v1'
PROFILE = 'tiny_prospective_development_v1'
# Parent PID is checked on both sides of prctl. The image supplies the pinned
# interpreter and its numerical dependencies. No site customization is loaded.
BOOTSTRAP = '''import ctypes,os,resource,sys
parent=int(sys.argv.pop(1))
if sys.platform == 'linux':
    if os.getppid()!=parent or ctypes.CDLL(None).prctl(1,9,0,0,0)!=0 or os.getppid()!=parent:
        raise SystemExit(2)
sys.path.insert(0,sys.argv.pop(1));sys.path.insert(0,sys.argv.pop(1))
resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216))
from research_lab.backends.tiny_draw_worker_v1 import main
raise SystemExit(main())
'''


def _capture_draw():
    original, sources = legacy._capture()
    root = Path(__file__).resolve().parent
    for name in EXTRA_SOURCES:
        path = root / name
        require(path.resolve(strict=True) == path, 'Source path differs')
        sources[name] = legacy._regular(path, legacy.MAX_REQUEST_BYTES)
    doc = dict(bridge.release_document(original), schema_version=2, adapter=ADAPTER,
               source_sha256={name: bridge._sha(raw) for name, raw in sources.items()})
    del doc['release_sha256']
    doc['release_sha256'] = digest(doc)
    return doc, sources


def describe_draw():
    return _capture_draw()[0]


def _validate_release(release, expected_sha):
    """Check the V2 closure and reuse V1's exact common metadata checks."""
    bridge._hash(expected_sha)
    bridge._fields(release, bridge._RELEASE_FIELDS, 'draw_release_fields')
    sources = release['source_sha256']
    require(type(release['schema_version']) is int and release['schema_version'] == 2 and release['adapter'] == ADAPTER
            and type(sources) is dict and set(sources) == set(legacy.SOURCE_FILES) | set(EXTRA_SOURCES)
            and release['release_sha256'] == expected_sha == digest({k: v for k, v in release.items() if k != 'release_sha256'}),
            'Draw release differs')
    for hashed in sources.values():
        bridge._hash(hashed)
    original = dict(release, schema_version=1, adapter='rust_tiny_local_v1',
                    source_sha256={name: sources[name] for name in legacy.SOURCE_FILES})
    del original['release_sha256']
    original['release_sha256'] = digest(original)
    bridge.parse_release(original)


def _decode_draw(document, expected_sha, *, allow_fixture):
    bridge._fields(document, bridge._INPUT_FIELDS, 'input_fields')
    require(type(document['schema_version']) is int and document['schema_version'] == 1, 'Input version differs')
    _validate_release(document['release'], expected_sha)
    binding = bridge._execution_binding(document['execution_binding'])
    request = bridge._decode_base64(document['request_base64'], bridge.MAX_REQUEST_BYTES)
    request_sha = document['expected_request_sha256']
    require(request and bridge._sha(request) == request_sha, 'Request digest differs')
    parsed = legacy._json(request)
    require(type(parsed) is dict and canonical_json(parsed) == request and parsed.get('operation') == 'evaluate'
            and type(parsed.get('parameters')) is dict, 'Wrong draw operation')
    params = parsed['parameters']
    descriptor = params.get('draw_descriptor')
    require(params.get('evaluation_profile') == PROFILE and type(descriptor) is dict
            and set(descriptor) == {'profile','purpose','seed','boundary_sha256','generator_sha256','numpy_version','world_count','primary_metric'}
            and descriptor['profile'] == PROFILE and descriptor['purpose'] in (('episode','fixture') if allow_fixture else ('episode',))
            and descriptor['generator_sha256'] == document['release']['source_sha256']['backends/tiny_data.py']
            and descriptor['numpy_version'] == document['release']['numpy_version']
            and type(descriptor['seed']) is int and 0 <= descriptor['seed'] < 2**32
            and descriptor['seed'] not in (26100801, 26100802, 26100803, 26100804)
            and (descriptor['seed'] in (940000001, 940000002)) == (descriptor['purpose'] == 'fixture')
            and type(descriptor['world_count']) is int and descriptor['world_count'] == 256
            and descriptor['primary_metric'] == 'post_edit_mse' and digest(descriptor) == params.get('draw_descriptor_sha256'),
            'Invalid prospective selection')
    bridge._hash(descriptor['boundary_sha256'])
    encoded = document['input_blobs']
    require(type(encoded) is dict and set(encoded) in ({'checkpoint', 'training_data', 'evaluation_data'},
            {'parent_checkpoint', 'parent_manifest', 'evaluation_data'}), 'Invalid role set')
    remaining = bridge.MAX_DECODED_BYTES - len(request)
    blobs = {}
    for role, value in encoded.items():
        raw = bridge._decode_base64(value, remaining)
        require(bool(raw), 'Empty input')
        blobs[role] = raw
        remaining -= len(raw)
    refs = sorted(({'name': name, 'path': name + '.artifact', 'sha': bridge._sha(blob)} for name, blob in blobs.items()),
                  key=lambda row: row['name'])
    require(parsed['files'] == refs, 'Input closure differs')
    common = dict(parsed, parameters={k: v for k, v in params.items()
                  if k not in ('evaluation_profile','draw_descriptor','draw_descriptor_sha256')})
    common_raw = canonical_json(common)
    legacy._validate_request(common_raw, bridge._sha(common_raw), blobs)
    timeout = document['timeout_seconds']
    require(type(timeout) is int and 1 <= timeout <= 3600, 'Invalid deadline')
    return request, request_sha, blobs, timeout, binding


def parse_enrolled_draw_packet(raw, expected_release_sha256, *, allow_fixture=False):
    """Stdlib-only supervisor preflight. Grants, frozen boundary and model custody remain external.

    The caller supplies a previously enrolled digest from its own protected
    configuration. Default admission is episode-only. The image additionally
    captures the actual installed release before running and checking the draw.
    """
    _, request_sha, _, timeout, binding = _decode_draw(bridge._decode_json(raw), expected_release_sha256,
                                                      allow_fixture=allow_fixture)
    return request_sha, timeout, binding


def _child(work, mode, request_sha, manifest_sha, end):
    # stdout/stderr are bounded files in the worker's private temporary space;
    # neither diagnostics nor an incomplete checker response are exported.
    req_path = work / 'inputs/request.json'
    args = [sys.executable, '-I', '-S', '-B', '-c', BOOTSTRAP, str(os.getpid()), sysconfig.get_path('purelib'),
            str(work / 'source'), mode, '--request', str(req_path), '--request-sha256', request_sha,
            '--output', str(work / 'output')]
    if manifest_sha is not None:
        args.extend(['--manifest-sha256', manifest_sha])
    require(time.monotonic() < end, 'Numerical timeout')
    stdout = work / (mode + '.stdout')
    stderr = work / (mode + '.stderr')
    with stdout.open('xb') as out, stderr.open('xb') as err:
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err, close_fds=True,
                                 cwd=work, env=legacy._environment(work, sys.executable))
        try:
            code = child.wait(timeout=max(0, end - time.monotonic()))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
    require(code == 0 and time.monotonic() < end, 'Numerical operation failed')
    return legacy._json(legacy._regular(stdout, legacy.MAX_LOG_BYTES))


def _draw_result(document, root):
    release, sources = _capture_draw()
    request, request_sha, inputs, timeout, binding = _decode_draw(document, release['release_sha256'], allow_fixture=True)
    started = time.monotonic_ns()
    end = time.monotonic() + timeout
    for name in ('source/research_lab/backends', 'inputs', 'home', 'tmp'):
        (root / name).mkdir(mode=0o700, parents=True)
    for name, raw in sources.items():
        legacy._write_new(root / 'source/research_lab' / name, raw)
    for role, blob in inputs.items():
        legacy._write_new(root / 'inputs' / (role + '.artifact'), blob)
    legacy._write_new(root / 'inputs/request.json', request)
    producer = _child(root, 'worker', request_sha, None, end)
    require(set(producer) == {'schema_version', 'complete', 'manifest_sha256'} and type(producer['schema_version']) is int
            and producer['schema_version'] == 1 and producer['complete'] is True, 'Incomplete numerical candidate')
    manifest_sha = producer['manifest_sha256']
    bridge._hash(manifest_sha)
    checker = _child(root, 'check', request_sha, manifest_sha, end)
    slots = {'evaluation': ('evaluation.json', 'application/json', 'development'),
             'predictions': ('predictions.npz', 'application/x-npz', 'development'),
             'manifest': ('manifest.json', 'application/json', 'evidence')}
    artifacts = []
    for name, (path, media, visibility) in slots.items():
        raw = legacy._regular(root / 'output' / path, legacy.MAX_ARTIFACT_BYTES)
        artifacts.append(legacy.OwnedArtifact(name, bridge._sha(raw), raw, media, visibility))
    # Join the exact bytes reread for handoff to the independent checker's
    # receipts. A changed file after checking is never delivered as accepted.
    params = legacy._json(request)['parameters']
    verification = checker['draw_verification']
    require(type(verification) is dict and set(verification) == {'profile','purpose','descriptor_sha256','data_identity',
            'data_artifact_sha256','known_content_comparison','confirmation_comparison','other_prior_draws_comparison'}
            and verification['profile'] == PROFILE and verification['purpose'] == params['draw_descriptor']['purpose']
            and verification['descriptor_sha256'] == params['draw_descriptor_sha256']
            and verification['data_identity'] == params['evaluation_identity']
            and verification['data_artifact_sha256'] == bridge._sha(inputs['evaluation_data'])
            and verification['confirmation_comparison'] == verification['other_prior_draws_comparison'] == 'unknown',
            'Checker draw provenance differs')
    require(artifacts[-1].sha256 == manifest_sha and type(checker['schema_version']) is int
            and checker['schema_version'] == 3 and checker['kind'] == CHECKER and checker['structural_load_verified'] is False
            and checker['request_sha256'] == request_sha and checker['manifest_sha256'] == manifest_sha
            and checker['input_sha256'] == {name: bridge._sha(blob) for name, blob in inputs.items()}
            and checker['output_sha256'] == {a.name: a.sha256 for a in artifacts[:-1]}
            and checker['metrics_consistency_verified'] is True and checker['evaluation_binding_verified'] is True
            and checker['model_accepted'] is False and checker['scientific_validity_established'] is False,
            'Checker binding differs')
    receipt = canonical_json(checker)
    artifacts.append(legacy.OwnedArtifact('local_checker', bridge._sha(receipt), receipt, 'application/json', 'evidence'))
    result = legacy.LocalTinyResult(schema_version=1, outcome='completed', diagnostic_code=None,
        request_sha256=request_sha, release_sha256=release['release_sha256'], manifest_sha256=manifest_sha,
        artifacts=tuple(artifacts), child_started=True, child_reaped=True, checker_started=True, checker_reaped=True,
        structural_load_verified=False, elapsed_ns=time.monotonic_ns()-started, output_manifest_verified=True)
    return bridge._result_document(result, request_sha=request_sha, release_sha=release['release_sha256'], execution_binding=binding)


def dispatch(raw, root):
    document = bridge._decode_json(raw)
    if document['release'].get('adapter') == ADAPTER:
        return _draw_result(document, root)
    # Fall through only to the complete unchanged V1 decoder/adapter/release checks.
    release, request, request_sha, inputs, timeout, binding = bridge._parse_input(raw)
    result = legacy.run_local_tiny(request, expected_request_sha256=request_sha, input_blobs=inputs,
        workspace=root / 'run', release=release, timeout_seconds=timeout, _parent_death_guard=sys.platform == 'linux')
    return bridge._result_document(result, request_sha=request_sha, release_sha=release.release_sha256, execution_binding=binding)


def main():
    if sys.argv[1:] == ['--describe-draw']:
        print(canonical_json(describe_draw()).decode(), flush=True)
        return 0
    if sys.argv[1:] or os.getuid() == 0 or os.getgid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        return 2
    try:
        with stdio._pipe_deadline():
            raw = sys.stdin.buffer.read(bridge.MAX_DOCUMENT_BYTES + 1)
        with tempfile.TemporaryDirectory(prefix='tiny-mixed-stdio-', dir=Path('/tmp').resolve()) as path:
            output = canonical_json(dispatch(raw, Path(path)))
        require(len(output) <= bridge.MAX_DOCUMENT_BYTES, 'Response exceeds bound')
        with stdio._pipe_deadline():
            remaining = memoryview(output)
            while remaining:
                count = os.write(1, remaining)
                require(count > 0, 'Incomplete response')
                remaining = remaining[count:]
        return 0
    except Exception:
        # No positive result, no second launch. Caller must retain ambiguity.
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
