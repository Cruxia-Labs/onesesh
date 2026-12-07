"""Closed language-writer command preflight; no filesystem, model or provider IO.

Enrollment and binding must come from coordinator authority, never worker claims.
This does not consume a grant. Actual constructor verifies asset bytes and runtime
inside the admitted isolated worker. No arbitrary callable or command is accepted.
"""
import hashlib
from pathlib import PurePosixPath
import re

from .contracts import digest, require, require_digest
from .language_remote_contracts import fields
from .remote_worker_contracts import _plain, _binding
from .backends.olmo_lifecycle_v1.experience import Episode


def validate_writer_command(command, *, enrollment, binding):
    command, enrollment, binding = _plain(command), _plain(enrollment), _plain(binding)
    _binding(binding)
    fields(enrollment, {'schema', 'route', 'arm', 'construction_sha256', 'asset_manifest_sha256',
                        'workload_sha256', 'asset_root', 'scratch_root', 'publication_root',
                        'volume', 'max_checkpoint_bytes'})
    require(enrollment['schema'] == 'language-writer-enrollment/1', 'Unknown writer enrollment')
    require(enrollment['route'] in ('generated_cpu_fixture', 'pinned_pretrained'), 'Explicit route required')
    require(enrollment['arm'] in ('native', 'experience_text'), 'Unknown writer arm')
    for key in ('construction_sha256', 'asset_manifest_sha256', 'workload_sha256'):
        require_digest(enrollment[key])
    roots = []
    for key in ('asset_root', 'scratch_root', 'publication_root'):
        value = enrollment[key]
        require(type(value) is str and '\\' not in value and '\x00' not in value,
                'Invalid enrolled storage root')
        path = PurePosixPath(value)
        require(path.is_absolute() and '..' not in path.parts and str(path) == value
                and value != '/', 'Canonical absolute storage root required')
        roots.append(path)
    require(all(a != b and a not in b.parents and b not in a.parents
                for i, a in enumerate(roots) for b in roots[i+1:]), 'Storage roots overlap')
    require(type(enrollment['volume']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', enrollment['volume']),
            'Invalid volume identity')
    bound = enrollment['max_checkpoint_bytes']
    require(type(bound) is int and 0 < bound <= 2**40, 'Checkpoint bound required')
    fields(command, {'schema', 'route', 'arm', 'construction', 'episodes'})
    require(command['schema'] == 'language-writer-command/1' and command['route'] == enrollment['route']
            and command['arm'] == enrollment['arm'], 'Writer route/arm differs')
    constructor = command['construction']
    base = {'manifest_json', 'expected_manifest_sha256', 'expected_torch_version', 'seed'}
    fields(constructor, base | ({'native_config'} if command['route'] == 'generated_cpu_fixture'
                               else {'device', 'bf16'}))
    require(digest(constructor) == enrollment['construction_sha256'], 'Constructor differs from enrollment')
    require(type(constructor['manifest_json']) is str
            and hashlib.sha256(constructor['manifest_json'].encode()).hexdigest()
                == constructor['expected_manifest_sha256'] == enrollment['asset_manifest_sha256'],
            'Asset manifest identity differs')
    require(type(constructor['seed']) is int and 0 <= constructor['seed'] < 2**63, 'Invalid seed')
    require(type(constructor['expected_torch_version']) is str
            and re.fullmatch(r'[0-9A-Za-z.+_-]{1,80}', constructor['expected_torch_version']), 'Invalid Torch pin')
    if command['route'] == 'pinned_pretrained':
        require(constructor['bf16'] is True and type(constructor['device']) is str
                and re.fullmatch(r'cuda:[0-9]{1,2}', constructor['device']), 'Indexed CUDA BF16 required')
    rows = command['episodes']
    require(type(rows) is list and len(rows) == 2 and digest(rows) == enrollment['workload_sha256'],
            'Exact enrolled workload required')
    episodes = [Episode.from_dict(row) for row in rows]
    require(len({ep.episode_id for ep in episodes}) == 2
            and all(len(ep.questions) == 4 and
                    min(q.after_event for q in ep.questions) < max(q.after_event for q in ep.questions)
                    for ep in episodes), 'Two histories with four early/late questions required')
    suffix = PurePosixPath(binding['execution_id']) / binding['attempt_id']
    return dict(command=command, enrollment_sha256=digest(enrollment),
                command_sha256=digest(command), binding=binding,
                asset_root=enrollment['asset_root'],
                output_root=str(roots[1] / suffix / 'run'),
                publication_root=str(roots[2] / suffix),
                volume=enrollment['volume'], max_checkpoint_bytes=bound,
                start_authorized=False, provider_qualified=False)
