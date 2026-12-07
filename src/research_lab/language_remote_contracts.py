"""Metadata-only language release/request contracts, with no effect authority.

Caller supplies a trusted release and the separately retained command bytes.
Validation does not authenticate that caller, install authority, consume a claim,
validate scientific command semantics, or accept a remote result. Tiny-worker
contracts remain unchanged. Command execution needs the fixed endpoint validator.
"""
import re

from .contracts import digest, require, require_digest
from .remote_worker_contracts import _plain, _binding

OPERATIONS = {'write_lifecycle', 'read_checkpoint'}
LIMITS = {'cpu': 32, 'memory_mib': 524288, 'timeout_seconds': 86400,
          'max_cost_nano_usd': 10**15, 'scratch_bytes': 2**40,
          'checkpoint_bytes': 2**40, 'command_bytes': 1024**2,
          'receipt_bytes': 2*1024**2}


def fields(value, expected):
    require(type(value) is dict and set(value) == set(expected), 'Language contract fields differ')


def identifier(value):
    require(type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,119}', value),
            'Invalid language identifier')


def validate_release(value):
    value = _plain(value)
    fields(value, {'schema', 'release_id', 'image', 'backend', 'route', 'runtime_sha256',
                   'source_sha256', 'operations', 'resource', 'caps'})
    require(value['schema'] == 'language-remote-release/1' and value['backend'] == 'olmo_lifecycle_v1',
            'Unsupported language release')
    identifier(value['release_id'])
    require(type(value['image']) is str and re.fullmatch(
        r'[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}', value['image']), 'Immutable image required')
    require(value['route'] in ('generated_cpu_fixture', 'pinned_pretrained'), 'Explicit route required')
    require(value['resource'] == ('cpu' if value['route'] == 'generated_cpu_fixture' else 'gpu'),
            'No implicit CPU fallback')
    require_digest(value['runtime_sha256'])
    sources = value['source_sha256']
    require(type(sources) is dict and 1 <= len(sources) <= 256, 'Source closure required')
    for path, sha in sources.items():
        require(re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\.py', path), 'Invalid source path')
        require_digest(sha)
    operations = value['operations']
    require(type(operations) is list and 1 <= len(operations) <= 2
            and all(type(op) is str and op in OPERATIONS for op in operations)
            and len(set(operations)) == len(operations), 'Fixed operations only')
    fields(value['caps'], LIMITS)
    for key, upper in LIMITS.items():
        cap = value['caps'][key]
        require(type(cap) is int and 0 < cap <= upper, 'Invalid language resource cap')
    return value


def validate_request(value, *, release, command):
    """Bind bounded command metadata to an original claim; never grant a start.

    ``command`` is already-decoded, duplicate-free JSON from private custody.
    No credentials, checkpoint bytes or executable code belong in it. This
    envelope accepts only its hash; the operation-specific validator must still
    verify its closed fields and enrolled paths before dispatch.
    """
    release = validate_release(release)
    value, command = _plain(value), _plain(command)
    fields(value, {'schema', 'binding', 'release_sha256', 'operation', 'route',
                   'runtime_sha256', 'command_sha256', 'resources', 'request_sha256'})
    require(value['schema'] == 'language-remote-request/1', 'Unknown language request')
    _binding(value['binding'])
    require(value['release_sha256'] == digest(release), 'Release binding differs')
    require(type(value['operation']) is str and value['operation'] in release['operations'],
            'Operation not enrolled')
    require(value['route'] == release['route'] and value['runtime_sha256'] == release['runtime_sha256'],
            'Route/runtime binding differs')
    require(value['command_sha256'] == digest(command), 'Private command binding differs')
    from .contracts import canonical_json
    require(len(canonical_json(command)) <= release['caps']['command_bytes'], 'Command exceeds envelope')
    fields(value['resources'], LIMITS)
    for key, bound in release['caps'].items():
        requested = value['resources'][key]
        require(type(requested) is int and 0 < requested <= bound, 'Resource exceeds enrolled cap')
    require(len(canonical_json(command)) <= value['resources']['command_bytes'], 'Command exceeds allocation')
    unsigned = {key: item for key, item in value.items() if key != 'request_sha256'}
    require(value['request_sha256'] == digest(unsigned), 'Request identity differs')
    return value
