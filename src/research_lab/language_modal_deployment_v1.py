"""Fixed language deployment graph; observations, never effect authority.

Caller owns a consumed durable deployment intent, budget and authenticated client
on its existing loop before calling deploy_language_worker. Phase A has neither
Secret, enrollment nor data mounts; phase B replaces only its exact registered
function. Scientific admission remains unconsumed until the original start API.
"""
from dataclasses import dataclass, field, asdict
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
import time

from .contracts import ContractError, canonical_json, digest
from . import modal_deployment_transport as base
from . import language_modal_contract_v1 as contract
from .language_modal_entry_v1 import ENROLLMENT_PATH, TOKEN_ENV
from .language_remote_contracts import validate_request

MODULE = 'research_lab.language_modal_entry_v1'
FUNCTION = 'modal_language_worker'
BASE_SHA256 = '55378ae4e80cc2cf43863be5155f989fddd9f88f71f6baf94e4709a46e2cea07'
SDK_SOURCES = {
    'app.py': '23ac2914f3e89c2eb59c9ee5002c0ce6ea92b5ff88a8d12af352fdf3740ebdc7',
    '_functions.py': '27d9fac02dcb896fd2e62b1de0566c12b594b35c116e4fb91ba58ca7258eca6e',
    'image.py': '10777340c3c15ed6f01c16a3649002fae2c2ca917e0e835b074bcc5957da6797',
    'mount.py': '164a40b90f0ca3614737036d5a1b8dc2f3a6343714c64e3063d5869ed2d86ba9',
    'secret.py': '378e20ef98c9f2bf24722b7853f9b956ef40750c22f695c57a1a4abe23fc6a64',
    'volume.py': '3edc41a7881748805a0e8a1b48083027d4e74f272bfbadff541bd3b0855ece40',
    '_resolver.py': 'bbd19d947a37525ff8d01f7b2c7d2f4ab8ed10907ffd67917fe3a8efdbd298f1',
    '_object.py': 'd78e18acd9d31bbeef2bf3c01d153d185c4704e96dd8f585813517a605f80509',
    '_load_context.py': '0ef7ce58d4debc4987a9d96ed3e01e3bfd3724286b9808e8ba9829a4f556d8f7',
    '_serialization.py': '61ce1ccebb7cc77c645f8de826781bec1488e333e0b4156e89f62bc5309db004',
    '_grpc_client.py': '1bc8164170a1b6cb918325caf6470f88f3585ce61b97f9bd073d8054125bfb3b',
    'runner.py': 'c880753c4e4419dbcb58f3f29b24f83f42989624449c57fe300b542e5ded54dd',
    '_utils/function_utils.py': 'e4d4eeb3e35df6e4fa7eb340f42e88fd05239d782badcfcfdad222d608c23ec5',
    '_resources.py': '2da9fb6a258dd8875b21e24822b99066ab7e04b9d6d8ae6b324e660749237389',
    '_utils/mount_utils.py': '6255a13bf69a42397fc832be168d1dcdb1906afe7eb472f51f91431084fd6f1a',
    'retries.py': 'bcf59628ff85468949c1306e2cf5dd5aa1d5eda25f490160116eef8650415d14',
    '_utils/git_utils.py': 'aad514e8902db45e7967162ae75cb9e4e479f01d2d0cf66c6562b97497ba5b98',
    '_utils/async_utils.py': 'cbe9934a2da8c5738c92be8f771c311033b14bafff9e76e3420dc7b628a8bc3a',
}
SOURCE_FILES = ('language_modal_deployment_v1.py', 'language_modal_deployment_transport_v1.py',
                'language_modal_deployment_effects_v1.py', 'language_modal_deployer_v1.py')


class LanguageDeploymentError(ContractError):
    def __init__(self, reason): super().__init__('Language deployment refused: ' + reason)


def need(value, reason):
    if not value: raise LanguageDeploymentError(reason)


def sources():
    root = Path(__file__).parent
    return {**contract.sources(), **{p: hashlib.sha256((root/p).read_bytes()).hexdigest() for p in SOURCE_FILES}}


def check_sources(expected):
    need(type(expected) is dict and expected == sources(), 'explicit_source_pins')
    need(hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest() == BASE_SHA256, 'base_source')
    need(importlib.metadata.version('modal') == '1.4.2', 'sdk_version')
    import modal
    root = Path(modal.__file__).parent
    need(all(hashlib.sha256((root/name).read_bytes()).hexdigest() == sha for name, sha in SDK_SOURCES.items()), 'sdk_sources')
    base._sdk()  # exact pinned protobuf descriptor as well as package version


@dataclass(frozen=True, slots=True)
class LanguageDeploymentConfig:
    role: str
    phase: str
    app_name: str
    other_role_app_name: str
    environment_name: str
    modal_image_id: str
    image: str  # separately qualified OCI digest, not inferred from Modal ID
    account_scope_sha256: str
    cpu: int
    memory_mib: int
    timeout_seconds: int
    gpu: str | None  # None or explicit single-device type (no ANY/count fallback)
    expected_app_id: str | None = None
    expected_function_id: str | None = None
    other_role_app_id: str | None = None
    asset_volume_id: str | None = None
    publication_volume_id: str | None = None
    scratch_volume_id: str | None = None
    asset_root: str | None = None
    publication_root: str | None = None
    scratch_root: str | None = None
    enrollment_bytes: bytes | None = field(default=None, repr=False)
    expected_enrollment_sha256: str | None = None
    admission_bytes: bytes | None = field(default=None, repr=False)
    expected_admission_sha256: str | None = None
    token: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class LanguageDeploymentResult:
    phase: str
    role: str
    app_id: str
    function_id: str
    definition_id: str
    modal_image_id: str
    plan_sha256: str
    enrollment_sha256: str | None
    receipt_ordinals: tuple[int, ...]
    status: str = 'deployment_response_received'
    deployment_qualified: bool = False
    dispatch_authorized: bool = False
    scientific_result_accepted: bool = False


def plan_sha256(config):
    value = asdict(config)
    for name in ('enrollment_bytes', 'admission_bytes', 'token'):
        raw = value.pop(name)
        value[name + '_sha256'] = hashlib.sha256(raw.encode() if type(raw) is str else raw).hexdigest() if raw is not None else None
    return digest(value)


def validate(config):
    need(type(config) is LanguageDeploymentConfig, 'exact_config')
    c = config
    need(c.role in ('writer', 'reader') and c.phase in ('A', 'B'), 'role_phase')
    need(all(type(v) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,62}', v)
             for v in (c.app_name, c.other_role_app_name, c.environment_name))
         and c.app_name != c.other_role_app_name, 'separate_role_names')
    need(base._identifier(c.modal_image_id, 'im') and base._sha(c.account_scope_sha256)
         and type(c.image) is str and re.fullmatch(r'[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}', c.image), 'image_account')
    need(type(c.cpu) is int and 1 <= c.cpu <= 32 and type(c.memory_mib) is int and 128 <= c.memory_mib <= 524288
         and type(c.timeout_seconds) is int and 1 <= c.timeout_seconds <= (3600 if c.role == 'reader' else 86400), 'resources')
    need(c.gpu is None or type(c.gpu) is str and c.gpu in ('T4', 'L4', 'A10G', 'L40S', 'A100-40GB', 'A100-80GB', 'H100'), 'explicit_gpu')
    private = (c.expected_app_id, c.expected_function_id, c.other_role_app_id, c.asset_volume_id,
               c.publication_volume_id, c.scratch_volume_id, c.asset_root, c.publication_root, c.scratch_root,
               c.enrollment_bytes, c.expected_enrollment_sha256, c.admission_bytes, c.expected_admission_sha256, c.token)
    if c.phase == 'A':
        need(all(v is None for v in private), 'unarmed_bootstrap')
        return None
    need(base._identifier(c.expected_app_id, 'ap') and base._identifier(c.other_role_app_id, 'ap')
         and c.expected_app_id != c.other_role_app_id and base._identifier(c.expected_function_id, 'fu'), 'separate_exact_ids')
    ids = (c.asset_volume_id, c.publication_volume_id, c.scratch_volume_id)
    need(all(base._identifier(v, 'vo') for v in ids) and len(set(ids)) == 3, 'separate_exact_volumes')
    roots = (c.asset_root, c.publication_root, c.scratch_root)
    need(all(type(p) is str and re.fullmatch(r'/[A-Za-z0-9_./-]{1,200}', p) and str(PurePosixPath(p)) == p
             and '..' not in PurePosixPath(p).parts and p.startswith('/mnt/') for p in roots), 'scoped_mount_roots')
    need(all(a != b and PurePosixPath(a) not in PurePosixPath(b).parents and PurePosixPath(b) not in PurePosixPath(a).parents
             for i,a in enumerate(roots) for b in roots[i+1:]), 'overlapping_roots')
    need(base._sha(c.expected_enrollment_sha256) and base._sha(c.expected_admission_sha256) and base._sha(c.token), 'explicit_private_pins')
    enrollment = contract.validate(contract.parse(c.enrollment_bytes, contract.MAX_ENROLLMENT))
    admission = contract.parse(c.admission_bytes, 4*1024**2)
    need(hashlib.sha256(c.enrollment_bytes).hexdigest() == c.expected_enrollment_sha256
         and hashlib.sha256(c.admission_bytes).hexdigest() == c.expected_admission_sha256, 'private_bytes_changed')
    required = {'request','release','command','enrollment','resolved','token_sha256','expires_at','source_sha256','grant'}
    need(type(admission) is dict and set(admission) == (required | ({'assessment'} if c.role == 'reader' else set()))
         and admission['grant'] is None, 'original_unconsumed_admission')
    request = validate_request(admission['request'], release=admission['release'], command=admission['command'])
    deployment = dict(account_scope_sha256=c.account_scope_sha256, deployment_id=c.expected_app_id,
                      function_id=c.expected_function_id, image=c.image, worker_release_sha256=digest(admission['release']))
    need(enrollment['deployment'] == deployment and enrollment['role'] == c.role
         and enrollment['request_sha256'] == request['request_sha256'] and enrollment['release_sha256'] == digest(admission['release'])
         and enrollment['token_sha256'] == admission['token_sha256'] == hashlib.sha256(c.token.encode()).hexdigest()
         and enrollment['expires_at'] == admission['expires_at'] > time.time()
         and enrollment['timeout_seconds'] == c.timeout_seconds == request['resources']['timeout_seconds']
         and c.cpu == request['resources']['cpu'] and c.memory_mib == request['resources']['memory_mib']
         and c.image == admission['release']['image'], 'admission_identity')
    need(enrollment['binding_id'] == ('ladm_' + request['request_sha256'] if c.role == 'writer' else 'lrdr_' + digest(request))
         and all(enrollment['publication_release']['sources'].get(name) == sha
                 for name,sha in admission['release']['source_sha256'].items()), 'scientific_source_binding')
    need(request['operation'] == ('write_lifecycle' if c.role == 'writer' else 'read_checkpoint')
         and all(admission['enrollment'].get(k) == getattr(c, k) for k in ('asset_root','publication_root','scratch_root')),
         'scientific_storage')
    from .language_read import validate_visibility
    validate_visibility(request['route'], enrollment['cuda_visible_devices'])
    need((c.gpu is None) == (request['route'] == 'generated_cpu_fixture'), 'scientific_compute')
    # These copied bytes are a join to a caller-pinned original record, not a
    # reimplementation of its producer/parent/current-claim authority checks.
    return enrollment


async def deploy_language_worker(config, *, transport):
    """One fixed SDK graph; caller retains private receipts in its own finally.

    This does not authenticate copied admission bytes or install qualification.
    A dedicated non-repository working directory avoids ambient SDK git metadata.
    No client/loop lifecycle is acquired here; the actual caller task must remain
    in custody until it exits, including timeout or cancelled SDK orchestration.
    """
    from .language_modal_deployment_transport_v1 import LanguageDeploymentTransport
    need(type(transport) is LanguageDeploymentTransport, 'exact_transport')
    enrollment = validate(config)
    transport.claim(config)  # source and graph checks before any await
    import modal
    from .language_modal_entry_v1 import modal_language_worker
    root = None; primary = None
    try:
        image = modal.Image.from_id(config.modal_image_id)
        secrets, volumes = [], {}
        if enrollment is not None:
            root = tempfile.TemporaryDirectory(prefix='language-deployment-')
            path = Path(root.name)/'enrollment.json'
            fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
            failure = None
            try:
                raw = config.enrollment_bytes; offset = 0
                while offset < len(raw):
                    written = os.write(fd, raw[offset:]); need(written > 0, 'snapshot_write'); offset += written
                os.fsync(fd)
            except BaseException as error: failure = error; raise
            finally:
                try: os.close(fd)
                except BaseException as error:
                    if failure is None or isinstance(failure, Exception) and not isinstance(error, Exception): raise
            image = image.add_local_file(path, str(ENROLLMENT_PATH), copy=False)
            secrets = [modal.Secret.from_dict({TOKEN_ENV: config.token})]
            volumes = {config.asset_root: modal.Volume.from_id(config.asset_volume_id).read_only(),
                       config.publication_root: modal.Volume.from_id(config.publication_volume_id),
                       config.scratch_root: modal.Volume.from_id(config.scratch_volume_id)}
            if config.role == 'reader': volumes[config.publication_root] = volumes[config.publication_root].read_only()
        app = modal.App(config.app_name, include_source=False)
        function = app.function(image=image, secrets=secrets, volumes=volumes,
            cpu=(config.cpu, config.cpu), memory=(config.memory_mib, config.memory_mib),
            timeout=config.timeout_seconds, startup_timeout=config.timeout_seconds, gpu=config.gpu,
            min_containers=0, buffer_containers=0, max_containers=1, retries=0, serialized=False,
            include_source=False, enable_memory_snapshot=False, single_use_containers=True,
            restrict_modal_access=True, is_generator=False, i6pn=False, _experimental_restrict_output=True)(modal_language_worker)
        await app.deploy.aio(client=transport.client, environment_name=config.environment_name, strategy='rolling')
        return transport.result(app.app_id, function.object_id)
    except BaseException as error: primary = error; raise
    finally:
        try:
            if root is not None: root.cleanup()
        except BaseException as error:
            if primary is None or isinstance(primary, Exception) and not isinstance(error, Exception): raise
