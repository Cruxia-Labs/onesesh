"""Prepare the one-shot 7B calibration SandboxCreate request offline.

Stage public weights and approved tooling through the sandbox filesystem. The
guest has no outbound network. The supplied launcher checks the files named in
bundle-manifest.json, calls the ordinary client, and exports the result.
"""
import re

from .contracts import canonical_json, digest, require, require_digest
from .modal_rpc import _sdk
from .operator_config import load_operator_config

APP = load_operator_config().app_id
IMAGE = "im-zeAJkAAdoEOMkx3M56Pc0j"
IMAGE_MANIFEST = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d"
PUBLIC_MANIFEST = "fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0"
ROOT = "/tmp/catechism"
ASSET_BYTES = 15_238_339_496
# One GiB accommodates the selected executable, installer, and bounded outputs.
MIN_FREE = ASSET_BYTES + 1024**3
TIMEOUT = 3600

# The image has a registered 'lab' user (10001:10001). The provider may enter
# as root; reduce identity before creating any writable path or executing inputs.
GUEST = """import hashlib, json, os, pwd, stat, sys, time
from pathlib import Path

spec = json.loads(sys.argv[1])
directory = Path('/tmp/catechism')
if os.getuid() == 0:
    os.setgroups([])
    os.setgid(10001)
    os.setuid(10001)
if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (10001, 10001, 10001, 10001):
    raise RuntimeError('Wrong calibration process identity')
if pwd.getpwuid(10001).pw_name != 'lab' or set(os.getgroups()) - {10001}:
    raise RuntimeError('Missing enrolled user or unexpected supplementary groups')
os.umask(0o077)
space = os.statvfs('/tmp')
if space.f_frsize * space.f_bavail < spec['minimum_free_bytes']:
    raise RuntimeError('Insufficient scratch space for the calibration')
directory.mkdir(mode=0o700)
os.chdir(directory)
marker = Path('.ready-' + hashlib.sha256(sys.argv[1].encode()).hexdigest())
while not os.path.lexists(marker):
    time.sleep(0.25)

def checked(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > maximum:
            raise ValueError('Unexpected staged input')
        raw = stream.read(maximum + 1)
        if len(raw) != info.st_size:
            raise ValueError('Staged input changed')
        return raw

checked(marker, 0)
for name, key, limit in [('input-manifest.json', 'public_manifest_sha256', 65536),
                         ('bundle-manifest.json', 'bundle_manifest_sha256', 1048576),
                         ('launch.py', 'launcher_sha256', 49152)]:
    data = checked(name, limit)
    if hashlib.sha256(data).hexdigest() != spec[key]:
        raise ValueError('Changed staged ' + name)
env = {'HOME': str(directory), 'PATH': '/opt/venv/bin:/usr/local/bin:/usr/bin:/bin',
       'LANG': 'C.UTF-8', 'HF_HUB_OFFLINE': '1', 'TRANSFORMERS_OFFLINE': '1',
       'HF_HUB_DISABLE_TELEMETRY': '1', 'OPENBLAS_NUM_THREADS': '1', 'OMP_NUM_THREADS': '1'}
os.execve(sys.executable, [sys.executable, '-I', '-B', '-c', data.decode('utf-8'), sys.argv[1]], env)
"""


def selection(*, execution_id, attempt_id, bundle_manifest_sha256, launcher_sha256):
    """Freeze ownership and exact inputs for the single independently admitted job."""
    require(type(execution_id) is str and re.fullmatch(r"exec_[0-9a-f]{32,64}", execution_id),
            "Invalid execution identity")
    require(type(attempt_id) is str and re.fullmatch(r"attempt_[0-9a-f]{32,64}", attempt_id),
            "Invalid attempt identity")
    require_digest(bundle_manifest_sha256)
    require_digest(launcher_sha256)
    return dict(schema="catechism-cloud-calibration/1", execution_id=execution_id, attempt_id=attempt_id,
                image_manifest_sha256=IMAGE_MANIFEST, public_manifest_sha256=PUBLIC_MANIFEST,
                bundle_manifest_sha256=bundle_manifest_sha256, launcher_sha256=launcher_sha256,
                minimum_free_bytes=MIN_FREE)


def create_bytes(spec):
    """Render only. Admission, credential custody, single send and collection belong to the operator."""
    keys = ("execution_id", "attempt_id", "bundle_manifest_sha256", "launcher_sha256")
    require(isinstance(spec, dict) and all(k in spec for k in keys)
            and spec == selection(**{k: spec[k] for k in keys}), "Changed calibration specification")
    api = _sdk()
    definition = api.Sandbox(
        image_id=IMAGE, name="catechism-calibration-" + digest(spec)[:32], runtime="gvisor",
        entrypoint_args=["/usr/bin/setpriv", "--no-new-privs", "/opt/venv/bin/python",
                         "-I", "-S", "-B", "-c", GUEST, canonical_json(spec).decode()],
        timeout_secs=TIMEOUT, include_oidc_identity_token=False,
        resources=api.Resources(milli_cpu=1000, milli_cpu_max=1000, memory_mb=65536, memory_mb_max=65536),
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.BLOCKED),
    )
    return api.SandboxCreateRequest(app_id=APP, definition=definition).SerializeToString(deterministic=True)
