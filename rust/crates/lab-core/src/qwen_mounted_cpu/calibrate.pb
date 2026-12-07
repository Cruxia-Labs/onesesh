
ap-pcH2icmrbpDyehSFPv7l41ÓR
/usr/bin/setpriv
--no-new-privs
/opt/venv/bin/python
-I
-S
-B
-c
î6"""Read the nine files on the enrolled mount. Embedded verbatim in a sealed worker request."""
from contextlib import ExitStack
import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import sys


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def check_write_denied(directory, name):
    # Open without truncating or writing. Check the identity that will actually run the model.
    try:
        fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except OSError as error:
        if error.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise
        return
    os.close(fd)
    raise ValueError("Model source unexpectedly accepts write access: " + name)


def read_assets(mount, rows, local_parent=None):
    """Follow the provider's mounted directory alias once and pin the directory FD."""
    if local_parent is not None:
        local_parent.mkdir(mode=0o700)
    directory = os.open(mount, os.O_DIRECTORY | os.O_RDONLY)
    try:
        expected = {row["path"] for row in rows}
        if len(expected) != len(rows) or set(os.listdir(directory)) != expected:
            raise ValueError("The mounted inventory differs from the selected files")
        observed = []
        for row in rows:
            name = row["path"]
            if not name or name in (".", "..") or "/" in name:
                raise ValueError("Unexpected model filename")
            check_write_denied(directory, name)
            with ExitStack() as stack:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                reader = stack.enter_context(os.fdopen(fd, "rb"))
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode) or before.st_size != row["size_bytes"]:
                    raise ValueError("Unexpected model file size or type: " + name)
                writer = stack.enter_context((local_parent / name).open("xb")) if local_parent is not None else None
                total, hashed = 0, hashlib.sha256()
                while block := reader.read(4 * 1024**2):
                    total += len(block)
                    if total > row["size_bytes"]:
                        raise ValueError("Model file grew during read: " + name)
                    hashed.update(block)
                    if writer is not None:
                        writer.write(block)
                actual = dict(path=name, size_bytes=total, sha256=hashed.hexdigest())
                named = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if actual != row or version(before) != version(os.fstat(fd)) or version(before) != version(named):
                    raise ValueError("Model file changed or failed verification: " + name)
                observed.append(actual)
        if set(os.listdir(directory)) != expected or not os.path.samestat(os.fstat(directory), os.stat(mount)):
            raise ValueError("Mounted input inventory changed during verification")
        return observed
    finally:
        os.close(directory)


def mounted_inputs(local_parent=None):
    # argv[1] belongs to the original numerical program. Only these extra arguments are new.
    selected = json.loads(sys.argv[2])
    manifest_bytes = sys.argv[3].encode()
    if hashlib.sha256(manifest_bytes).hexdigest() != selected["manifest_sha256"]:
        raise ValueError("Changed mounted model manifest")
    rows = json.loads(manifest_bytes)["files"]
    return read_assets(selected["mount_path"], rows, local_parent)


def report_verification():
    selected = json.loads(sys.argv[2])
    rows = mounted_inputs()
    binding = hashlib.sha256(sys.argv[2].encode()).hexdigest()
    raw = canonical(dict(schema="catechism-qwen-mounted-assets/1", role="verify",
                         volume_id=selected["volume_id"], manifest_sha256=selected["manifest_sha256"],
                         size_bytes=sum(r["size_bytes"] for r in rows), verified_files=len(rows),
                         read_only=True, files=rows, selection_sha256=binding))
    # This fixed nine-row report fits in one standard catechism-result-v1 frame.
    if not 0 < len(raw) <= 2400:
        raise ValueError("Unexpected cold verification report size")
    prefix = b"catechism-result-v1 " + binding.encode() + b" "
    sys.stdout.buffer.write(prefix + b"0 " + base64.b64encode(raw) + b"\n")
    sys.stdout.buffer.write(prefix + b"end %d %s\n" % (len(raw), hashlib.sha256(raw).hexdigest().encode()))

import hashlib, json, os, pwd, stat, sys, time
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
mounted_inputs(directory / 'parent')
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

≤{"attempt_id":"attempt_3aeaa66d2c9074cd61ce15058b9de48143eb2f32","bundle_manifest_sha256":"c3fa23dceef482363674673a56da768e46d3c3506304024747fd6a51fc37ddbf","execution_id":"exec_123135d0cd35469149eea7b8c20adc1951d819ff","image_manifest_sha256":"8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d","launcher_sha256":"1350a71b1e700566eba3483936f7983096e09055ccc117fc2529a013bc45c75a","minimum_free_bytes":16312081320,"public_manifest_sha256":"fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0","schema":"catechism-cloud-calibration/1"}
Â{"guest_sha256":"ad30fb8b437fee2cd397c007f7a3fb0dc247642593ce2853b30633d0eaa05757","manifest_sha256":"fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0","maximum_nano_usd":2290000000,"memory_mib":65536,"mount_path":"/model-source/qwen","role":"calibrate","schema":"catechism-qwen-mounted-selection/1","science":{"attempt_id":"attempt_3aeaa66d2c9074cd61ce15058b9de48143eb2f32","bundle_manifest_sha256":"c3fa23dceef482363674673a56da768e46d3c3506304024747fd6a51fc37ddbf","execution_id":"exec_123135d0cd35469149eea7b8c20adc1951d819ff","image_manifest_sha256":"8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d","launcher_sha256":"1350a71b1e700566eba3483936f7983096e09055ccc117fc2529a013bc45c75a","minimum_free_bytes":16312081320,"public_manifest_sha256":"fc5fb2306a7c47ee454a8d308af31da633b2182db59d87702bbaeb7211922da0","schema":"catechism-cloud-calibration/1"},"science_sha256":"15a75930d88a96f62fea990f02547159989a1a511fb256c15126c2ac126d504f","timeout_seconds":3600,"verification_sha256":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","volume_id":"vo-abcdefghijklmnopqrstuv"}
À{
  "model": "Qwen/Qwen2.5-7B-Instruct",
  "revision": "a09a35458c702b33eeacc393d103063234e8bc28",
  "files": [
    {
      "path": "config.json",
      "size_bytes": 663,
      "sha256": "7463bb0ea78315365e6c6b74de4e73bbcc8359dfb0c5a737584e077d42c0b03c"
    },
    {
      "path": "generation_config.json",
      "size_bytes": 243,
      "sha256": "3a8f9087e486054c8a4a08dae2e5a3ba62e23da212b5b8c08bc42cb983c3459f"
    },
    {
      "path": "model.safetensors.index.json",
      "size_bytes": 27752,
      "sha256": "624bf7c47cd12468fdc16e38a47cf4f19e0415b859a223ba3c027eed2f0e1028"
    },
    {
      "path": "tokenizer.json",
      "size_bytes": 7031645,
      "sha256": "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539"
    },
    {
      "path": "tokenizer_config.json",
      "size_bytes": 7305,
      "sha256": "5b5d4f65d0acd3b2d56a35b56d374a36cbc1c8fa5cf3b3febbbfabf22f359583"
    },
    {
      "path": "model-00001-of-00004.safetensors",
      "size_bytes": 3945441440,
      "sha256": "a1333e6293854747c481288ea83b348226af178dd565c49b6f9495ba1966aba7"
    },
    {
      "path": "model-00002-of-00004.safetensors",
      "size_bytes": 3864726352,
      "sha256": "f5d25a2772cb825164a2a2c0fb6d51a87e282abf21e4dd75bc5cfb3cd0ea6185"
    },
    {
      "path": "model-00003-of-00004.safetensors",
      "size_bytes": 3864726424,
      "sha256": "8efdec4c1bc12317ae1a38dc42b595ce777738a64deea3fcb8a0a91381bcdfd5"
    },
    {
      "path": "model-00004-of-00004.safetensors",
      "size_bytes": 3556377672,
      "sha256": "1a72d403cdf0c1ec3cb7f289f17b394a01e64394c2e9b3c0f94dbce3faf879bd"
    }
  ],
  "indexed_projections": 112,
  "total_asset_bytes": 15238339496,
  "remote_shards_verified_by_content": false
}
im-zeAJkAAdoEOMkx3M56Pc0j*ÄÄË(ÄÄ8Ë8êj1
vo-abcdefghijklmnopqrstuv/model-source/qwen ≤‚gvisorÚ2catechism-mounted-0f334607ade8962f4a3e18c6e2cffbd3