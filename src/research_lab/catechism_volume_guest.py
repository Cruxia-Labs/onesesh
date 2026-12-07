"""Read the nine files on the enrolled mount. Embedded verbatim in a sealed worker request."""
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
