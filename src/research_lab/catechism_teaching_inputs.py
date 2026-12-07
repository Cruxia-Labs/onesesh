"""Export an operator-selected ORDER teaching packet into the local writer's input directory."""
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import tempfile

from .backends import catechism_adapter_learn as writer
from .contracts import canonical_json, require


# The first published file identifies the exact preparation following an interruption.
_FILES = ("selection.json", "teaching.json", *writer.ROLES)


def _existing(directory_fd, expected, *, complete=False):
    names = set(os.listdir(directory_fd))
    require(names <= set(_FILES) and (not complete or names == set(_FILES)),
            "Teaching input directory contains extra or missing files")
    for name in names:
        raw = expected[name]
        prior = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        require(stat.S_ISREG(prior.st_mode) and prior.st_uid == os.geteuid()
                and stat.S_IMODE(prior.st_mode) & 0o077 == 0 and prior.st_size == len(raw),
                "Existing teaching input is foreign, shared or has the wrong size")
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory_fd)
        with os.fdopen(fd, "rb") as source:
            require(os.path.samestat(prior, os.fstat(source.fileno())), "Existing teaching input changed before reading")
            require(source.read(len(raw) + 1) == raw, "Existing teaching input differs from the selected bytes")
    return names


def stage(episode, handle, prepared, directory):
    """Read all three current grants, then publish or reopen five exact files without replacement."""
    expected = {}
    for role, limit in (("selection", 262144), ("teaching", 1024**2)):
        raw = canonical_json(prepared[role])
        require(len(raw) <= limit and hashlib.sha256(raw).hexdigest() == prepared[role + "_sha256"],
                "Prepared teaching input exceeds its limit or differs from its digest")
        expected[role + ".json"] = raw
    target = Path(directory).absolute()
    require(target.name not in ("", ".", "..") and ".." not in target.parts, "Expected a named local inputs directory")
    parent = target.parent.resolve(strict=True)
    info = parent.stat()
    require(info.st_uid == os.geteuid() and stat.S_ISDIR(info.st_mode) and (info.st_mode & 0o022) == 0,
            "Use an operator-owned parent directory without write access for other users")
    target = parent / target.name

    # Keep the development protocol, staging temporaries and incomplete files outside
    # the numerical worker's input directory. The writer authenticates the originals.
    with tempfile.TemporaryDirectory(dir=parent, prefix=".catechism-teaching-") as scratch_name:
        scratch = Path(scratch_name)
        for name, raw in expected.items():
            writer._publish(scratch / name, raw)
        receipt = writer.stage_granted_sources(episode, handle, scratch, selection_sha256=prepared["selection_sha256"])
        for role in writer.ROLES:
            expected[role] = writer.read_original(scratch / role, 8 * 1024**2)
        try:
            target.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        directory_fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            info = os.fstat(directory_fd)
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0,
                    "Use a private, operator-owned teaching input directory")
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
            existing = _existing(directory_fd, expected)
            require(episode.lab.info()["head"] == receipt["source_head"], "Authority changed before input publication")
            for name in _FILES:
                if name not in existing:
                    os.link(scratch / name, name, dst_dir_fd=directory_fd, follow_symlinks=False)
            os.fsync(directory_fd)
            _existing(directory_fd, expected, complete=True)
            require(os.path.samestat(os.fstat(directory_fd), target.lstat()), "Teaching input directory changed")
        finally:
            os.close(directory_fd)
    current = episode.lab.info()
    require((current["generation"], current["head"]) == (handle["generation"], receipt["source_head"]),
            "Authority changed during input publication; reopen the current grants before use")
    return {**receipt, "teaching_sha256": prepared["teaching_sha256"]}
