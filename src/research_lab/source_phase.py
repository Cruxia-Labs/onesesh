"""Bounded source proofs for an explicitly owned synchronous phase.

Not an authority or artifact cache. Runtime/release readers own their phases.
Call finish() BEFORE a transaction commits; context exit alone is insufficient
for transactions. A phase must never surround an unlocked external callback.

One proof per lexical absolute path, with monotone reader-policy strengthening.
NOFOLLOW entails ORDINARY's checks. Upgrading an ordinary proof requires a fresh
NOFOLLOW read with identical hash and size; finish rechecks the strongest policy.
Bounds count unique lexical paths/bytes, not policy requests. No realpath/inode,
cross-phase, cross-thread or cross-task deduplication is performed.
"""
from __future__ import annotations

import asyncio
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path
import stat
import threading

from .contracts import ContractError

ORDINARY = "bounded-regular-v1"
NOFOLLOW = "bounded-nofollow-single-link-v1"
_CURRENT = ContextVar("source_phase", default=None)
_MAX_FILES = 128
_MAX_BYTES = 16 * 1024 * 1024
_MAX_DEPTH = 8


def _owner():
    try:
        task = asyncio.current_task()
    except RuntimeError:
        task = None
    return threading.get_ident(), task


def _read(path: str, policy: str):
    if policy not in {ORDINARY, NOFOLLOW}:
        raise ContractError("Unknown source reader policy")
    flags = os.O_RDONLY | os.O_NONBLOCK
    if policy == NOFOLLOW:
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_BYTES:
            raise ContractError("Source must be a bounded regular file")
        if policy == NOFOLLOW and before.st_nlink != 1:
            raise ContractError("Source requires one hard link")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            content = handle.read(_MAX_BYTES + 1)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
        if len(content) > _MAX_BYTES or any(getattr(before, f) != getattr(after, f) for f in fields):
            raise ContractError("Source changed during read or exceeded bound")
        return hashlib.sha256(content).hexdigest(), len(content)
    finally:
        os.close(fd)


class SourcePhase:
    """Single-use scope; nested phases are independent, not joined."""

    def __init__(self):
        self._proofs = {}
        self._bytes = 0
        self._active = False
        self._used = False
        self._poisoned = False
        self._token = None
        self._depth = 1

    def __enter__(self):
        if self._used:
            raise ContractError("Source phase cannot be reused")
        parent = _CURRENT.get()
        if parent is not None:
            parent._check()
            self._depth = parent._depth + 1
        if self._depth > _MAX_DEPTH:
            raise ContractError("Source phase nesting bound exceeded")
        self._used = self._active = True
        self._owner = _owner()
        self._token = _CURRENT.set(self)
        return self

    def _check(self):
        if not self._active or self._poisoned or self._owner != _owner():
            raise ContractError("Inactive, failed or foreign source phase")

    def _get(self, key):
        self._check()
        try:
            path, policy = key
            if policy not in {ORDINARY, NOFOLLOW}:
                raise ContractError("Unknown source reader policy")
            if path not in self._proofs:
                if len(self._proofs) >= _MAX_FILES:
                    raise ContractError("Source file count bound exceeded")
                proof = _read(path, policy)
                if self._bytes + proof[1] > _MAX_BYTES:
                    raise ContractError("Source phase byte bound exceeded")
                self._proofs[path] = (policy, proof)
                self._bytes += proof[1]
            else:
                retained_policy, proof = self._proofs[path]
                if retained_policy == ORDINARY and policy == NOFOLLOW:
                    stronger = _read(path, NOFOLLOW)
                    if stronger != proof:
                        raise ContractError("Source changed during policy upgrade")
                    self._proofs[path] = (NOFOLLOW, stronger)
            return self._proofs[path][1][0]
        except BaseException:
            self._poisoned = True
            raise

    def finish(self):
        """Freshly rehash all touched sources, then end reuse before commit."""
        self._check()
        try:
            for path, (policy, proof) in self._proofs.items():
                if _read(path, policy) != proof:
                    raise ContractError("Source changed before phase completion")
        except BaseException:
            self._poisoned = True
            raise
        finally:
            self._active = False
            self._proofs.clear()

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None and self._poisoned:
                raise ContractError("Failed source phase cannot succeed")
            if kind is None and self._active:
                self.finish()
        finally:
            self._active = False
            self._proofs.clear()
            _CURRENT.reset(self._token)


def _poison_owned_phase():
    phase = _CURRENT.get()
    if phase is not None and phase._active and phase._owner == _owner():
        phase._poisoned = True


def source_hash(path, *, policy=ORDINARY):
    # Keep the lexical absolute path: resolving a symlink would erase the
    # no-follow policy's meaning. This policy concerns the final component only.
    try:
        key = (os.path.abspath(os.fspath(path)), policy)
        phase = _CURRENT.get()
        if phase is None:
            return _read(*key)[0]
        return phase._get(key)
    except BaseException:
        _poison_owned_phase()
        raise


def source_map(root, names, *, policy=ORDINARY):
    """Always return a new map; callers keep their exact declared inventory."""
    try:
        return {name: source_hash(Path(root) / name, policy=policy) for name in names}
    except BaseException:
        _poison_owned_phase()
        raise
