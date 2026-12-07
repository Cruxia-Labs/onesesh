"""Immutable, verified local content-addressed bytes. Construction is inert."""
from __future__ import annotations

import hashlib
import os
from contextvars import ContextVar
from pathlib import Path
import tempfile
import time

from .contracts import ContractError, require_digest


class ArtifactError(ContractError):
    pass


_READ_CAPTURES = ContextVar("research_lab_artifact_read_captures", default=())


class _ArtifactReadSet:
    """One-operation read witness, not persistent permission or a byte cache."""

    def __init__(self, store, *, max_bytes, max_artifacts):
        if type(max_bytes) is not int or not 1 <= max_bytes <= 128 * 1024**2:
            raise ArtifactError("Invalid artifact read bound")
        if type(max_artifacts) is not int or not 1 <= max_artifacts <= 4096:
            raise ArtifactError("Invalid artifact count bound")
        self._store, self._root = store, store.root
        self._max_bytes, self._max_artifacts = max_bytes, max_artifacts
        self._sizes, self._bytes = {}, 0
        self._state, self._token = "new", None
        self._invalid = False

    def __enter__(self):
        if self._state != "new":
            raise ArtifactError("Artifact read capture cannot be reused")
        self._state = "active"
        self._token = _READ_CAPTURES.set((*_READ_CAPTURES.get(), self))
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        _READ_CAPTURES.reset(self._token)
        self._token = None
        self._state = "sealed" if exc_type is None and not self._invalid else "failed"
        return False

    def _limit(self, sha256):
        if self._state != "active" or self._invalid or self._store.root != self._root:
            raise ArtifactError("Artifact capture state changed")
        if sha256 in self._sizes:
            return self._sizes[sha256]
        if len(self._sizes) >= self._max_artifacts:
            raise ArtifactError("Artifact read count exceeds bound")
        return self._max_bytes - self._bytes

    def _record(self, sha256, size):
        limit = self._limit(sha256)
        if size > limit or (sha256 in self._sizes and self._sizes[sha256] != size):
            raise ArtifactError("Artifact read bytes exceed bound or changed")
        if sha256 not in self._sizes:
            self._sizes[sha256] = size
            self._bytes += size

    def snapshot(self):
        if self._state != "sealed" or self._invalid:
            raise ArtifactError("Artifact read capture is not sealed")
        return {"artifacts": [{"sha256": sha, "size_bytes": size}
                              for sha, size in sorted(self._sizes.items())],
                "unique_bytes": self._bytes, "authorization": False}

    def verify_current(self):
        """Rehash exactly the observed immutable bytes; never repair or decode."""
        before = self.snapshot()
        if self._store.root != self._root:
            raise ArtifactError("Artifact store changed since capture")
        started = time.monotonic()
        with self._store.capture_reads(max_bytes=max(1, self._bytes),
                                       max_artifacts=max(1, len(self._sizes))):
            for item in before["artifacts"]:
                data = self._store.read(item["sha256"])
                if len(data) != item["size_bytes"]:
                    raise ArtifactError("Artifact size changed since capture")
        return {"verified_artifacts": len(before["artifacts"]),
                "verified_bytes": before["unique_bytes"],
                "wall_seconds": time.monotonic() - started, "authorization": False}


class ArtifactStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)

    def initialize(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self._sync_directory(self.root)

    @staticmethod
    def _sync_directory(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def path_for(self, sha256: str) -> Path:
        require_digest(sha256)
        return self.root / sha256

    def capture_reads(self, *, max_bytes=128 * 1024**2, max_artifacts=4096):
        """Capture verified reads in this context; nested reads reach both sets.

        The closed coordinator creates this witness itself, uses it for one
        immediate commit check, and discards it. A caller-supplied witness is
        never authority. No artifact bytes or paths are persisted by capture.
        """
        return _ArtifactReadSet(self, max_bytes=max_bytes, max_artifacts=max_artifacts)

    def read(self, sha256: str) -> bytes:
        path = self.path_for(sha256)
        captures = tuple(item for item in _READ_CAPTURES.get() if item._store is self)
        try:
            limits = [item._limit(sha256) for item in captures]
            # Do not follow an attacker-controlled replacement symlink.
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as source:
                data = source.read(min(limits) + 1) if limits else source.read()
            if limits and len(data) > min(limits):
                raise ArtifactError("Artifact read bytes exceed bound")
            if hashlib.sha256(data).hexdigest() != sha256:
                raise ArtifactError("Artifact integrity verification failed")
            for capture in captures:
                capture._record(sha256, len(data))
            return data
        except (OSError, ArtifactError) as exc:
            for capture in captures:
                capture._invalid = True
            if isinstance(exc, ArtifactError):
                raise
            raise ArtifactError("Artifact unavailable") from exc

    def verify(self, sha256: str) -> dict:
        data = self.read(sha256)
        return {"sha256": sha256, "size_bytes": len(data)}

    def put(self, data: bytes) -> str:
        if not isinstance(data, bytes):
            raise ArtifactError("Artifact content must be bytes")
        if not self.root.is_dir():
            raise ArtifactError("Artifact store is not initialized")
        sha256 = hashlib.sha256(data).hexdigest()
        destination = self.path_for(sha256)
        if destination.exists():
            self.verify(sha256)
            return sha256
        fd, temporary = tempfile.mkstemp(prefix=".publish-", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
                os.fchmod(output.fileno(), 0o400)
            try:
                # A hard link atomically installs only when destination is absent.
                os.link(temporary, destination)
            except FileExistsError:
                self.verify(sha256)
            self._sync_directory(self.root)
        finally:
            os.unlink(temporary)
            self._sync_directory(self.root)
        self.verify(sha256)
        return sha256
