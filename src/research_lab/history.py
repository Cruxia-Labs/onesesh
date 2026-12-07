"""Read-only source capture; never imports historical executable code.

Only explicitly selected, ordinary visible documents are accepted here. This
does not import controller queues, authority, continuation vaults or checkpoints.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat

from .contracts import require, require_digest


@dataclass(frozen=True)
class CapturedEvidence:
    source_path: str
    source_sha256: str
    content: bytes
    media_type: str
    historical_only: bool = True
    grants_execution_authority: bool = False


def capture_document(path: Path, expected_sha256: str, *, max_bytes: int = 4 * 1024 * 1024) -> CapturedEvidence:
    require_digest(expected_sha256)
    require(path.is_absolute(), "Historical evidence path must be explicit and absolute")
    require(path.suffix.lower() in {".md", ".txt", ".json", ".csv"}, "Only selected visible documents may be imported")
    require(not any(p.is_symlink() for p in (path, *path.parents)), "Symlink historical source denied")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= max_bytes, "Source not a bounded regular document")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            content = stream.read(max_bytes + 1)
        after = os.fstat(fd)
        require((before.st_ino, before.st_size, before.st_mtime_ns) ==
                (after.st_ino, after.st_size, after.st_mtime_ns), "Historical source changed while captured")
    finally:
        os.close(fd)
    require(len(content) <= max_bytes, "Historical source exceeds byte bound")
    require(hashlib.sha256(content).hexdigest() == expected_sha256, "Historical source hash changed")
    content.decode("utf-8")
    media_type = "application/json" if path.suffix.lower() == ".json" else "text/plain; charset=utf-8"
    return CapturedEvidence(str(path), expected_sha256, content, media_type)

