"""Whole first-party package source manifest for prospective publication release.

Conservatively pins all shipped Python modules, not a hand-maintained dependency
subset. Image, Python and third-party dependency qualification remain separate.
Hash equality is code identity, never independent review or launch permission.
"""
import hashlib
import os
from pathlib import Path
from .contracts import digest, require


def installed_release():
    root = Path(__file__).parent
    require(not root.is_symlink(), 'Package root symlink refused')
    files = []
    visited = 0
    def traversal_error(error):
        raise error
    for directory, directories, names in os.walk(root, followlinks=False, onerror=traversal_error):
        visited += 1 + len(directories) + len(names)
        require(visited <= 16384, 'Bounded package traversal required')
        for name in directories:
            require(not (Path(directory)/name).is_symlink(), 'Package directory symlink refused')
        files.extend(Path(directory)/name for name in names if name.endswith('.py'))
    files.sort()
    require(0 < len(files) <= 2048, 'Bounded package source inventory required')
    sources = {}
    total = 0
    for path in files:
        require(not path.is_symlink(), 'Package source symlink refused')
        size = path.stat().st_size
        total += size
        require(size <= 2*1024**2 and total <= 32*1024**2, 'Package source size bound')
        sources[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return dict(schema='language-publication-source-release/1', sources=sources)


def verify_release(release, expected_sha256):
    require(type(release) is dict and digest(release) == expected_sha256
            and release == installed_release(), 'Publication installed source release differs')
