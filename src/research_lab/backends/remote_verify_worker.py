"""Fixed installed-only structural worker; no training, publication or network.

The host runner supplies confinement. These process-local checks are defense in
depth, not an independent OS isolation/installed-image qualification claim.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import resource
import sys

from ..contracts import canonical_json
from ..learning_catalog import TinyRevisionPolicy
from ..remote_tiny_verification import RemoteTinyVerifier
from ..remote_verifier_runner import (NEW_SOURCES, RemoteVerifierRunner, _load_capsule,
                                      _need, _report)


def _harden():
    _need(sys.flags.isolated == 1 and sys.flags.dont_write_bytecode == 1
          and os.getuid() == os.geteuid() == 10001 and os.getgid() == os.getegid() == 10001
          and platform.system() == "Linux" and platform.machine() == "x86_64")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    _need(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0))


def main():
    try:
        _need(sys.argv[1:] == ["--capsule", "/capsule"])
        _harden()
        profile, snapshot, identity, selected = _load_capsule(Path("/capsule"))
        verifier = RemoteTinyVerifier(policy=TinyRevisionPolicy(**profile["policy"]),
            source_sha256={k: v for k, v in profile["source_sha256"].items() if k not in NEW_SOURCES},
            verifier_environment=profile["verifier_environment"],
            expected_verifier_runtime_digest=profile["expected_verifier_runtime_digest"])
        report = RemoteTinyVerifier.verify_checkpoint(verifier, snapshot,
            expected_snapshot_sha256=identity, checkpoint_name=selected)
        loaded = _load_capsule(Path("/capsule"))
        _need(profile["source_sha256"] == RemoteVerifierRunner.source_fingerprints()
              and loaded[0] == profile and loaded[2:] == (identity, selected))
        raw = canonical_json(report)
        _report(raw, profile, snapshot, identity, selected)
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        # Do not echo paths, data, exception text, environment or checkpoint bytes.
        sys.stderr.write("Remote structural worker refused\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
