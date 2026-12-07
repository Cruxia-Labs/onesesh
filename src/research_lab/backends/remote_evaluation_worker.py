"""Fixed installed private FP64 worker; host confinement is required."""
from __future__ import annotations

import os
from pathlib import Path
import platform
import resource
import sys

from ..contracts import canonical_json
from ..remote_evaluation_verification import RemoteEvaluationVerifier
from ..remote_evaluation_runner import RemoteEvaluationRunner, _load_capsule, _need, _report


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
        _need(selected is None)
        verifier = RemoteEvaluationVerifier(policy=profile["policy"])
        report = RemoteEvaluationVerifier.verify(verifier, snapshot, expected_snapshot_sha256=identity)
        loaded = _load_capsule(Path("/capsule"))
        _need(profile["source_sha256"] == RemoteEvaluationRunner.source_fingerprints()
              and loaded[0] == profile and loaded[2:] == (identity, None))
        raw = canonical_json(report)
        _report(raw, profile, snapshot, identity)
        sys.stdout.buffer.write(raw); sys.stdout.buffer.flush()
        return 0
    except Exception:
        sys.stderr.write("Remote evaluation worker refused\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
