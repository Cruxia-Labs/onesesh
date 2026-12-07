"""Fixed local stdin bridge for explicit private legacy snapshot export.

The parent supplies original SQLite bytes, pins and one new scratch destination.
This module has no source-path, module-name, command, credential, network or
authority option. The parent must independently verify the retained fixed files
and this bridge's qualified release; stdout is not an authority proof.
"""
from __future__ import annotations

from pathlib import Path
import sys
from typing import Sequence

from .contracts import canonical_json
from .legacy_authority_snapshot_v1 import AuditLimits, LEGACY_CODEC_PROFILE, PINNED_STORAGE_SCHEMA_SHA256
from .legacy_snapshot_export_v1 import SnapshotExportError, export_snapshot


PROFILE = "legacy_snapshot_bridge_v1"
MAX_SOURCE_BYTES = AuditLimits().max_database_bytes
MAX_OUTPUT_BYTES = 64 * 1024
FLAGS = frozenset({"--destination", "--source-sha256", "--schema-sha256", "--codec"})


class SnapshotBridgeError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _options(argv: Sequence[str]) -> dict[str, str]:
    if len(argv) != 8:
        raise SnapshotBridgeError("invalid_arguments")
    options = {}
    for offset in range(0, len(argv), 2):
        flag, value = argv[offset:offset + 2]
        if flag not in FLAGS or flag in options or type(value) is not str:
            raise SnapshotBridgeError("invalid_arguments")
        try:
            valid = bool(value) and "\x00" not in value and len(value.encode("utf-8")) <= 4096
        except UnicodeError:
            valid = False
        if not valid:
            raise SnapshotBridgeError("invalid_arguments")
        options[flag] = value
    if set(options) != FLAGS:
        raise SnapshotBridgeError("invalid_arguments")
    if not Path(options["--destination"]).is_absolute():
        raise SnapshotBridgeError("absolute_destination_required")
    digest = options["--source-sha256"]
    if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
        raise SnapshotBridgeError("invalid_source_digest")
    if (options["--schema-sha256"] != PINNED_STORAGE_SCHEMA_SHA256 or
            options["--codec"] != LEGACY_CODEC_PROFILE):
        raise SnapshotBridgeError("unsupported_source_profile")
    return options


def _diagnostic(code: str) -> None:
    # Never echo arbitrary args, exception text, SQLite messages or paths.
    try:
        sys.stderr.write("legacy_snapshot_bridge_v1: " + code + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def main(argv: Sequence[str] | None = None) -> int:
    """One explicit export; exit2 retains any partial files without retry/repair."""
    try:
        options = _options(list(sys.argv[1:] if argv is None else argv))
        source = sys.stdin.buffer.read(MAX_SOURCE_BYTES + 1)
        if type(source) is not bytes or not 100 <= len(source) <= MAX_SOURCE_BYTES:
            raise SnapshotBridgeError("source_size_invalid")
        result = export_snapshot(source, destination=Path(options["--destination"]),
            expected_source_sha256=options["--source-sha256"],
            expected_storage_schema_sha256=options["--schema-sha256"], expected_codec=options["--codec"])
        # Closed output envelope: parent reads only the fixed names it already
        # selected; no arbitrary response path is accepted or echoed here.
        if type(result) is not dict or set(result) != {"manifest_sha256", "manifest"}:
            raise SnapshotBridgeError("export_result_invalid")
        encoded = canonical_json({"schema_version": 1, "profile": PROFILE,
                                  "manifest_sha256": result["manifest_sha256"], "manifest": result["manifest"]}) + b"\n"
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise SnapshotBridgeError("output_size_invalid")
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return 0
    except SnapshotBridgeError as exc:
        _diagnostic(exc.code)
    except SnapshotExportError:
        # Detailed fixed exporter diagnostics are deliberately kept out of the
        # bridge protocol; the retained private workspace remains inspectable.
        _diagnostic("export_failed")
    except Exception:
        # This fixed subprocess boundary also suppresses unexpected library
        # diagnostics. It reports no success and never repairs partial output.
        _diagnostic("bridge_failed")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
