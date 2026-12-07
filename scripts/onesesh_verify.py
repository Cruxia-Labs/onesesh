#!/usr/bin/env python3
"""Standalone offline verifier for `<episode>.crux/` capsules (`1sesh verify`).

Exit codes:
  0 — VERIFIED (all file hashes, `onesesh.rust.event.v1\\0` chain, causal
      non-retroactivity, `mind/` boundary, Ed25519 ER1 receipt, and optional
      RFC-3161 TSA witnesses verified completely offline).
  1 — FAILED (any tamper, missing file, bad signature, or causal violation).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_SRC = Path(__file__).resolve().parents[1] / "src"
if _REPO_SRC.is_dir() and str(_REPO_SRC) not in sys.path:
    sys.path.insert(0, str(_REPO_SRC))

from research_lab.onesesh_crux_capsule import CapsuleVerificationError, verify_capsule  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="1sesh-verify",
        description="Verify an <episode>.crux/ capsule completely offline.",
    )
    parser.add_argument("capsule", help="Path to <episode>.crux/ directory")
    parser.add_argument(
        "--pubkey",
        action="append",
        dest="pubkeys",
        help="Pin trusted Ed25519 public key(s) (base64url, repeatable)",
    )
    parser.add_argument(
        "--require-tsa",
        action="store_true",
        help="Require offline-verifiable RFC-3161 TSA head witness",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit structured JSON verification report",
    )
    args = parser.parse_args(argv)
    try:
        report = verify_capsule(
            args.capsule,
            trusted_pubkeys=args.pubkeys,
            require_tsa=args.require_tsa,
        )
    except CapsuleVerificationError as exc:
        if args.emit_json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"FAILED ✗  {args.capsule}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if args.emit_json:
            print(json.dumps({"ok": False, "error": f"unexpected error: {exc}"}, sort_keys=True))
        else:
            print(f"FAILED ✗  {args.capsule}: unexpected error: {exc}", file=sys.stderr)
        return 1

    if args.emit_json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"VERIFIED ✓  {report['episode_id']}  "
            f"gen={report['generation']} seq=1..{report['sequence']} "
            f"head={report['head'][:16]}… files={report['declared_files']} "
            f"turns={report['causal_turns_verified']} signer={report['signer_public_key'][:16]}…"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
