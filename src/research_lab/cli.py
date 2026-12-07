"""Explicit local administration and commands; no automatic dispatch."""
from __future__ import annotations
import argparse
from decimal import Decimal
import json
from pathlib import Path
import sys

from .contracts import ContractError, canonical_json, USD
from .runtime import Runtime
from .recovery_service import RecoveryCommandService as CommandService
from .service import make_server


def usd(value: str) -> int:
    amount = Decimal(value) * USD
    if not amount.is_finite() or amount < 0 or amount != amount.to_integral_value():
        raise ValueError("Amount must be exact nonnegative nano-USD")
    return int(amount)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Own-lab coordinator (no implicit recovery or external effects)")
    parser.add_argument("--root", type=Path, required=True)
    sub = parser.add_subparsers(dest="action", required=True)
    init = sub.add_parser("init"); init.add_argument("--ceiling-usd", default="0")
    authority = sub.add_parser("install-authority")
    authority.add_argument("--released-usd", required=True)
    authority.add_argument("--source", required=True); authority.add_argument("--ref", required=True)
    authority.add_argument("--command-id", required=True)
    sub.add_parser("snapshot"); sub.add_parser("verify-events"); sub.add_parser("command")
    prepare = sub.add_parser("local-prepare", help="Prepare one trusted zero-cost tiny worker request from stdin; does not execute it")
    prepare.add_argument("--development", action="store_true")
    run = sub.add_parser("local-run", help="Claim and execute an already prepared trusted local worker once")
    run.add_argument("execution_id"); run.add_argument("--development", action="store_true")
    collect = sub.add_parser("local-collect", help="Collect existing local output; never launch another process")
    collect.add_argument("attempt_id")
    backup = sub.add_parser("backup", help="Create a consistent private local backup in a new directory")
    backup.add_argument("--destination", type=Path, required=True)
    restore = sub.add_parser("restore", help="Restore into a NEW --root without starting any executor or service")
    restore.add_argument("--source", type=Path, required=True)
    restore.add_argument("--manifest-sha256", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--token-file", type=Path, required=True)
    serve.add_argument("--host", default="127.0.0.1"); serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--static-root", type=Path); serve.add_argument("--private-network", action="store_true")
    args = parser.parse_args(argv)
    runtime = Runtime(args.root)
    try:
        match args.action:
            case "init":
                result = runtime.initialize(usd(args.ceiling_usd))
            case "install-authority":
                result = runtime.install_authority({"source": args.source, "ref": args.ref,
                    "released": True, "budget_nano_usd": usd(args.released_usd)},
                    expected_head=runtime.snapshot()["head"], command_id=args.command_id)
            case "snapshot":
                result = CommandService(runtime).snapshot()
            case "verify-events":
                result = runtime.verify_events()
            case "command":
                result = CommandService(runtime).execute(json.load(sys.stdin))
            case "local-prepare":
                from .local_execution import LocalExecutor
                envelope = json.load(sys.stdin)
                required = {"operation", "parameters", "inputs", "command_id", "expected_head"}
                allowed = required | {"timeout_seconds", "branch_id", "replication"}
                if (not isinstance(envelope, dict) or not required <= envelope.keys()
                        or not envelope.keys() <= allowed
                        or not isinstance(envelope["command_id"], str) or not envelope["command_id"]
                        or not isinstance(envelope["expected_head"], str)):
                    raise ContractError("Local preparation needs exact fields, command ID and expected head")
                result = LocalExecutor(runtime, development=args.development).prepare(**envelope)
            case "local-run":
                from .local_execution import LocalExecutor
                result = LocalExecutor(runtime, development=args.development).run(args.execution_id)
            case "local-collect":
                from .local_execution import LocalExecutor
                result = LocalExecutor(runtime).collect(args.attempt_id)
            case "backup":
                from .backup import backup
                result = backup(runtime, args.destination)
            case "restore":
                from .backup import restore
                recovered = restore(args.source, args.root, expected_manifest_sha256=args.manifest_sha256)
                result = {**recovered.verify_events(), "service_started": False,
                          "execution_started": False, "scope": "local_restore_only"}
            case "serve":
                if args.token_file.is_symlink() or args.token_file.stat().st_mode & 0o077:
                    raise ContractError("Token file must be private and not a symlink")
                token = args.token_file.read_text().strip()
                runtime.snapshot()  # refuse unavailable state; never initialize/repair here
                server = make_server(CommandService(runtime), token=token, host=args.host,
                    port=args.port, static_root=args.static_root, private_network=args.private_network)
                try:
                    server.serve_forever()
                finally:
                    server.server_close()
                return
        print(canonical_json(result).decode())
    except (ContractError, ValueError) as exc:
        print(canonical_json({"error": str(exc)}).decode(), file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
