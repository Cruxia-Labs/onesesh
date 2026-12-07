"""Prepare the saved-Qwen worker's --binding input from an authenticated Rust claim.

Run on the supervisor. Stdout is the exact canonical binding consumed by the
staged worker's inspect command. The numerical worker needs no coordinator token.

The admitted request and science specification are the same immutable document.
The instrument is the staged worker release manifest. Supply its independent
digest as --release-sha256 to both this command and the worker. Pass the SHA-256
of stdout and the unchanged stdout bytes to the worker's --binding-sha256 and
--binding options.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from .backends.native_development_entry import read
from .backends.native_representative_worker import attempt_binding, prepare
from .contracts import canonical_json, require, require_digest
from .draining_service import _read_token
from .native_checkpoint_catalog import ARMS
from .rust_client_v1 import RustLabClient, canonical_bytes, normalize_operation


def _check_same_generation(before, after):
    require(after["generation"] == before["generation"], "Different coordinator generation")
    require(before == after or (after["schema_version"] == before["schema_version"]
            and after["sequence"] > before["sequence"] and after["head"] != before["head"]),
            "Coordinator head did not advance consistently")


def prepare_binding(client, *, generation, investigation, claim, selection, selection_sha256,
                    packet, arm, operation, release_sha256):
    """Inspect one unconsumed GPU claim. This read cannot authorize a worker start."""
    require_digest(release_sha256)
    original = normalize_operation(claim)
    require(original["type"] == "attempt.claim", "Expected the original attempt.claim envelope")
    tip = client.info()
    require(tip["generation"] == generation, "Different coordinator generation")
    command_id = original["command_id"]
    request_hash = sha256(canonical_bytes(original)).hexdigest()
    receipt = client.receipt(command_id, expected_request_hash=request_hash)
    inspected = {}
    def entity(key):
        row = client.entity(key)
        inspected[key] = row
        return row

    ids = original["payload"]
    require(receipt["sequence"] <= tip["sequence"] and receipt["outcome"] == {
        **ids, "status": "dispatching", "dispatch_authorized": False, "external_outcome": "unresolved",
    }, "Claim receipt differs from the original worker handoff")
    attempt = entity("attempt:" + ids["attempt_id"])["data"]
    require(attempt["attempt_id"] == ids["attempt_id"] and attempt["worker_id"] == ids["worker_id"]
            and attempt["status"] == "dispatching" and attempt["consumption_command_id"] is None
            and attempt["collection_id"] is None, "The claimed attempt is no longer pending")
    execution_id = attempt["execution_id"]
    execution = entity("execution:" + execution_id)["data"]
    worker = entity("worker:" + ids["worker_id"])["data"]
    require(execution["resource_class"] == "gpu" and execution["investigation_id"] == investigation
            and execution["execution_id"] == execution_id and execution["current_attempt_id"] == ids["attempt_id"]
            and not execution["hard_conflict"] and worker["active_attempt_id"] == ids["attempt_id"],
            "GPU execution, investigation or worker ownership differs")
    capacity = entity("resource_capacity:gpu")["data"]
    reservation = execution["reservation_nano_usd"]
    require(ids["attempt_id"] in capacity["active_attempt_ids"]
            and type(reservation) is int and reservation > 0
            and execution["ledger"]["nominal_reservation_nano_usd"] == reservation,
            "GPU slot or reservation is no longer held")

    inputs = prepare(selection, packet, expected_selection_sha256=selection_sha256, arm=arm)
    binding = attempt_binding(inputs, operation=operation, execution_id=execution_id, attempt_id=ids["attempt_id"])
    require(binding["specification_sha256"] == execution["specification_sha256"] == execution["request_sha256"]
            and execution["instrument_sha256"] == release_sha256 != binding["specification_sha256"],
            "Selected numerical specification, request or worker release differs from admission")
    required = {binding["specification_sha256"], release_sha256}
    observed = set()
    for admitted in execution["grant_bindings"]:
        row = entity("scientific_grant:" + admitted["grant_id"])
        grant = row["data"]
        require(grant["active"] is True and grant["investigation_id"] == investigation
                and row["version"] == admitted["version"] and grant["grant_id"] == admitted["grant_id"]
                and grant["artifact_sha256"] == admitted["artifact_sha256"],
                "A source grant was revoked or changed since admission")
        observed.add(grant["artifact_sha256"])
    require(required <= observed, "Missing grant for the numerical specification or worker release")
    checkpoint = client.info()
    if checkpoint != tip:
        _check_same_generation(tip, checkpoint)
        # Every inspected entity has a monotone version. Matching both reads therefore
        # proves that all these values coexisted at the intervening checkpoint, even if
        # other investigations continued committing during either pass.
        require(client.receipt(command_id, expected_request_hash=request_hash) == receipt,
                "Claim receipt changed during preparation")
        for key, row in inspected.items():
            require(client.entity(key) == row, "Claim state changed during preparation: " + key)
        _check_same_generation(checkpoint, client.info())
    return binding


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("url", "generation", "investigation", "release-sha256", "selection-sha256"):
        parser.add_argument("--" + name, required=True)
    for name in ("token-file", "claim", "selection", "packet"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--arm", required=True, choices=ARMS)
    parser.add_argument("--operation", required=True, choices=("development", "update"))
    args = parser.parse_args(argv)
    client = RustLabClient(args.url, token=_read_token(args.token_file))
    binding = prepare_binding(client, generation=args.generation, investigation=args.investigation,
        claim=json.loads(read(args.claim, 65536)), selection=read(args.selection, 128 * 1024, args.selection_sha256),
        selection_sha256=args.selection_sha256, packet=read(args.packet, 8 * 1024**2),
        arm=args.arm, operation=args.operation, release_sha256=args.release_sha256)
    sys.stdout.buffer.write(canonical_json(binding))


if __name__ == "__main__":
    main()
