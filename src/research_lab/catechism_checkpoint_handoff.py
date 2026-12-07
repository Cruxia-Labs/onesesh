"""Prepare a local episode selection from a completed GPU run and its actual close receipt.

The operator supplies the export receipt and closed-store information from the
qualified run. This command reads files and writes the proposed selection to
stdout. Installing it and checking the stopped ledger are separate operations.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from .backends.catechism_adapter_learn import read_original
from .catechism_checkpoint_qualification import MAX_BYTES, inspect_export, original
from .catechism_origin import _id, _name, session_id
from .contracts import require, require_digest
from .rust_client_v1 import canonical_bytes


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _window_hash(value):
    # The selected Ohio manager uses compact sorted JSON with ASCII escaping.
    return _hash(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def verify_window_selection(window, binding_bytes=None, binding_sha256=None):
    """Use the packaging receipt as the source of the approved funded window."""
    if window.get("schema") == "olmo-corrected-gpu-window/1":
        require("authorized_window_sha256" not in window and binding_bytes is None and binding_sha256 is None,
                "Original GPU window cannot carry a successor binding")
        return
    require(window.get("schema") == "olmo-corrected-gpu-window/2", "Unknown GPU window schema")
    require(type(binding_bytes) is bytes and 0 < len(binding_bytes) <= 1024 * 1024,
            "Select the dated GPU kit binding and its trusted digest")
    require_digest(binding_sha256)
    require(_hash(binding_bytes) == binding_sha256, "GPU kit binding digest differs")
    binding = json.loads(binding_bytes)
    require(isinstance(binding, dict) and binding.get("schema") == "olmo-accepted-cpu-four-role-package/1",
            "Different GPU kit binding schema")
    required_identity = {
        "authorized_window_sha256": "authorized_window_sha256",
        "head": "previous_head",
        "owner_sha256": "owner_sha256",
        "plan_sha256": "plan_sha256",
        "management_sha256": "management_sha256",
        "ready_receipt_sha256": "ready_receipt_sha256",
        "cpu_observation_sha256": "cpu_observation_sha256",
    }
    for record_key, window_key in required_identity.items():
        selected = binding.get(record_key)
        require_digest(selected)
        require(window.get(window_key) == selected, "GPU window differs from the selected binding")
    for key in ("campaign_sha256", "funding_owner_sha256", "funding_receipt_sha256", "funding_enrollment_sha256"):
        require_digest(binding.get(key))
    require_digest(window.get("role_window_sha256"))
    sequence = binding.get("sequence")
    require(type(sequence) is int and sequence >= 1484, "Invalid funded opening sequence")
    if sequence == 1484:
        # The first funded kit predates the explicit control version in the binding.
        control = 288
    else:
        for key in ("previous_closed_window_sha256", "predecessor_kit_sha256", "closed_start_sha256",
                    "closed_observation_sha256"):
            require_digest(binding.get(key))
        control = binding.get("previous_control_version")
        require(type(control) is int and control > 288, "Missing successor control version")
    require(binding["campaign_sha256"] == _window_hash(window["campaign"])
            and binding["funding_owner_sha256"] == binding.get("funding_consent_sha256")
            and type(window.get("previous_sequence")) is int and window["previous_sequence"] == sequence
            and type(window.get("previous_control_version")) is int and window["previous_control_version"] == control,
            "GPU campaign or funded opening differs from the selected binding")
    lower, upper = binding.get("start_not_before"), binding.get("end_not_after")
    start, end = window.get("start_unix_seconds"), window.get("end_unix_seconds")
    require(all(type(t) is int for t in (lower, start, end, upper))
            and 0 < lower <= start < end <= upper and end - start <= 7200,
            "GPU window outside the selected operating interval")
    if "selection_recovery" in binding:
        recovery = binding["selection_recovery"]
        require(isinstance(recovery, dict) and type(recovery.get("start")) is int
                and type(recovery.get("end")) is int and (start, end) == (recovery["start"], recovery["end"]),
                "Recovered GPU interval differs from the original selection")


def prepare(packet, export, window, close, closed, *, host, thread, item, question,
            window_binding=None, window_binding_sha256=None):
    require(type(question) is bytes and 0 < len(question) <= 65536, "Select the exact question bytes")
    question.decode("utf-8")
    proof = inspect_export(packet, export["evidence_sha256"])
    require(export["size_bytes"] == len(packet) and export["proof_sha256"] == _hash(original(proof))
            and all(export[k] == proof[k] for k in ("generation", "sequence", "head", "campaign_sha256"))
            and export["unsettled_roles"] == proof["four_role_accounting"]["unsettled_roles"],
            "Export receipt and checkpoint evidence disagree")
    verify_window_selection(window, window_binding, window_binding_sha256)
    require(window["source_activation"] == proof["activation_id"]
            and _window_hash(window["campaign"]) == proof["campaign_sha256"],
            "Checkpoint evidence belongs to a different GPU campaign")
    pin = _window_hash(window)
    command_id = f"olmo-epoch-{pin}-close"
    close_command = dict(schema_version=2, type="olmo_path.gpu_close", command_id=command_id,
                         expected_head=None, preconditions={"lab:control": window["previous_control_version"] + 1},
                         payload={"window_sha256": pin})
    require_digest(closed["head"])
    require(set(closed) == {"generation", "schema_version", "sequence", "head"}
            and type(closed["schema_version"]) is int and closed["schema_version"] > 0
            and closed["generation"] == proof["generation"] and close["command_id"] == command_id
            and close["request_hash"] == _hash(canonical_bytes(close_command))
            and (close["sequence"], close["head"]) == (closed["sequence"], closed["head"])
            and window["previous_sequence"] < proof["sequence"] < closed["sequence"],
            "Select the original close receipt and its verified ledger cut")
    session = session_id(closed["generation"], host, thread)
    return dict(closed=closed, close_command_id=command_id, session_id=session,
                investigation_id=_id("investigation", session, _name(item)), question_sha256=_hash(question),
                export_source_sequence=proof["sequence"], export_source_head=proof["head"],
                export_sha256=export["evidence_sha256"], export_bytes=len(packet))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("export-file", "export-receipt", "reservation", "close-receipt", "closed-info"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--window-binding", type=Path, help="Funded v2 kit binding.json from the selected package")
    parser.add_argument("--window-binding-sha256", help="Trusted binding digest from the selected package")
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--item", required=True, help="Originating Codex item ID; supply its exact UTF-8 question on stdin")
    args = parser.parse_args()
    thread = os.environ.get("CODEX_THREAD_ID")
    require(bool(thread), "Start this command from the originating Codex chat")

    def metadata(path):
        return json.loads(read_original(path, 1024 * 1024))

    selection = prepare(read_original(args.export_file, MAX_BYTES), metadata(args.export_receipt),
                        metadata(args.reservation)["window"], metadata(args.close_receipt), metadata(args.closed_info),
                        host=args.host_id, thread=thread, item=args.item, question=sys.stdin.buffer.read(65537),
                        window_binding=read_original(args.window_binding, 1024 * 1024) if args.window_binding else None,
                        window_binding_sha256=args.window_binding_sha256)
    sys.stdout.buffer.write(canonical_bytes(selection))


if __name__ == "__main__":
    main()
