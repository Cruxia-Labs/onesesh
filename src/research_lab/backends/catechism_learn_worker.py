"""Fixed local LoRA writer for an already consumed Rust start.

The daemon owns admission, grant checks and the one-shot start. This worker
checks the numerical inputs against that start and reports an on-disk candidate.
Fresh model loading, development assessment and adoption are separate operations.
"""
import hashlib
import json
import os
from pathlib import Path
import sys

if not __package__:  # The daemon executes the pinned file with python -I.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from research_lab.backends import catechism_adapter_dev as reader
from research_lab.backends import catechism_adapter_learn as writer
from research_lab.contracts import canonical_json, digest, require


INSTRUMENT = {
    "schema_version": 1,
    "profile": "local_owned_outputs_v1",
    "outputs": [{"slot": "learn_proof", "maximum_bytes": 4096, "required_on_success": True}],
}
MAX_INVOCATION_BYTES = 256 * 1024


def _entity(ticket, kind, identity):
    row = ticket[kind]
    require(row["kind"] == kind and row["key"] == f"{kind}:{identity}"
            and type(row["version"]) is int and row["version"] > 0, "Start entity differs")
    return row["data"]


def _check_start(ticket, request):
    require(type(ticket["schema_version"]) is int and ticket["schema_version"] == 1
            and type(ticket["consumption_sequence"]) is int and ticket["consumption_sequence"] > 0,
            "Expected a consumed start")
    for key in ("attempt_id", "worker_id", "consumption_command_id"):
        writer._name(ticket[key])
    attempt = _entity(ticket, "attempt", ticket["attempt_id"])
    execution = _entity(ticket, "execution", request["execution_id"])
    require(attempt["status"] == "start_consumed" and attempt["collection_id"] is None
            and attempt["recovery_reason"] is None and attempt["execution_id"] == request["execution_id"]
            and all(attempt[key] == ticket[key] for key in ("attempt_id", "worker_id", "consumption_command_id")),
            "Attempt does not own this consumed start")
    require(ticket["authority_generation"] == request["episode"]["generation"]
            and execution["execution_id"] == request["execution_id"]
            and execution["investigation_id"] == request["episode"]["investigation_id"]
            and execution["current_attempt_id"] == ticket["attempt_id"] and execution["hard_conflict"] is False
            and execution["resource_class"] == "cpu" and type(execution["reservation_nano_usd"]) is int
            and execution["reservation_nano_usd"] == 0 and execution["instrument_sha256"] == digest(INSTRUMENT)
            and execution["request_sha256"] == digest(request)
            and request["intervention_id"] == "spec_" + execution["specification_sha256"],
            "Execution differs from the selected local teaching operation")
    expected = [{"grant_id": src["grant_id"], "artifact_sha256": src["sha256"], "version": src["grant_version"]}
                for src in request["sources"].values()]
    bound = {canonical_json(binding) for binding in execution["grant_bindings"]}
    require(all(canonical_json(binding) in bound for binding in expected), "Teaching source differs from start grants")


def _directory(raw):
    require(isinstance(raw, str) and Path(raw).is_absolute(), "Expected a configured absolute directory")
    path = Path(raw)
    require(path.resolve(strict=True) == path and path.is_dir(), "Expected a configured directory without aliases")
    return path


def run(invocation):
    writer._keys(invocation, ("schema", "ticket", "request", "parent_directory", "inputs_directory", "output_directory"))
    require(invocation["schema"] == "catechism-rust-learn-invocation/1", "Different local invocation schema")
    ticket, request = invocation["ticket"], invocation["request"]
    writer._keys(request, ("schema", "episode", "owner_id", "execution_id", "selection_sha256", "teaching_sha256",
                           "intervention_id", "parent_sha256", "sources"))
    require(request["schema"] == "catechism-rust-learn-request/1", "Different learning request schema")
    writer._keys(request["sources"], writer.ROLES)
    _check_start(ticket, request)
    parent, inputs, output = (_directory(invocation[key]) for key in
                              ("parent_directory", "inputs_directory", "output_directory"))
    require(inputs != parent and set(os.listdir(inputs)) == {"selection.json", "teaching.json", *writer.ROLES},
            "Expected only the five selected teaching inputs")
    selection, intervention = writer.selected(inputs, request["selection_sha256"])
    require(writer.read_original(inputs / "selection.json", 262144) == canonical_json(selection)
            and all(selection[key] == request[key] for key in ("execution_id", "episode", "owner_id",
                                                                "intervention_id", "parent_sha256"))
            and intervention.training_data.sha256 == request["teaching_sha256"]
            and intervention.parent_model_id == "model_" + digest(["catechism-local-parent/1", request["parent_sha256"]]),
            "Prepared selection differs from admitted request or parent identity")
    packet, refs = writer._teaching_packet(inputs, selection, intervention)
    require(canonical_json(packet["sources"]) == canonical_json(request["sources"]), "Teaching grants differ")
    for role, ref in refs.items():
        writer._checked_bytes(inputs / role, ref, 8 * 1024**2)
    require(digest(reader.artifact_files(parent, "parent")) == request["parent_sha256"], "Selected parent bytes differ")

    destination = output / selection["execution_id"]
    candidate = writer.learn(parent, inputs, destination, selection_sha256=request["selection_sha256"])
    manifest = writer.read_original(destination / "candidate.json", 2 * 1024**2)
    adapter_files = reader.artifact_files(destination / "adapter", "adapter")
    require(manifest == canonical_json(candidate) and candidate["schema"] == "catechism-local-learn-candidate/2"
            and all(candidate[k] == request[k] for k in ("selection_sha256", "execution_id", "intervention_id",
                                                          "parent_sha256", "episode", "owner_id"))
            and candidate["training_data_sha256"] == request["teaching_sha256"]
            and candidate["grants"] == packet["sources"]
            and candidate["candidate"]["parents"] == [intervention.parent_model_id]
            and candidate["adapter_sha256"] == digest(adapter_files)
            and candidate["candidate"]["backend_reference"]["files"] == adapter_files
            and candidate["model_id"] == "model_" + digest(candidate["candidate"])
            and candidate["candidate"]["verified_load_receipt"] is None, "Published candidate differs from the request")
    proof = {"schema": "catechism-rust-learn-completion/1", "attempt_id": ticket["attempt_id"],
             "execution_id": selection["execution_id"], "selection_sha256": request["selection_sha256"],
             "manifest_sha256": hashlib.sha256(manifest).hexdigest(), "adapter_sha256": candidate["adapter_sha256"]}
    writer._publish(destination / "learn-proof.json", canonical_json(proof) + b"\n")
    return proof


def main():
    raw = sys.stdin.buffer.read(MAX_INVOCATION_BYTES + 1)
    require(len(raw) <= MAX_INVOCATION_BYTES, "Oversized local invocation")
    # Numerical libraries and their subprocesses inherit stderr as their log
    # stream. Only the completion record belongs on the daemon's stdout pipe.
    with os.fdopen(os.dup(sys.stdout.fileno()), "wb") as reply:
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        proof = run(json.loads(raw))
        reply.write(canonical_json(proof) + b"\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Local learning worker stopped ({type(exc).__name__})")
