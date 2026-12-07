"""Resolve the saved-Qwen content worker's original Rust claim without sending."""

from hashlib import sha256
import json

from .contracts import canonical_json, digest, require
from .native_checkpoint_sandbox import create_original
from .rust_client_v1 import canonical_bytes


def prepare_claim(client, *, claim, investigation, spec_grant, deployment_grant):
    """Join live grants, bounded ownership and the exact prospective create bytes."""
    tip = client.info()
    payload = claim["payload"]
    require(claim["type"] == "attempt.claim" and set(payload) == {"attempt_id", "worker_id"},
            "Original attempt claim required")
    attempt_id, worker_id = payload["attempt_id"], payload["worker_id"]
    receipt = client.receipt(claim["command_id"], expected_request_hash=sha256(canonical_bytes(claim)).hexdigest())
    require(receipt["sequence"] <= tip["sequence"] and receipt["outcome"] == {
        "attempt_id": attempt_id, "worker_id": worker_id, "status": "dispatching",
        "dispatch_authorized": False, "external_outcome": "unresolved",
    }, "A retained original claim is required")
    attempt = client.entity("attempt:" + attempt_id)["data"]
    require(attempt["attempt_id"] == attempt_id and attempt["worker_id"] == worker_id
            and attempt["status"] == "dispatching" and attempt.get("consumption_command_id") is None
            and attempt.get("collection_id") is None, "The original claim is no longer pending")
    execution_id = attempt["execution_id"]
    execution = client.entity("execution:" + execution_id)["data"]
    worker = client.entity("worker:" + worker_id)["data"]
    capacity = client.entity("resource_capacity:cpu")["data"]
    reservation = execution["reservation_nano_usd"]
    require(execution["execution_id"] == execution_id and execution["investigation_id"] == investigation
            and execution["resource_class"] == "cpu" and execution["current_attempt_id"] == attempt_id
            and not execution["hard_conflict"] and worker["active_attempt_id"] == attempt_id
            and attempt_id in capacity["active_attempt_ids"] and type(reservation) is int and reservation > 0
            and execution["ledger"]["nominal_reservation_nano_usd"] == reservation,
            "CPU work and reservation are not currently owned")
    require(spec_grant != deployment_grant, "Separate specification and deployment grants required")
    bindings = []

    def read_bound(grant_id):
        row = client.entity("scientific_grant:" + grant_id)
        grant = row["data"]
        require(grant["grant_id"] == grant_id and grant["investigation_id"] == investigation
                and grant["active"] is True and 0 < grant["size_bytes"] <= 65536,
                "Native input grant is inactive or outside this investigation")
        pin = grant["artifact_sha256"]
        raw = client.read_artifact(pin, expected_size_bytes=grant["size_bytes"])
        document = json.loads(raw)
        require(sha256(raw).hexdigest() == pin and canonical_json(document) == raw,
                "Native input differs from bound bytes")
        bindings.append(dict(grant_id=grant_id, artifact_sha256=pin, version=row["version"]))
        return document, pin

    spec, spec_pin = read_bound(spec_grant)
    deployment, deployment_pin = read_bound(deployment_grant)
    require(execution["plan_sha256"] == execution["specification_sha256"] == execution["request_sha256"] == spec_pin
            and execution["instrument_sha256"] == deployment_pin
            and sorted(execution["grant_bindings"], key=lambda row: row["grant_id"])
            == sorted(bindings, key=lambda row: row["grant_id"]),
            "Execution and current native grants differ")
    # The deterministic create intent ID is proposed here. Only the coordinator
    # can consume it and bind its resulting receipt to an external call.
    ticket = dict(
        schema="native-checkpoint-attempt/1", authority_generation=tip["generation"],
        execution_id=execution_id, attempt_id=attempt_id, worker_id=worker_id,
        consumption_command_id="native-content-start-" + digest([tip["generation"], attempt_id]),
        specification_sha256=spec_pin, deployment_sha256=deployment_pin,
        worker_sha256=deployment["worker_sha256"],
    )
    wire = create_original(spec, ticket, deployment)
    require(client.info() == tip, "Authority changed during claim preparation")
    return dict(
        schema="native-checkpoint-claim-preparation/1", ticket=ticket,
        read_head=tip["head"], claim_head=receipt["head"],
        wire_sha256=sha256(wire).hexdigest(), wire_bytes=len(wire),
        reservation_nano_usd=reservation, dispatch_authorized=False,
    ), wire
