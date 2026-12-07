"""Bind the curator's fixed two-case scoring plan to its originating investigation."""
import hashlib
import json

from .catechism_codex import _id, _unique_fields
from .contracts import ContractError, canonical_json, require, require_digest
from .rust_client_v1 import NotFound, canonical_bytes


def parse_plan(plan: bytes, expected_plan_sha256: str, *, reservation: bytes | None = None) -> dict:
    """Read the exact private plan. The lab receives only a digest of these bytes."""
    require_digest(expected_plan_sha256)
    require(type(plan) is bytes and 0 < len(plan) <= 64 * 1024, "Expected a bounded scoring plan")
    require(hashlib.sha256(plan).hexdigest() == expected_plan_sha256, "Scoring plan digest differs")
    try:
        value = json.loads(plan.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ContractError("Invalid scoring plan JSON") from None
    require(isinstance(value, dict) and set(value) == {"schema", "reservation_sha256", "procedure_sha256", "cases"}
            and value["schema"] == "catechism-scoring-plan/1", "Unexpected scoring plan fields")
    require_digest(value["reservation_sha256"])
    if reservation is not None:
        require(type(reservation) is bytes and 0 < len(reservation) <= 4096, "Expected a bounded public reservation")
        try:
            record = json.loads(reservation.decode("utf-8"), object_pairs_hook=_unique_fields)
        except (ValueError, RecursionError):
            raise ContractError("Invalid public reservation JSON") from None
        require(isinstance(record, dict) and set(record) == {"count", "status", "sha256"}
                and type(record["count"]) is int and record["count"] == 2 and record["status"] == "sealed",
                "Expected the public two-case reservation")
        require(record["sha256"] == value["reservation_sha256"], "Scoring plan names a different reservation")
    require_digest(value["procedure_sha256"])
    cases = value["cases"]
    require(isinstance(cases, dict) and set(cases) == {"primary", "companion"}, "Expected both selected cases")
    for case in cases.values():
        require(isinstance(case, dict) and set(case) == {"question_sha256", "case_source_sha256s"},
                "Unexpected case selection fields")
        require_digest(case["question_sha256"])
        sources = case["case_source_sha256s"]
        require(isinstance(sources, list) and 0 < len(sources) < 64, "Expected the bounded ordered case evidence")
        for source in sources:
            require_digest(source)
        require(len(set(sources)) == len(sources), "Repeated case evidence")
    require(cases["primary"] != cases["companion"], "Primary and companion require distinct case selections")
    require(canonical_json(value) == plan, "Expected the original canonical scoring plan")
    return value


def _protocol(episode, handle, plan, expected_plan_sha256, *, register, reservation):
    parse_plan(plan, expected_plan_sha256, reservation=reservation)
    episode._check_handle(handle)
    episode._check_generation()
    investigation = handle["investigation_id"]
    require(episode.lab.entity("investigation:" + investigation)["data"]["session_id"] == handle["session_id"],
            "Scoring plan belongs to a different investigation")
    grant = _id("scoring-protocol", handle["generation"], investigation)
    seal = canonical_json({"schema": "catechism-scoring-plan-seal/1", "plan_sha256": expected_plan_sha256})
    artifact = hashlib.sha256(seal).hexdigest()
    command = {"schema_version": 2, "type": "science.grant", "command_id": grant, "expected_head": None,
               "preconditions": {"scientific_grant:" + grant: 0},
               "payload": {"grant_id": grant, "investigation_id": investigation, "active": True,
                           "artifact_sha256": artifact}}
    request_hash = hashlib.sha256(canonical_bytes(command)).hexdigest()
    try:
        receipt = episode.lab.receipt(grant, expected_request_hash=request_hash)
    except NotFound:
        if not register:
            raise
        episode.lab.retain_artifact(seal, expected_sha256=artifact)
        receipt = episode.lab.execute_scientific_grant(command)
    require(episode.read_evidence(handle, grant, grant_version=1, expected_sha256=artifact) == seal,
            "Retained scoring protocol differs")
    return {"grant_id": grant, "artifact_sha256": artifact, "plan_sha256": expected_plan_sha256, "receipt": receipt}


def register_protocol(episode, handle, *, plan: bytes, expected_plan_sha256: str, reservation: bytes | None = None):
    """Commit the fixed plan once per investigation and recheck its current grant."""
    return _protocol(episode, handle, plan, expected_plan_sha256, register=True, reservation=reservation)


def lookup_protocol(episode, handle, *, plan: bytes, expected_plan_sha256: str, reservation: bytes | None = None):
    """Read the exact original receipt and active grant without initiating a write."""
    return _protocol(episode, handle, plan, expected_plan_sha256, register=False, reservation=reservation)
