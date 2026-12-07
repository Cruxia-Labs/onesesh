"""Explicitly retain/reopen a paid external calibration on its originating Ohio investigation.

The collection below is a read-side contract for an Ohio collector that authenticates the
provider create, task, terminal wait, and complete stdout. This client cannot produce
that operational row, finish attempts, or change their accounting. Current Tiny and
OLMo collection records describe different workloads and are ineligible.
"""
import json

from . import catechism_calibration_contract as contract
from . import catechism_calibration_readback as readback
from . import catechism_calibration_wire as wire
from . import rust_modal_sandbox_rpc_v1 as rpc
from .catechism_adoption import _envelope, _scope
from .catechism_origin import _id
from .contracts import canonical_json, require, require_digest
from .native_checkpoint_sandbox import reference, stdout_request
from .rust_client_v1 import NotFound, canonical_bytes

KIND = "catechism_calibration_collection"
OUTPUTS = ("result", "transport_proof")
PROOF_FIELDS = {
    "schema", "sandbox_id", "task_id", "execution_id", "attempt_id", "selection_sha256",
    "result_sha256", "create_request_sha256", "stdout_request_sha256", "stdout_eof", "exit_code",
    "stdout_frame_sha256s", "create_response_sha256", "task_response_sha256", "status_response_sha256",
}


def _phase(lab, attempt, phase):
    key = "sandbox_phase:" + readback.sha(canonical_bytes({"attempt_id": attempt, "phase": phase}))
    row = lab.entity(key)
    data = row["data"]
    require(row["version"] == 1 and data["attempt_id"] == attempt and data["phase"] == phase,
            "Different provider phase or original attempt")
    return data


def _owned_sources(episode, handle, attempt_id):
    inv = _scope(episode, handle)
    lab = episode.lab
    attempt = lab.entity("attempt:" + attempt_id)["data"]
    require(attempt["attempt_id"] == attempt_id and attempt["status"] == "completed"
            and attempt["worker_id"] and attempt["consumption_command_id"] and attempt["collection_id"],
            "External attempt lacks a terminal collection")
    execution = lab.entity("execution:" + attempt["execution_id"])["data"]
    require(execution["execution_id"] == attempt["execution_id"] and execution["investigation_id"] == inv
            and execution["current_attempt_id"] == attempt_id
            and execution["resource_class"] == "cpu" and execution["hard_conflict"] is False
            and not execution.get("provisioning") and not execution.get("admin_registry"), "Different external execution owner")
    first_attempt = execution["first_attempt_id"]
    replacement = first_attempt != attempt_id
    first_collection = ("calibration-disposition-" + readback.sha(first_attempt.encode())
                        if replacement else attempt["collection_id"])
    require(execution["first_collection_id"] == first_collection, "Different original collection or disposition")
    collection = lab.entity(KIND + ":" + attempt["collection_id"])
    closure = collection["data"]
    named = closure.get("qualification_profile") == "qualified_named_operator_modal_read_v1"
    require(collection["kind"] == KIND and collection["version"] == 1
            and closure["schema"] == "catechism-calibration-external-collection/1"
            and (named or closure["qualification_profile"] == "qualified_modal_sandbox_channel_v1")
            and closure["cost_profile"] == "remote_external_cost_unknown_v1"
            and closure["collection_id"] == attempt["collection_id"] and closure["investigation_id"] == inv
            and all(closure[k] == attempt[k] for k in ("execution_id", "attempt_id", "worker_id", "consumption_command_id")),
            "Missing qualified paid external collection")
    sources = {}
    for field in ("specification_sha256", "instrument_sha256", "request_sha256"):
        matches = [b for b in execution["grant_bindings"] if b["artifact_sha256"] == execution[field]]
        require(len(matches) == 1, "Execution input lacks one exact source grant")
        grant = matches[0]
        sources[field] = episode.read_evidence(handle, grant["grant_id"], grant_version=grant["version"],
                                               expected_sha256=grant["artifact_sha256"])
    original = contract.provider_bytes(*sources.values(), expected_hashes=tuple(execution[k] for k in sources))
    selection = json.loads(sources["request_sha256"])
    require(selection["execution_id"] == execution["execution_id"] and selection["attempt_id"] == first_attempt,
            "Request belongs to a different external attempt")

    files = {}
    require(set(closure["outputs"]) == set(OUTPUTS), "Incomplete external collection outputs")
    for name in OUTPUTS:
        b = closure["outputs"][name]
        row = lab.entity("scientific_grant:" + b["grant_id"])
        require(row["data"].get("provider_disclosure") is False, "Collector output must be owner-only")
        files[name] = episode.read_evidence(handle, b["grant_id"], grant_version=b["grant_version"],
                                            expected_sha256=b["sha256"])
    proof = json.loads(files["transport_proof"])
    wanted = PROOF_FIELDS | ({"replacement"} if replacement else set()) | ({"terminal_custody"} if named else set())
    require(type(proof) is dict and set(proof) == wanted
            and canonical_json(proof) == files["transport_proof"], "Expected the public-safe provider proof projection")
    if replacement:
        contract.verify_replacement_selection(proof["replacement"], attempt_id=attempt_id, ticket_sha256=closure["ticket_sha256"])
    expected_schema = "catechism-calibration-transport-proof/2" if replacement else "catechism-calibration-transport-proof/1"
    if named:
        expected_schema = "catechism-calibration-transport-proof/3"
        custody = proof["terminal_custody"]
        require(type(custody) is dict and set(custody) == {"origin", "collector_sha256", "observation_sha256",
                "early_journal_sha256", "terminal_journal_sha256"} and custody["origin"] == "named_mac_operator",
                "Missing named operator custody")
        for key in sorted(set(custody) - {"origin"}):
            require_digest(custody[key])
        require(custody["early_journal_sha256"] != custody["terminal_journal_sha256"],
                "Create and terminal evidence require distinct recorded sources")
    sb, task = proof["sandbox_id"], proof["task_id"]
    require(rpc.identifier(sb, "sb") and rpc.identifier(task, "ta")
            and proof["schema"] == expected_schema
            and proof["execution_id"] == execution["execution_id"] and proof["attempt_id"] == attempt_id
            and proof["selection_sha256"] == execution["request_sha256"]
            and proof["result_sha256"] == readback.sha(files["result"])
            and proof["create_request_sha256"] == readback.sha(original)
            and proof["stdout_request_sha256"] == readback.sha(stdout_request(sb))
            and proof["stdout_eof"] is True and type(proof["exit_code"]) is int and proof["exit_code"] == 0,
            "Collector proof differs from the selected result and owned provider request")
    require(type(proof["stdout_frame_sha256s"]) is list and 0 < len(proof["stdout_frame_sha256s"]) <= 8192,
            "Missing complete provider stdout frame references")
    for pin in proof["stdout_frame_sha256s"]:
        require_digest(pin)
    sequence = None
    for name, state, prepared in (("create", "created", original), ("task", "task_observed", rpc.prepare_read("task", sb)),
                                  ("status", "terminal", rpc.prepare_read("status", sb))):
        phase = _phase(lab, attempt_id, name)
        require(phase["state"] == state and phase["sandbox_id"] == sb and phase["prepared"] == reference(prepared)
                and phase["consumption_command_id"] == attempt["consumption_command_id"]
                and type(phase["consumption_sequence"]) is int and phase["consumption_sequence"] > 0
                and phase["raw_response"]["sha256"] == proof[name + "_response_sha256"],
                "Provider originals differ from Ohio's owned phase")
        if named:
            source = custody["terminal_journal_sha256" if name == "status" else "early_journal_sha256"]
            require(phase["source_original"]["sha256"] == source, "Different recorded custody for this phase")
        if sequence is None:
            sequence = phase["consumption_sequence"]
        require(phase["consumption_sequence"] == sequence, "Provider phases belong to different start receipts")
        require_digest(phase["raw_response"]["sha256"])
        if name == "task":
            require(phase["task_id"] == task, "Different Modal worker")
    return execution, closure, sources, files


def _derived(episode, handle, name, closure, execution, *, original=None):
    """Idempotent write or read-only recovery, always with original source versions."""
    inv = handle["investigation_id"]
    gid = _id("external-calibration-" + name, inv, closure["attempt_id"])
    target = "scientific_grant:" + gid
    parents = {b["grant_id"]: b["version"] for b in execution["grant_bindings"]}
    parents.update({b["grant_id"]: b["grant_version"] for b in closure["outputs"].values()})
    pin = (readback.sha(original) if original is not None else
           episode.lab.entity(target)["data"]["artifact_sha256"])
    cmd = _envelope(gid, "science.grant", {target: 0, **{"scientific_grant:" + k: v for k, v in parents.items()}},
                    dict(grant_id=gid, investigation_id=inv, active=True, artifact_sha256=pin,
                         source_grant_ids=sorted(parents), provider_disclosure=False))
    try:
        receipt = episode.lab.receipt(gid, expected_request_hash=readback.sha(canonical_bytes(cmd)))
    except NotFound:
        if original is None:
            raise
        episode.lab.retain_artifact(original, expected_sha256=pin)
        receipt = episode.lab.execute_scientific_grant(cmd)
    require(receipt["outcome"] == {"entity_key": target, "version": 1}, "Different derived evidence receipt")
    return episode.read_evidence(handle, gid, grant_version=1, expected_sha256=pin)


def _checked(execution, closure, sources, files, manifest, tokenizer):
    result = files["result"]
    plan = readback._original(json.loads(result)["plan"])
    expected_plan = json.loads(sources["specification_sha256"])["expected_external_plan_sha256"]
    science = readback.verify(result, selection=sources["request_sha256"], selection_sha256=execution["request_sha256"],
                              manifest=manifest, expected_plan=plan, expected_plan_sha256=expected_plan, tokenizer_bytes=tokenizer)
    owned = dict(schema="catechism-owned-external-calibration/1", collection_id=closure["collection_id"],
                 execution_id=execution["execution_id"], attempt_id=closure["attempt_id"],
                 transport_proof_sha256=readback.sha(files["transport_proof"]), science=science)
    first_attempt = execution.get("first_attempt_id", closure["attempt_id"])
    if first_attempt != closure["attempt_id"]:
        require(science["attempt_id"] == first_attempt, "Different scientific selection in returned output")
        owned.update(schema="catechism-owned-external-calibration/2", scientific_selection_attempt_id=science["attempt_id"])
    return canonical_json(owned)


def verify_collected(episode, handle, *, attempt_id, manifest, tokenizer):
    """Recompute the investigator's readback using scoped reads and pinned public inputs."""
    execution, closure, sources, files = _owned_sources(episode, handle, attempt_id)
    return json.loads(_checked(execution, closure, sources, files, manifest, tokenizer))


def retain(episode, handle, *, attempt_id, manifest, tokenizer):
    """Bind a verified external return to the ordinary evidence store. No provider access."""
    execution, closure, sources, files = _owned_sources(episode, handle, attempt_id)
    checked = _checked(execution, closure, sources, files, manifest, tokenizer)
    for role, raw in (("manifest", manifest), ("tokenizer", tokenizer), ("readback", checked)):
        require(_derived(episode, handle, role, closure, execution, original=raw) == raw, "Different retained bytes")
    return json.loads(checked)


def reopen(episode, handle, *, attempt_id):
    """Fresh operator reloads all original inputs, exact output and proof using scoped reads."""
    execution, closure, sources, files = _owned_sources(episode, handle, attempt_id)
    manifest, tokenizer, saved = (_derived(episode, handle, role, closure, execution)
                                  for role in ("manifest", "tokenizer", "readback"))
    require(saved == _checked(execution, closure, sources, files, manifest, tokenizer),
            "Independent verification does not reproduce Ohio's retained scientific readback")
    return dict(result=files["result"], transport_proof=files["transport_proof"], readback=json.loads(saved))
