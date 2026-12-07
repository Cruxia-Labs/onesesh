"""Read the mounted Qwen calibration through its enrolled lab service, including from a second operator."""
from importlib.resources import files
import json

from . import catechism_calibration_readback as science
from . import catechism_volume_operator as operator
from . import rust_modal_sandbox_rpc_v1 as rpc
from .contracts import canonical_json, digest, require
from .rust_client_v1 import canonical_bytes


# Registered independently before the volume-backed execution. Never take a new pin from its output.
EXPECTED_PLAN = "9fd6968be0e2c9a4dae3554d4de047d83bfa3da331121e632348c235b74de84a"
ROLES = ("verify", "calibrate")
STEPS = ("consume", "created", "task", "collect")


def _status(lab, generation, investigation, role):
    row = lab.mounted_calibration_read(role, "status")
    pair = row["pair"]
    require(row["schema"] == "catechism-qwen-mounted-status/1" and row["role"] == role
            and pair["generation"] == row["generation"] == generation
            and pair["investigation_id"] == investigation and pair["decision_sha256"] == operator.DECISION
            and pair["schema"] == "catechism-qwen-mounted-pair/1" and rpc.digest(pair["seed_original_sha256"])
            and operator._role_ids(pair, role) == (row["execution_id"], row["attempt_id"])
            and row["dispatch_authorized"] is False and type(row["sequence"]) is int and rpc.digest(row["head"]),
            "Worker status belongs to another episode or operating decision")
    return row


def _collect(lab, role, status, manifest, cold=None):
    permit = lab.mounted_calibration_read(role, "permit")
    operator.check_permit(permit, manifest, cold, creating=False)
    require(permit["pair"] == status["pair"] and permit["role"] == role, "Permit belongs to another worker")
    attempt = status["attempt_id"]
    suffix = rpc.sha(attempt.encode())
    ids = ("calibration-" + permit["ticket_sha256"] + "-start", "calibration-created-" + suffix,
           "calibration-task-" + suffix, "cx-calibration-" + suffix)
    receipts = []
    scope = None
    for step, command_id in zip(STEPS, ids, strict=True):
        # Read the receipt first. A missing commit must never become an invitation to prepare a command.
        rec = lab.mounted_calibration_read(role, "receipts/" + step)
        command = lab.mounted_calibration_read(role, step)
        q = command["payload"]
        require(command["schema_version"] == 2 and command["type"] == "qwen_mounted." + step
                and q["schema"] == "catechism-qwen-mounted-command/1" and q["role"] == role
                and q["verb"] == step and q["ticket_sha256"] == permit["ticket_sha256"]
                and rpc.digest(q["scope_sha256"]) and (scope is None or q["scope_sha256"] == scope)
                and rec["command_id"] == command["command_id"] == command_id
                and rec["request_hash"] == rpc.sha(canonical_bytes(command))
                and rec["outcome"]["attempt_id"] == attempt and rec["outcome"]["execution_id"] == status["execution_id"]
                and rpc.digest(rec["head"]) and type(rec["sequence"]) is int
                and 0 < rec["sequence"] <= status["sequence"] and (not receipts or rec["sequence"] > receipts[-1]["sequence"]),
                "Command and custody receipts differ in identity, owner or order")
        scope = q["scope_sha256"]
        receipts.append(rec)
    consumption, birth, task, closure = receipts
    require({k: consumption[k] for k in ("command_id", "sequence", "head", "request_hash")} == permit["consumption_receipt"]
            and consumption["outcome"]["status"] == "start_consumed"
            and birth["outcome"]["sandbox_id"] == task["outcome"]["sandbox_id"]
            and rpc.identifier(task["outcome"]["sandbox_id"], "sb") and rpc.identifier(task["outcome"]["task_id"], "ta"),
            "Provider task differs from the original start")
    outcome = closure["outcome"]
    require(status["attempt_status"] == "completed" and status["collection_id"] == outcome["collection_id"] == ids[-1]
            and type(outcome["exit_code"]) is int and outcome["exit_code"] == 0 and outcome["provider_terminal"] is None
            and outcome["capacity_released"] is True and outcome["holds_released"] is False and outcome["settled"] is False
            and outcome["scientific_claim"] is False and outcome["dispatch_authorized"] is False,
            "Collection does not identify a completed worker result")
    # The service checks the original investigation's current grants on this byte read.
    raw = lab.mounted_calibration_read(role, "result")
    require(type(raw) is bytes and 0 < len(raw) <= 8 << 20 and rpc.sha(raw) == outcome["result_sha256"],
            "Original response bytes differ from collection")
    return permit, {k: closure[k] for k in ("command_id", "sequence", "head")}, raw, scope


def _states(episode, investigation_id):
    require(episode.generation == operator.GENERATION and investigation_id == operator.INVESTIGATION,
            "This mounted release serves a different generation or investigation")
    episode._check_generation()
    row = episode.lab.entity("investigation:" + investigation_id)
    require(row["data"]["session_id"] == episode.session, "Investigation belongs to a different chat")
    states = {role: _status(episode.lab, episode.generation, investigation_id, role) for role in ROLES}
    require(states["verify"]["pair"] == states["calibrate"]["pair"], "Workers refer to different model volumes")
    return states


def manifest_bytes():
    return files("research_lab").joinpath("qwen25_7b_public_manifest.json").read_bytes()


def _checked_pair(lab, states, tokenizer):
    manifest = manifest_bytes()
    verifier, cold_receipt, cold, cold_scope = _collect(lab, "verify", states["verify"], manifest)
    numeric, receipt, raw, numeric_scope = _collect(lab, "calibrate", states["calibrate"], manifest, cold)
    require(numeric_scope == cold_scope and numeric["verification_receipt"] == {
            **cold_receipt, "report_sha256": rpc.sha(cold)}
            and numeric["selection"]["science"] == verifier["selection"]["science"],
            "Numerical run does not depend on this independently verified volume")
    selection = numeric["selection"]["science"]
    plan = science._original(json.loads(raw)["plan"])
    checked = science.verify(raw, selection=canonical_json(selection), selection_sha256=digest(selection),
                             manifest=manifest, expected_plan=plan, expected_plan_sha256=EXPECTED_PLAN,
                             tokenizer_bytes=tokenizer)
    return checked, cold_receipt, cold, receipt, raw


def reopen_selected(episode, investigation_id, *, tokenizer=None):
    states = _states(episode, investigation_id)
    view = dict(schema="catechism-mounted-calibration-return/1", investigation_id=investigation_id,
                generation=episode.generation, workers={role: {key: row[key] for key in (
                    "attempt_id", "execution_id", "attempt_status", "collection_id", "sequence", "head", "reservation_nano_usd"
                )} for role, row in states.items()}, scientific_check=None)
    if all(row["attempt_status"] == "completed" for row in states.values()):
        if tokenizer is None:
            view["scientific_check_status"] = "awaiting_public_tokenizer"
        else:
            checked, cold_receipt, cold, receipt, raw = _checked_pair(episode.lab, states, tokenizer)
            view.update(scientific_check_status="verified", scientific_check=checked,
                        cold_collection=cold_receipt, cold_report_sha256=rpc.sha(cold), result_collection=receipt,
                        result_sha256=rpc.sha(raw), result_bytes=len(raw), settled_at_collection=False)
    else:
        view["scientific_check_status"] = "no_completed_pair"
    episode._check_generation()
    return view
