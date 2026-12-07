"""Use an independently checked mounted investigator for a separately owned first ORDER visit."""
from dataclasses import dataclass
import re

from . import catechism_kv_order as order
from . import catechism_prompt_format as formatting
from .catechism_investigator_qualification import same_investigator
from .contracts import digest, require


SELECTION = "catechism-mounted-calibrated-order-selection/1"


@dataclass(frozen=True)
class MountedAttempt:
    attempt_id: str
    binding: dict
    reported_tensor_sha256: str


def _passed(episode, target, source, attempt_id):
    from .catechism_mounted_evidence import reopen

    episode._check_handle(target)
    episode._check_handle(source)
    require(source["investigation_id"] != target["investigation_id"]
            and all(source[k] == target[k] for k in ("generation", "session_id")),
            "Select a separate calibration investigation in the same chat and authority generation")
    require(type(attempt_id) is str and re.fullmatch(r"attempt_[0-9a-f]{64}", attempt_id),
            "Expected the physical mounted calibration attempt ID")
    evidence, versions, binding = reopen(episode, source, attempt_id=attempt_id)
    plan, check = evidence["worker_plan"], evidence["scientific_check"]
    require(evidence["generation"] == source["generation"] and evidence["investigation_id"] == source["investigation_id"]
            and evidence["attempt_id"] == attempt_id and evidence["result_sha256"] == check["result_sha256"]
            and digest(plan) == check["plan_sha256"] and plan["model"]["parent_model_id"] == check["model_id"]
            and versions.get("scientific_grant:" + binding["grant_id"]) == binding["grant_version"],
            "Calibration evidence or model differs from the selected attempt")
    require(check["outcome"] == "passed" and set(check["verified_stage_sha256s"]) == {
            "request", "measurement", "withheld", "revision"},
            "This investigator has no verified four-stage calibration pass")
    require(plan["model"]["system"] == "Linux" and plan["model"]["decoder"] == "kv-cache-v1"
            and "chat_renderer" in plan, "Expected the selected hosted instruction-tuned investigator")
    return evidence, versions, binding


def make_plan(episode, target, memo, source, attempt_id):
    """Propose a target plan with the enrolled Linux identity and the calibrated resource limits."""
    evidence, _, _ = _passed(episode, target, source, attempt_id)
    worker = evidence["worker_plan"]
    memo = order._source(target, "memo", memo)
    question = order._question(episode, target)
    text, cutoff = order._memo(episode, target, memo)
    prompt = order.initial_prompt(question, text)
    require(len(prompt) <= order.MAX_PROMPT_BYTES, "Complete opening exceeds investigator prompt capacity")
    plan = dict(schema="catechism-local-order-visit-plan/2", **{k: target[k] for k in order._SCOPE}, source=memo,
                question_sha256=order._sha(question.encode()), available_by_commit=cutoff,
                model=worker["model"], chat_renderer=worker["chat_renderer"], limits=worker["limits"],
                implementation=formatting.implementation(order._implementation()))
    order.check_plan(episode, target, plan, digest(plan))
    same_investigator(plan, worker)
    formatting.render_turn(plan, prompt.decode(), None)
    return plan


def qualify(episode, target, plan, plan_pin, source, attempt_id):
    """Produce a source-linked acceptance witness and the versions Rust must check at commit."""
    require(digest(plan) == plan_pin and all(plan[k] == target[k] for k in order._SCOPE),
            "Target plan differs from the original ORDER investigation")
    evidence, versions, binding = _passed(episode, target, source, attempt_id)
    worker, science = evidence["worker_plan"], evidence["scientific_check"]
    same_investigator(plan, worker)
    witness = dict(schema=SELECTION, generation=target["generation"], session_id=target["session_id"],
                   calibration_investigation_id=source["investigation_id"], order_investigation_id=target["investigation_id"],
                   order_plan_sha256=plan_pin, calibration_plan_sha256=science["plan_sha256"],
                   model_id=science["model_id"], model_selection_sha256=digest(worker["model"]),
                   execution_id=evidence["execution_id"], attempt_id=attempt_id,
                   scientific_selection_attempt_id=science["attempt_id"], cold_collection=evidence["cold_collection"],
                   collection=evidence["result_collection"], cold_report_sha256=evidence["cold_report_sha256"],
                   result_sha256=evidence["result_sha256"], evidence=binding, returns=science["verified_stage_sha256s"])
    return (witness, versions), MountedAttempt(attempt_id, binding, science["reported_tensor_sha256"])
