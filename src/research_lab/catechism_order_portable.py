"""Prepare and verify one numerical ORDER turn with the originating investigator's current evidence."""
import hashlib
import json

from . import catechism_kv_order as visit
from . import catechism_investigator_qualification as qualification
from . import order_visit_journal as journal
from .backends import catechism_order_worker as worker
from .contracts import canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict, NotFound


def _qualification(stage):
    decision = qualification.read_order_acceptance(stage.episode, stage.handle, stage.plan, stage.pin)
    if decision.mounted_attempt is None:
        return None
    tensor = decision.mounted_attempt.reported_tensor_sha256
    require_digest(tensor)
    if stage.initial is not None:
        require(stage.initial["turn"]["receipt"]["tensor_sha256"] == tensor,
                "The returned ORDER opening used different effective tensors from the mounted calibration")
    return dict(acceptance_sha256=digest(decision.receipt), reported_tensor_sha256=tensor)


def _request(stage, attempt_sha256, qualification_binding):
    require_digest(attempt_sha256)
    visit._verify_implementation(stage.plan)
    operation = dict(item_id=journal.item_id(stage.handle, stage.pin, stage.phase), plan_sha256=stage.pin,
                     phase=stage.phase, attempt_sha256=attempt_sha256, source_grants=stage.sources,
                     opening_sha256=digest(stage.initial) if stage.initial is not None else None)
    if qualification_binding is not None:
        operation["mounted_qualification"] = qualification_binding
    return canonical_json(dict(schema=worker.REQUEST_SCHEMA, operation_sha256=digest(operation),
                               prompt=stage.prompt.decode(), model=stage.plan["model"],
                               chat_renderer=stage.plan.get("chat_renderer"), limits=stage.plan["limits"]))


def prepare_turn(episode, handle, *, plan, expected_plan_sha256, phase, attempt_sha256, check=None):
    """Read one accepted execution-mode plan. The request and its pin do not confer dispatch authority."""
    stage = visit._Stage(episode, handle, plan, expected_plan_sha256, phase, check)
    parents = journal._parents(episode, handle, stage.pin, phase, stage.sources)
    journal._admission(episode, handle, stage.pin, parents)
    try:
        if episode.lab.entity("lab:control")["data"]["paused"]:
            raise Conflict("Lab is paused")
    except NotFound:
        pass  # The existing queue treats a missing lab control as its initial unpaused state.
    request = _request(stage, attempt_sha256, _qualification(stage))
    require(len(request) <= worker.REQUEST_LIMIT, "Rendered request exceeds the worker's bound")
    return request


def verify_turn(episode, handle, *, plan, expected_plan_sha256, phase, attempt_sha256, expected_request_sha256,
                result, check=None):
    """Return the original stage document for the existing collector without sending or publishing anything."""
    require_digest(expected_request_sha256)
    require(type(result) is bytes and 0 < len(result) <= worker.MAX_RECEIPT_BYTES, "Invalid ORDER result size")
    stage = visit._Stage(episode, handle, plan, expected_plan_sha256, phase, check)
    qualification_binding = _qualification(stage)
    require(hashlib.sha256(_request(stage, attempt_sha256, qualification_binding)).hexdigest() == expected_request_sha256,
            "Request differs from the owned attempt, rendered prompt or current evidence")
    doc = json.loads(result)
    require(type(doc) is dict and set(doc) == {"schema", "request_sha256", "turn"} and canonical_json(doc) == result
            and doc["schema"] == worker.RESULT_SCHEMA and doc["request_sha256"] == expected_request_sha256,
            "Result identifies a different numerical request")
    if qualification_binding is not None:
        turn = doc["turn"]
        require(type(turn) is dict and type(turn.get("receipt")) is dict
                and turn["receipt"].get("tensor_sha256") == qualification_binding["reported_tensor_sha256"],
                "Effective tensors differ from the verified mounted calibration")
    original = canonical_json(stage.document(doc["turn"]))
    stage.verify(original)
    parents = journal._parents(episode, handle, stage.pin, phase, stage.sources)
    journal._assert_grants(episode, handle, parents)
    return original
