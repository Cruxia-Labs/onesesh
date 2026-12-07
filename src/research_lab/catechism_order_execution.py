"""Reserve and claim one supervised ORDER turn through the Rust execution service.

The operator declares the worst-case nano-USD amount. A hosted sender must separately
enroll the actual provider transport, resource limits and price within that amount
before any start. Rust's dispatching status records who owns the claim.
"""
import hashlib
from pathlib import Path

from . import catechism_calibration_plan as plans
from . import catechism_investigator_qualification as qualification
from . import catechism_order_operation as operation
from . import order_visit_journal as journal
from .backends import catechism_order_worker as worker
from .catechism_adoption import _envelope, _scope
from .catechism_origin import _id, _name
from .contracts import canonical_json, digest, require
from .rust_client_v1 import Conflict, NotFound


def _ids(item):
    # The same queue item cannot acquire another execution by changing its price or worker.
    return {role + "_id": _id("order-" + role, item) for role in ("scope", "execution", "attempt", "worker")}


def _existing(lab, key):
    try:
        return lab.entity(key)
    except NotFound:
        return None


def _check_owner(episode, handle, item):
    origin = episode.lab.order_consumption(handle["session_id"], handle["investigation_id"], item)
    if origin["consume_id"] != operation.supervised_claim_id(item):
        raise Conflict("This queue claim belongs to a local numerical invocation")
    return origin


def progress(episode, handle, *, expected_plan_sha256, phase):
    """Recover operational status by episode and phase, even if a source grant has since closed."""
    inv = _scope(episode, handle)
    item = journal.item_id(handle, expected_plan_sha256, phase)
    origin = _check_owner(episode, handle, item)
    lab, ids = episode.lab, _ids(item)
    view = dict(schema="catechism-order-execution-progress/1", generation=handle["generation"],
                session_id=handle["session_id"], investigation_id=inv, item_id=item, phase=phase,
                plan_sha256=expected_plan_sha256, consume_id=origin["consume_id"], **ids,
                status="unregistered", scope_sha256=None, budget_id=None, reservation_nano_usd=None,
                request_sha256=None, execution_ledger=None, worker_claimed=False, start_consumption_id=None,
                receipts={})
    scope = _existing(lab, "execution_scope:" + ids["scope_id"])
    if scope is None:
        return view
    stored = scope["data"]
    document = stored["document"]
    entry, = document["entries"]
    require(stored["scope_id"] == ids["scope_id"] and stored["scope_sha256"] == digest(document)
            and document["plan_sha256"] == expected_plan_sha256 and document["investigation_id"] == inv
            and entry["resource_class"] == "cpu", "Stored scope differs from the ORDER turn")
    view.update(status="scoped", scope_sha256=stored["scope_sha256"], request_sha256=entry["request_sha256"],
                budget_id=document["budget_id"])
    scope_receipt = lab.receipt(_id("order-admit", item))
    require(scope_receipt["outcome"] == dict(scope_id=ids["scope_id"], version=1, dispatch_authorized=False),
            "The original Rust scope receipt differs")
    view["receipts"]["scope"] = scope_receipt
    exec_key = "execution:" + ids["execution_id"]
    for _ in range(3):
        execution = _existing(lab, exec_key)
        if execution is None:
            return view
        e = execution["data"]
        a = lab.entity("attempt:" + ids["attempt_id"])["data"]
        require(e["execution_id"] == a["execution_id"] == ids["execution_id"]
                and e["current_attempt_id"] == a["attempt_id"] == ids["attempt_id"]
                and e["investigation_id"] == inv and e["scope_id"] == ids["scope_id"]
                and e["scope_sha256"] == view["scope_sha256"] and e["plan_sha256"] == expected_plan_sha256
                and e["budget_id"] == view["budget_id"] and e["resource_class"] == "cpu"
                and e["reservation_nano_usd"] == entry["maximum_reservation_nano_usd"]
                and all(e[key] == entry[key] for key in ("specification_sha256", "instrument_sha256", "request_sha256"))
                and a["worker_id"] in (None, ids["worker_id"]), "Stored attempt differs from the ORDER turn")
        submission = lab.receipt(_id("order-submit", item))
        require(submission["sequence"] > scope_receipt["sequence"] and submission["outcome"] == dict(
            execution_id=ids["execution_id"], attempt_id=ids["attempt_id"], reused=False, status="queued",
            reservation_nano_usd=e["reservation_nano_usd"], dispatch_authorized=False), "The original reservation differs")
        receipts = dict(scope=scope_receipt, submission=submission)
        if a["worker_id"] is not None:
            claim = lab.receipt(_id("order-claim", item))
            require(claim["sequence"] > submission["sequence"] and claim["outcome"] == dict(
                attempt_id=ids["attempt_id"], worker_id=ids["worker_id"], status="dispatching",
                dispatch_authorized=False, external_outcome="unresolved"), "The original worker claim differs")
            receipts["claim"] = claim
        if a["consumption_command_id"] is not None:
            start = lab.receipt(a["consumption_command_id"])
            outcome = start["outcome"]
            require("claim" in receipts and start["sequence"] > receipts["claim"]["sequence"]
                    and outcome["attempt_id"] == ids["attempt_id"] and outcome["worker_id"] == ids["worker_id"]
                    and outcome["status"] == "start_consumed" and outcome["external_outcome"] == "unresolved"
                    and outcome["dispatch_authorized"] is False, "The original worker start differs")
            receipts["start"] = start
        if lab.entity(exec_key)["version"] == execution["version"]:
            return dict(view, status=a["status"], reservation_nano_usd=e["reservation_nano_usd"],
                        execution_ledger=e["ledger"], worker_claimed=a["worker_id"] is not None,
                        start_consumption_id=a["consumption_command_id"], receipts=receipts)
    raise Conflict("Execution changed while its status was being read")


def _bound_enrollment(lab, view):
    record = lab.order_start_enrollment()
    selection = record["selection"]
    for key in ("generation", "session_id", "investigation_id", "item_id", "scope_id", "execution_id",
                "attempt_id", "worker_id", "request_sha256"):
        if selection[key] != view[key]:
            raise Conflict(f"The enrolled worker differs from this ORDER turn in {key}")
    if selection["maximum_nano_usd"] != view["reservation_nano_usd"]:
        raise Conflict("The enrolled worker differs from the funded reservation")
    command_id = _id("order-start", view["item_id"], record["selection_sha256"], record["create_request_sha256"],
                     str(record["create_request_bytes"]))
    if record["command"]["command_id"] != command_id:
        raise Conflict("The start command does not identify the enrolled Modal request")
    return record


def start_enrollment(episode, handle, *, expected_plan_sha256, phase):
    view = progress(episode, handle, expected_plan_sha256=expected_plan_sha256, phase=phase)
    return _bound_enrollment(episode.lab, view)


def start_worker(episode, handle, *, expected_plan_sha256, phase):
    """A second operator can read a saved start even if a different worker is now enrolled."""
    view = progress(episode, handle, expected_plan_sha256=expected_plan_sha256, phase=phase)
    if view["start_consumption_id"] is not None:
        return view["receipts"]["start"]
    if view["status"] != "dispatching" or not view["worker_claimed"]:
        raise Conflict("Starting an ORDER worker requires an outstanding funded worker claim")
    record = _bound_enrollment(episode.lab, view)
    return episode.lab.start_order_worker(record["command"])


def admit_and_claim(episode, handle, *, plan, expected_plan_sha256, phase, budget_id,
                    maximum_reservation_nano_usd, check=None):
    """Use released funds for one CPU reservation and one worker claim. Provider start is separate."""
    _name(budget_id)
    require(type(maximum_reservation_nano_usd) is int and 0 < maximum_reservation_nano_usd <= 9_000_000_000_000_000_000,
            "A hosted ORDER turn requires its positive worst-case reservation in nano-USD")
    inv = _scope(episode, handle)
    item = journal.item_id(handle, expected_plan_sha256, phase)
    lab, ids = episode.lab, _ids(item)
    origin = _check_owner(episode, handle, item)
    args = dict(plan=plan, expected_plan_sha256=expected_plan_sha256, phase=phase, check=check)
    request = operation.prepare_turn(episode, handle, **args)
    request_sha = hashlib.sha256(request).hexdigest()
    queue, parents, _ = journal._inspect(episode, handle, expected_plan_sha256, phase)
    if queue["status"] != "consumed":
        raise Conflict("Only an outstanding supervised ORDER claim can be funded")
    accepted = qualification.read_order_acceptance(episode, handle, plan, expected_plan_sha256)
    plan_binding = plans._binding(handle, expected_plan_sha256, order=True)
    require(plans._read(episode, handle, plan_binding) == canonical_json(plan), "Accepted plan bytes differ")
    parents = [*parents, plan_binding]
    spec = dict(schema="catechism-order-execution-specification/1", item_id=item, phase=phase,
                plan_sha256=expected_plan_sha256, consume_id=origin["consume_id"], request_sha256=request_sha,
                parent_model_id=plan["model"]["parent_model_id"], limits=plan["limits"])
    instrument = dict(schema="catechism-order-execution-instrument/1", item_id=item,
                      request_schema=worker.REQUEST_SCHEMA, result_schema=worker.RESULT_SCHEMA,
                      worker_sha256=hashlib.sha256(Path(worker.__file__).read_bytes()).hexdigest(),
                      implementation=plan["implementation"])
    originals = {"specification": canonical_json(spec), "instrument": canonical_json(instrument), "request": request}
    hashes = {role + "_sha256": hashlib.sha256(raw).hexdigest() for role, raw in originals.items()}
    bindings = {role: dict(grant_id=_id("order-" + role + "-grant", item), grant_version=1,
                           sha256=hashes[role + "_sha256"]) for role in originals}
    versions = journal._versions([*parents, *bindings.values()])
    entry = dict(**hashes, resource_class="cpu", maximum_reservation_nano_usd=maximum_reservation_nano_usd,
                 grant_ids=sorted(key.removeprefix("scientific_grant:") for key in versions))
    doc = dict(schema_version=1, investigation_id=inv, plan_sha256=expected_plan_sha256, budget_id=budget_id,
               entries=[entry])
    scope_hash = digest(doc)
    scope_key, exec_key = "execution_scope:" + ids["scope_id"], "execution:" + ids["execution_id"]
    attempt_key, budget_key = "attempt:" + ids["attempt_id"], "budget:" + budget_id
    checks = {**accepted.grant_versions, **versions, "queue:" + item: 3,
              "investigation:" + inv: lab.entity("investigation:" + inv)["version"]}
    scope = _existing(lab, scope_key)
    if scope is None:
        # Resolve the existing budget before publishing new records. Rust checks funds at submission.
        budget_version = lab.entity(budget_key)["version"]
        for role, raw in originals.items():
            plans.owner_grant_from_sources(episode, handle, bindings[role], parents, raw=raw)
        lab.retain_artifact(canonical_json(doc), expected_sha256=scope_hash)
        lab.execute_operation(_envelope(_id("order-admit", item), "execution.scope_admit",
            {**checks, scope_key: 0, budget_key: budget_version},
            dict(scope_id=ids["scope_id"], investigation_id=inv, scope_sha256=scope_hash)))
        scope = lab.entity(scope_key)
    require(scope["version"] == 1 and scope["data"]["document"] == doc and scope["data"]["scope_sha256"] == scope_hash,
            "A different execution scope already owns this ORDER turn")
    view = progress(episode, handle, expected_plan_sha256=expected_plan_sha256, phase=phase)
    if view["status"] == "scoped":
        payload = dict(**hashes, scope_id=ids["scope_id"], execution_id=ids["execution_id"],
                       attempt_id=ids["attempt_id"], resource_class="cpu",
                       reservation_nano_usd=maximum_reservation_nano_usd, replication_of=None)
        reply = lab.execute_operation(_envelope(_id("order-submit", item), "execution.submit",
            {**checks, scope_key: 1, exec_key: 0, attempt_key: 0, budget_key: lab.entity(budget_key)["version"]}, payload))
        require(reply["outcome"]["execution_id"] == ids["execution_id"] and reply["outcome"]["attempt_id"] == ids["attempt_id"],
                "The authority identified another physical execution")
        view = progress(episode, handle, expected_plan_sha256=expected_plan_sha256, phase=phase)
    if view["status"] == "queued":
        lab.execute_operation(_envelope(_id("order-claim", item), "attempt.claim", {**checks, attempt_key: 1},
            dict(attempt_id=ids["attempt_id"], worker_id=ids["worker_id"])))
        view = progress(episode, handle, expected_plan_sha256=expected_plan_sha256, phase=phase)
    return view
