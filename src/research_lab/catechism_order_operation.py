"""Bind portable ORDER requests and complete results to their original Rust consume receipt."""
import re

from . import catechism_kv_order as visit
from . import catechism_order_portable as portable
from . import order_visit_journal as journal
from .contracts import digest, require
from .rust_client_v1 import Conflict, NotFound, request_hash


def supervised_claim_id(item):
    """Separate a supervised handoff from a local callback that may still be running."""
    return "order-consume-" + digest(["catechism-supervised-order-claim/1", item])[:32]


def claim_turn(episode, handle, *, plan, expected_plan_sha256, phase, check=None):
    """Commit queue ownership only. Reopening a supervised claim performs no numerical work."""
    args = dict(plan=plan, expected_plan_sha256=expected_plan_sha256, phase=phase, check=check)
    previous = status(episode, handle, **args)
    item = previous["item_id"]
    claim_id = supervised_claim_id(item)
    if previous["status"] in ("consumed", "returned"):
        if previous["consume_receipt"]["command_id"] != claim_id:
            raise Conflict("This turn belongs to the original local invocation")
        return previous
    if previous["status"] not in ("not_started", "queued", "prepared"):
        raise Conflict("The queue no longer admits this turn")

    visit._verify_implementation(plan)
    stage = visit._Stage(episode, handle, plan, expected_plan_sha256, phase, check)
    data, parents, _ = journal._inspect(episode, handle, **stage.args())
    lab, inv, key = episode.lab, handle["investigation_id"], "queue:" + item
    if data is None:
        parents = journal._parents(episode, handle, expected_plan_sha256, phase, stage.sources)
        checks = journal._admission(episode, handle, expected_plan_sha256, parents)
        try:
            control = lab.entity("lab:control")
        except NotFound:
            checks["lab:control"] = 0
        else:
            if control["data"]["paused"]:
                raise Conflict("Lab is paused")
            checks["lab:control"] = control["version"]
        after = journal.PHASES[phase]
        payload = dict(item_id=item, operation=journal.OPERATION, investigation_id=inv,
                       arguments=dict(plan_sha256=expected_plan_sha256, phase=phase,
                                      after_phases=list(after), sources=stage.sources),
                       after=[journal.item_id(handle, expected_plan_sha256, dep) for dep in after])
        lab.execute(journal.local._command(journal._id("enqueue", item), "enqueue", payload, {**checks, key: 0}))
    if data is None or data["status"] == "queued":
        checks = journal._admission(episode, handle, expected_plan_sha256, parents)
        prepare = journal.local._command(journal._id("prepare", item), "prepare", {"item_id": item}, {**checks, key: 1})
        lab.execute(prepare)
    if data is None or data["status"] in ("queued", "prepared"):
        checks = journal._admission(episode, handle, expected_plan_sha256, parents)
        command = journal._claim(claim_id, item, inv, checks["investigation:" + inv], parents)
        journal.local._check_outcome(lab.execute(command), item, "consumed")
    current = status(episode, handle, **args)
    if current["consume_receipt"] is None or current["consume_receipt"]["command_id"] != claim_id:
        raise Conflict("A different invocation owns this ORDER turn")
    return current


def status(episode, handle, *, plan, expected_plan_sha256, phase, check=None):
    """Read a committed claim through its episode, including after pause or loss of the original operator."""
    visit.check_plan(episode, handle, plan, expected_plan_sha256)
    pin, session, inv = expected_plan_sha256, handle["session_id"], handle["investigation_id"]
    item = journal.item_id(handle, pin, phase)
    if check is not None:
        require(phase == "revision", "Only an ORDER revision can bind a comparison")
        check = visit._source(handle, "check", check)
    data, parents, returned = journal._inspect(episode, handle, pin, phase)
    state = data["status"] if data is not None else "not_started"
    view = dict(schema="catechism-order-operation/1", generation=handle["generation"], session_id=session,
                investigation_id=inv, item_id=item, plan_sha256=pin, phase=phase, status=state,
                consume_receipt=None, attempt_sha256=None, return_receipt=returned, result_sha256=None,
                external_dispatch_authorized=False)
    if data is not None:
        sources = data["arguments"]["sources"]
        require(sources[0] == plan["source"] and (check is None or check == sources[1]),
                "Queued ORDER evidence differs from this plan or comparison")
    if state not in ("consumed", "returned"):
        return view
    origin = episode.lab.order_consumption(session, inv, item)
    consume_id, version = origin["consume_id"], origin["investigation_version"]
    require((origin["session_id"], origin["investigation_id"], origin["item_id"]) == (session, inv, item)
            and type(consume_id) is str and re.fullmatch(r"order-consume-[0-9a-f]{32}", consume_id)
            and type(version) is int and version >= 1, "Original ORDER consumption has a different identity")
    command = journal._claim(consume_id, item, inv, version, parents)
    receipt = episode.lab.receipt(consume_id, expected_request_hash=request_hash(command))
    journal.local._check_outcome(receipt, item, "consumed")
    view.update(consume_receipt=receipt, attempt_sha256=digest(receipt))
    if state == "returned":
        result = data["result"]
        require(result["consume_id"] == consume_id and result["investigation_version"] == version
                and receipt["sequence"] < returned["sequence"], "Returned ORDER result has a different original claim")
        view["result_sha256"] = result["sha256"]
    return view


def prepare_turn(episode, handle, *, plan, expected_plan_sha256, phase, check=None):
    """Prepare bytes for an outstanding consume. The queue receipt gives no external send authority."""
    args = dict(plan=plan, expected_plan_sha256=expected_plan_sha256, phase=phase, check=check)
    claim = status(episode, handle, **args)
    if claim["status"] != "consumed":
        raise Conflict("Portable preparation requires an outstanding consumed ORDER phase")
    request = portable.prepare_turn(episode, handle, **args, attempt_sha256=claim["attempt_sha256"])
    if episode.lab.entity("queue:" + claim["item_id"])["data"]["status"] != "consumed":
        raise Conflict("The ORDER phase was closed while preparing its numerical request")
    return request


def verify_turn(episode, handle, *, plan, expected_plan_sha256, phase, expected_request_sha256, result, check=None):
    """Reconstruct the owned numerical turn, checking any already returned original byte for byte."""
    args = dict(plan=plan, expected_plan_sha256=expected_plan_sha256, phase=phase, check=check)
    claim = status(episode, handle, **args)
    if claim["status"] not in ("consumed", "returned"):
        raise Conflict("Portable verification requires a committed ORDER consume")
    original = portable.verify_turn(episode, handle, **args, attempt_sha256=claim["attempt_sha256"],
                                    expected_request_sha256=expected_request_sha256, result=result)
    current = episode.lab.entity("queue:" + claim["item_id"])["data"]["status"]
    if current == "returned":
        require(original == visit.read_stage(episode, handle, **args),
                "Submitted numerical result differs from the original returned ORDER stage")
    elif current != "consumed":
        raise Conflict("The ORDER phase no longer admits this result")
    return original
