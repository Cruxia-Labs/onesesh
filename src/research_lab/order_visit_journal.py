"""Local ORDER model turns on the authenticated Rust queue.

Every revision binds its original opening and each delivered source at consume and return.
The calibration release keeps its original command identities and source bytes.
The two journals share its private outbox, custody and native receipt checks.
"""
import hashlib
import re
from uuid import uuid4

from . import local_lookup_journal as local
from .catechism_codex import _id
from .rust_client_v1 import ARTIFACT_LIMIT, Conflict, NotFound, ProtocolError, canonical_bytes, request_hash


OPERATION = "local_order_visit_v1"
PHASES = {"initial": (), "revision": ("initial",)}


def item_id(handle, plan_sha, phase):
    if phase not in PHASES:
        raise ValueError("Unknown ORDER visit phase")
    return _id("order-turn", handle["generation"], handle["session_id"], handle["investigation_id"],
               local._digest(plan_sha), phase)


def _sources(phase, values):
    sizes = (1,) if phase == "initial" else (2, 3)
    if not isinstance(values, (tuple, list)) or len(values) not in sizes:
        raise ValueError("ORDER initial requires its memo; revision requires its memo, result and any bound rows")
    rows = [local._source(s) for s in values]
    if len({r["grant_id"] for r in rows}) != len(rows):
        raise ValueError("Repeated ORDER source grant")
    return rows


def _assert_grants(episode, handle, sources):
    for source in sources:
        local._grant(episode, handle, source)


def _versions(sources):
    return {"scientific_grant:" + s["grant_id"]: s["grant_version"] for s in sources}


def derived_grant(episode, handle, binding, parents, *, retain=None):
    """Verify the native receipt for a digest-wide dependency. Reads never create a grant."""
    gid = binding["grant_id"]
    target = "scientific_grant:" + gid
    command = dict(schema_version=2, command_id=gid, type="science.grant", expected_head=None,
                   preconditions={target: 0, **_versions(parents)}, payload=dict(
                       grant_id=gid, investigation_id=handle["investigation_id"], active=True,
                       artifact_sha256=binding["sha256"], source_grant_ids=sorted(p["grant_id"] for p in parents)))
    digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
    try:
        receipt = episode.lab.receipt(gid, expected_request_hash=digest)
    except NotFound:
        if retain is None:
            raise
        retain()
        receipt = episode.lab.execute_scientific_grant(command)
    if binding["grant_version"] != 1 or receipt["outcome"] != {"entity_key": target, "version": 1}:
        raise ProtocolError("Derived grant receipt differs from the expected creation")
    return receipt


def stage_binding(item, result):
    """Return the exact grant reference for a stage's retained queue result."""
    return {"grant_id": _id("order-stage", item), "grant_version": 1, "sha256": result["sha256"]}


def _parents(episode, handle, plan_sha, phase, sources):
    if phase == "initial":
        return sources
    opening = status(episode, handle, plan_sha, "initial", sources=sources[:1])
    if not opening or opening["status"] != "returned":
        raise Conflict("ORDER revision requires its original returned opening")
    return [*sources, stage_binding(opening["item_id"], opening["result"])]


def _claim(claim, item, inv, inv_version, sources):
    return local._command(claim, "consume", {"item_id": item},
                          {"queue:" + item: 2, "investigation:" + inv: inv_version, **_versions(sources)})


def _return(item, sources, result):
    return local._command(_id("return", item), "return", {"item_id": item, "status": "returned", "result": result},
                          {"queue:" + item: 3, **_versions([*sources, stage_binding(item, result)])})


def _verify_claim(episode, handle, item, sources, result):
    if (type(result) is not dict or set(result) != {"sha256", "size_bytes", "consume_id", "investigation_version"}
            or type(result["size_bytes"]) is not int or not 0 <= result["size_bytes"] <= ARTIFACT_LIMIT
            or type(result["investigation_version"]) is not int or result["investigation_version"] < 1
            or not re.fullmatch(r"order-consume-[0-9a-f]{32}", str(result["consume_id"]))):
        raise ProtocolError("Invalid ORDER result reference")
    local._digest(result["sha256"])
    command = _claim(result["consume_id"], item, handle["investigation_id"], result["investigation_version"], sources)
    receipt = episode.lab.receipt(command["command_id"], expected_request_hash=request_hash(command))
    local._check_outcome(receipt, item, "consumed")


def _check_after(phase, after):
    if after is not None and (not isinstance(after, (tuple, list)) or tuple(after) != PHASES[phase]):
        raise Conflict("ORDER phase has different dependencies")


def _returned(episode, item, sources, result):
    command = _return(item, sources, result)
    receipt = episode.lab.receipt(command["command_id"], expected_request_hash=request_hash(command))
    local._check_outcome(receipt, item, "returned")
    return receipt


def _inspect(episode, handle, plan_sha, phase, *, after=None, sources=None):
    local._scope(episode, handle)
    item = item_id(handle, plan_sha, phase)
    _check_after(phase, after)
    requested = None if sources is None else _sources(phase, sources)
    try:
        row = episode.lab.entity("queue:" + item)
    except NotFound:
        return None, None, None
    data = row["data"]
    args = data["arguments"]
    if (data["item_id"] != item or data["investigation_id"] != handle["investigation_id"]
            or data["operation"] != OPERATION or row["version"] != local._VERSIONS.get(data["status"])
            or type(args) is not dict or set(args) != {"sources", "plan_sha256", "phase", "after_phases"}
            or args["phase"] != phase or args["plan_sha256"] != plan_sha or args["after_phases"] != list(PHASES[phase])
            or data["after"] != [item_id(handle, plan_sha, p) for p in PHASES[phase]]):
        raise Conflict("Stored queue item differs from the ORDER phase")
    recorded = _sources(phase, args["sources"])
    if requested is not None and recorded != requested:
        raise Conflict("Stored ORDER phase has different source grants")
    parents = _parents(episode, handle, plan_sha, phase, recorded)
    receipt = None
    if data["status"] == "returned":
        _verify_claim(episode, handle, item, parents, data["result"])
        derived_grant(episode, handle, stage_binding(item, data["result"]), parents)
        receipt = _returned(episode, item, parents, data["result"])
    return data, parents, receipt


def status(episode, handle, plan_sha, phase, *, after=None, sources=None):
    """Inspect an item, including an unresolved consume. No reads of original content."""
    data, _, _ = _inspect(episode, handle, plan_sha, phase, after=after, sources=sources)
    return data


def returned_receipt(episode, handle, *, plan_sha, phase, after, sources):
    data, parents, receipt = _inspect(episode, handle, plan_sha, phase, after=after, sources=sources)
    if receipt is None:
        raise NotFound("ORDER phase has no returned original")
    _assert_grants(episode, handle, [*parents, stage_binding(data["item_id"], data["result"])])
    return receipt


def read_original(episode, handle, *, plan_sha, phase, after, sources):
    data, parents, _ = _inspect(episode, handle, plan_sha, phase, after=after, sources=sources)
    if not data or data["status"] != "returned":
        raise NotFound("ORDER phase has no returned original")
    _assert_grants(episode, handle, parents)
    result = data["result"]
    binding = stage_binding(data["item_id"], result)
    body = episode.lab.read_episode_evidence(handle["session_id"], handle["investigation_id"], binding["grant_id"],
                                             grant_version=binding["grant_version"], generation=handle["generation"],
                                             expected_sha256=result["sha256"], expected_size_bytes=result["size_bytes"])
    _assert_grants(episode, handle, parents)
    return body


def _admission(episode, handle, plan_sha, sources):
    inv = local._scope(episode, handle)
    if inv["data"]["accepted_plan_sha256"] != plan_sha or inv["data"]["mode"] != "execution":
        raise Conflict("Local ORDER turn requires its accepted plan in execution mode")
    _assert_grants(episode, handle, sources)
    return {inv["key"]: inv["version"], **_versions(sources)}


def run_once(episode, handle, *, plan_sha, phase, after, sources, workdir, operation, validate=None, before_new_work=None):
    """Only a fresh local operator with a successful consume can run the trusted numerical callback."""
    item = item_id(handle, plan_sha, phase)
    _check_after(phase, after)
    sources = _sources(phase, sources)
    args = dict(plan_sha=plan_sha, phase=phase, after=PHASES[phase], sources=sources)
    data, parents, _ = _inspect(episode, handle, **args)
    if data and data["status"] == "returned":
        body = read_original(episode, handle, **args)
        if validate:
            validate(body)
        return data["result"]
    if data and data["status"] not in ("queued", "prepared"):
        raise Conflict("ORDER phase already consumed; collect the saved original")
    if before_new_work is not None:
        before_new_work()
    directory = local._outbox(workdir)
    lab, inv = episode.lab, handle["investigation_id"]
    key = "queue:" + item
    if data is None:
        parents = _parents(episode, handle, plan_sha, phase, sources)
        checks = _admission(episode, handle, plan_sha, parents)
        try:
            control = lab.entity("lab:control")
            if control["data"]["paused"]:
                raise Conflict("Lab is paused")
            checks["lab:control"] = control["version"]
        except NotFound:
            checks["lab:control"] = 0
        arguments = dict(plan_sha256=plan_sha, phase=phase, after_phases=list(PHASES[phase]), sources=sources)
        lab.execute(local._command(_id("enqueue", item), "enqueue", {
            "item_id": item, "operation": OPERATION, "investigation_id": inv, "arguments": arguments,
            "after": [item_id(handle, plan_sha, p) for p in PHASES[phase]]}, {**checks, key: 0}))
    if data is None or data["status"] == "queued":
        checks = _admission(episode, handle, plan_sha, parents)
        lab.execute(local._command(_id("prepare", item), "prepare", {"item_id": item}, {**checks, key: 1}))
    checks = _admission(episode, handle, plan_sha, parents)
    claim = "order-consume-" + uuid4().hex
    version = checks["investigation:" + inv]
    command = _claim(claim, item, inv, version, parents)
    local._publish(directory / (item + "." + claim), command)
    local._check_outcome(lab.execute(command), item, "consumed")
    body = operation()
    if type(body) is not bytes or len(body) > ARTIFACT_LIMIT:
        raise ValueError("ORDER operation must produce bounded immutable result bytes")
    result = dict(sha256=hashlib.sha256(body).hexdigest(), size_bytes=len(body), consume_id=claim,
                  investigation_version=version)
    local._publish(directory / (item + ".original"), {"item_id": item, "result": result}, body)
    return collect_once(episode, handle, workdir=directory, validate=validate, **args)


def collect_once(episode, handle, *, plan_sha, phase, after, sources, workdir, validate=None):
    """Publish a saved original against its exact grant dependencies."""
    sources = _sources(phase, sources)
    args = dict(plan_sha=plan_sha, phase=phase, after=after, sources=sources)
    data, parents, _ = _inspect(episode, handle, **args)
    if not data or data["status"] not in ("consumed", "returned"):
        raise Conflict("ORDER phase has no consumed invocation to collect")
    _assert_grants(episode, handle, parents)
    if data["status"] == "returned":
        body = read_original(episode, handle, **args)
        if validate:
            validate(body)
        return data["result"]
    item, directory = data["item_id"], local._outbox(workdir)
    path = directory / (item + ".original")
    header, body = local._load(path)
    if type(header) is not dict or set(header) != {"item_id", "result"} or header["item_id"] != item:
        raise ProtocolError("Outbox identity differs from the ORDER phase")
    result = header["result"]
    _verify_claim(episode, handle, item, parents, result)
    if result["sha256"] != hashlib.sha256(body).hexdigest() or result["size_bytes"] != len(body):
        raise ProtocolError("Saved ORDER output differs from its result reference")
    if validate:
        validate(body)
    with local._custody_lock(path):
        derived_grant(episode, handle, stage_binding(item, result), parents,
                      retain=lambda: local._retain_original(episode.lab, directory, item, header, body))
        local._check_outcome(episode.lab.execute(_return(item, parents, result)), item, "returned")
    return result
