"""Bounded derived provider turns; call only inside the coordinator writer.

This proof is not send authority. Original consumers enforce source/release,
request reconstruction, current policy, current mode, pause and effect custody.
Allocated slots are permanent worst-case obligations, including unbound slots.
"""
import json
import re

from .contracts import ContractError, canonical_json, digest, specification_id

ALLOCATION = "investigator.plan.turn.v1:"
EXECUTION = "investigator.plan.execution.v1:"
LINK = "investigator.plan.link.v1:"
PLAN = "investigation_modes_v1:plan:"
BASE = {"objective", "allowed_spec_ids", "resources", "max_reservation_nano_usd"}
SCOPE = {"session_id", "scope_sha256", "route_name", "policy_id", "policy_sha256",
         "consumer_release_id", "consumer_release_sha256", "composition_release_id",
         "composition_release_sha256", "max_output_tokens", "max_turns", "max_total_reservation_nano_usd"}
SPEC = {"kind", "session_id", "session_version", "route", "model", "endpoint",
        "continuation_format", "request_sha256", "release_id", "release_source_digest"}


def need(value, message="Invalid provider plan admission"):
    if not value:
        raise ContractError(message)


def identifier(value):
    need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", value) is not None)


def sha(value):
    need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def integer(value, maximum, minimum=0):
    need(type(value) is int and minimum <= value <= maximum)


def get(c, key):
    row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return json.loads(row[0]) if row else None


def put(c, key, value):
    need(c.in_transaction, "Provider admission requires a writer transaction")
    old = get(c, key)
    need(old is None or old == value, "Immutable provider admission identity changed")
    if old is None:
        c.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))


def normalize_plan(value, resources):
    need(type(value) is dict and set(value) == BASE | {"schema_version", "provider_turns"}, "Closed version-2 plan required")
    need(type(value["schema_version"]) is int and value["schema_version"] == 2)
    need(type(value["objective"]) is str and bool(value["objective"].strip()))
    ids, selected = value["allowed_spec_ids"], value["resources"]
    need(type(ids) is list and len(ids) <= 256)
    for item in ids: identifier(item)
    need(len(set(ids)) == len(ids))
    need(type(selected) is list and bool(selected) and all(type(x) is str and x in resources for x in selected)
         and len(set(selected)) == len(selected))
    integer(value["max_reservation_nano_usd"], 9*10**18)
    scope = value["provider_turns"]
    need(type(scope) is dict and set(scope) == SCOPE and "investigator" in selected)
    for key in ("session_id", "route_name", "policy_id", "consumer_release_id", "composition_release_id"):
        identifier(scope[key])
    for key in ("scope_sha256", "policy_sha256", "consumer_release_sha256", "composition_release_sha256"):
        sha(scope[key])
    integer(scope["max_output_tokens"], 65536, 1)
    integer(scope["max_turns"], 1024, 1)
    integer(scope["max_total_reservation_nano_usd"], 9*10**18, 1)
    raw = canonical_json(value)
    need(len(raw) <= 65536)
    return json.loads(raw), digest(value)


def validate_turn(plan, *, spec, policy, scope_sha256, consumer_release_sha256,
                  composition_release_id, composition_release_sha256, max_output_tokens):
    plan, _ = normalize_plan(plan, {"cpu", "gpu", "investigator"})
    scope = plan["provider_turns"]
    need(type(spec) is dict and set(spec) == SPEC and spec["kind"] == "investigator_provider", "Exact provider specification required")
    integer(spec["session_version"], 9*10**18, 1)
    sha(spec["request_sha256"]); sha(spec["release_source_digest"])
    integer(max_output_tokens, 65536, 1)
    need(type(policy) is dict and digest(policy) == scope["policy_sha256"] and policy.get("policy_id") == scope["policy_id"])
    route = policy.get("route")
    need(type(route) is dict and route.get("name") == scope["route_name"])
    need(all(spec[key] == route.get(route_key) for key, route_key in
             (("route", "name"), ("model", "model"), ("endpoint", "endpoint"), ("continuation_format", "continuation_format"))))
    need(spec["session_id"] == scope["session_id"] and spec["release_id"] == scope["consumer_release_id"]
         and consumer_release_sha256 == scope["consumer_release_sha256"]
         and scope_sha256 == scope["scope_sha256"] and composition_release_id == scope["composition_release_id"]
         and composition_release_sha256 == scope["composition_release_sha256"], "Provider scope or release differs")
    integer(policy.get("reservation_nano_usd"), 9*10**18, 1)
    integer(policy.get("max_output_tokens"), 65536, 1)
    need(max_output_tokens <= min(scope["max_output_tokens"], policy["max_output_tokens"])
         and policy["reservation_nano_usd"] <= plan["max_reservation_nano_usd"], "Provider call exceeds accepted bound")


def retained(c, intent_id):
    sha(intent_id)
    record = get(c, ALLOCATION + intent_id)
    need(type(record) is dict and record.get("intent_id") == intent_id, "Provider turn allocation missing")
    plan = get(c, PLAN + record["plan_digest"])
    need(plan is not None and digest(plan) == record["plan_digest"])
    validate_turn(plan, spec=record["spec"], policy=record["policy"],
        scope_sha256=record["scope_sha256"], consumer_release_sha256=record["consumer_release_sha256"],
        composition_release_id=record["composition_release_id"], composition_release_sha256=record["composition_release_sha256"],
        max_output_tokens=record["intent"]["max_output_tokens"])
    need(record["spec_id"] == specification_id(record["spec"]) and record["intent_sha256"] == digest(record["intent"])
         and record["reservation_nano_usd"] == record["policy"]["reservation_nano_usd"])
    return record


def allocate(c, *, plan_digest, branch_id, intent_id, intent, spec, policy, scope_sha256,
             consumer_release_sha256, composition_release_id, composition_release_sha256):
    need(c.in_transaction, "Provider admission requires a writer transaction")
    sha(plan_digest); sha(intent_id); identifier(branch_id)
    plan = get(c, PLAN + plan_digest)
    need(plan is not None and digest(plan) == plan_digest, "Accepted plan missing")
    need(c.execute("SELECT 1 FROM branches WHERE id=?", (branch_id,)).fetchone() is not None)
    need(type(intent) is dict and intent.get("branch_id") == branch_id and intent.get("plan_digest") == plan_digest
         and intent.get("session_id") == spec.get("session_id") and intent.get("policy_id") == policy.get("policy_id")
         and intent.get("expected_version") == spec.get("session_version")
         and intent.get("release_sha256") == composition_release_sha256, "Preparation intent differs")
    validate_turn(plan, spec=spec, policy=policy, scope_sha256=scope_sha256,
        consumer_release_sha256=consumer_release_sha256, composition_release_id=composition_release_id,
        composition_release_sha256=composition_release_sha256, max_output_tokens=intent.get("max_output_tokens"))
    record = dict(schema_version=1, plan_digest=plan_digest, branch_id=branch_id, intent_id=intent_id,
        intent=intent, intent_sha256=digest(intent), spec=spec, spec_id=specification_id(spec), policy=policy,
        scope_sha256=scope_sha256, consumer_release_sha256=consumer_release_sha256,
        composition_release_id=composition_release_id, composition_release_sha256=composition_release_sha256,
        reservation_nano_usd=policy["reservation_nano_usd"])
    prior = get(c, ALLOCATION + intent_id)
    if prior is not None:
        need(prior == record, "Provider allocation replay changed facts")
        retained(c, intent_id)
        return json.loads(canonical_json(prior))
    allocations = [json.loads(row[0]) for row in c.execute("SELECT value FROM meta WHERE substr(key,1,?)=?", (len(ALLOCATION), ALLOCATION))]
    allocations = [x for x in allocations if x["plan_digest"] == plan_digest]
    scope = plan["provider_turns"]
    need(len(allocations) < scope["max_turns"] and sum(x["reservation_nano_usd"] for x in allocations) + record["reservation_nano_usd"] <= scope["max_total_reservation_nano_usd"], "Provider plan allowance exhausted")
    put(c, ALLOCATION + intent_id, record)
    return json.loads(canonical_json(record))


def joins(c, record, execution_id, attempt_id):
    run = c.execute("SELECT * FROM executions WHERE id=?", (execution_id,)).fetchone()
    attempt = c.execute("SELECT * FROM attempts WHERE id=?", (attempt_id,)).fetchone()
    need(run is not None and attempt is not None)
    spec = c.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
    need(spec is not None and json.loads(spec[0]) == record["spec"] and run["spec_id"] == record["spec_id"]
         and run["resource"] == "investigator" and run["investigator_id"] == record["spec"]["session_id"]
         and run["original_reservation_nano_usd"] == record["reservation_nano_usd"]
         and attempt["execution_id"] == execution_id and attempt["ordinal"] == 1
         and attempt["reservation_nano_usd"] == record["reservation_nano_usd"], "Original provider execution differs")
    need(c.execute("SELECT COUNT(*) FROM attempts WHERE execution_id=?", (execution_id,)).fetchone()[0] == 1, "Recovery not admitted")
    provider = get(c, "provider.execution:" + execution_id)
    need(type(provider) is dict and all(provider.get(k) == v for k, v in dict(execution_id=execution_id,
        attempt_id=attempt_id, session_id=record["spec"]["session_id"], request_session_version=record["spec"]["session_version"],
        request_sha256=record["spec"]["request_sha256"], policy_id=record["policy"]["policy_id"], policy_sha256=digest(record["policy"])).items()), "Original provider binding differs")
    return run, attempt


def bind(c, *, execution_id, attempt_id, intent_id, plan_digest):
    need(c.in_transaction, "Provider binding requires a writer transaction")
    record = retained(c, intent_id)
    need(record["plan_digest"] == plan_digest)
    run, attempt = joins(c, record, execution_id, attempt_id)
    proof = dict(intent_id=intent_id, allocation_sha256=digest(record), execution_id=execution_id, attempt_id=attempt_id,
                 plan_digest=plan_digest, branch_id=record["branch_id"])
    prior = get(c, LINK + intent_id)
    if prior is None:
        need(run["status"] == attempt["status"] == "queued" and attempt["worker_id"] is None, "Fresh queued first attempt required")
    else:
        need(prior == proof, "Allocation already bound")
    put(c, LINK + intent_id, proof); put(c, EXECUTION + execution_id, proof)
    return proof


def require_bound(c, run, binding):
    proof = get(c, EXECUTION + run["id"])
    need(type(proof) is dict and proof["execution_id"] == run["id"], "Derived provider binding missing")
    record = retained(c, proof["intent_id"])
    need(proof["allocation_sha256"] == digest(record) and get(c, LINK + proof["intent_id"]) == proof
         and binding == dict(branch_id=record["branch_id"], plan_digest=record["plan_digest"], execution_id=run["id"])
         and proof["plan_digest"] == record["plan_digest"] and proof["branch_id"] == record["branch_id"])
    actual, attempt = joins(c, record, run["id"], proof["attempt_id"])
    need(dict(actual) == dict(run), "Execution view changed")
    cost = c.execute("SELECT MAX(actual_cost_nano_usd) FROM outcomes WHERE attempt_id=?", (attempt["id"],)).fetchone()[0] or 0
    exposure = (run["settled_spend_nano_usd"] or 0) + (0 if attempt["settled"] else max(attempt["reservation_nano_usd"], cost))
    need(max(run["original_reservation_nano_usd"], exposure) <= record["reservation_nano_usd"], "Provider exposure exceeds allocation")
