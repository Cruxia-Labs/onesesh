"""Closed, connection-native committed remote proposal records.

No director/investigator callbacks or current session traversal. Historical
authorship joins are checked against their exact original retained bytes/events;
mutable financial readiness is not part of their immutable identity.

The expiring-start successor authenticates a historical start publication. It
does not recreate a permit, renew a lease, or re-evaluate current send readiness.
Its v2 origin branch accepts finite provider-turn authorship only. Director
continuations need a separate retained-only proof, not process registry lookup.
"""
from __future__ import annotations

import base64
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path
import re

from .contracts import ContractError, canonical_json, digest, specification_id
from .source_phase import source_map
from .conversation import Conversation
from .providers import ROUTES, KIMI, PreparedRequest, ProviderAdapter, TransportResponse
from .remote_worker_contracts import validate_release, validate_request
from .remote_model_access import (MODEL_GRANT, MODEL_DEPENDENCY, MAX_MODEL_GRANTS,
    validate_model_grant, model_grant_ids, require_model_grant, apply_model_tool_definitions)

POLICY = "remote.intervention.policy.v1:"
COMPILATION = "remote.intervention.compilation.v1:"
PREPARED = "remote.intervention.prepared.v1:"
WORK = "remote.intervention.work.v1:"
SPEC = "remote.intervention.spec.v1:"
EXECUTION = "remote.intervention.execution.v1:"
MAX_PRIVATE = 4 * 1024 * 1024
REFUSAL = "Committed remote intervention record refused"
# Fixed inventory: no dynamically selected source paths or imports of consumers.
SOURCE_FILES = tuple(sorted(("__init__.py", "artifacts.py", "backends/__init__.py",
    "backends/remote_evaluation_worker.py", "backends/remote_verify_worker.py", "backends/tiny_data.py",
    "backends/tiny_revision.py", "backends/tiny_worker.py", "contracts.py", "conversation.py",
    "investigator_remote_tools.py", "investigator_tools.py", "investigators.py", "learning_catalog.py",
    "request_context_v1.py", "finite_provider_submission_v2.py",
    "local_execution.py", "provider_execution.py", "provider_start_boundary_v1.py", "finite_provider_submission_v1.py", "providers.py", "remote_acceptance.py", "remote_admission.py",
    "remote_billing.py", "remote_catalog.py", "remote_completion.py", "remote_completion_v2.py",
    "remote_constrained_runner.py", "remote_evaluation_catalog.py", "remote_evaluation_runner.py",
    "remote_evaluation_verification.py", "remote_output_access.py", "remote_tiny_verification.py",
    "remote_verifier_runner.py", "remote_verifier_broker_runners_v1.py", "remote_verifier_broker_client_v1.py",
    "remote_verifier_broker_runners_v2.py", "remote_verifier_broker_client_v2.py", "broker_endpoint_authority_v1.py",
    "remote_verifier_broker_protocol_v1.py", "remote_verifier_broker_journal_v1.py", "remote_verifier_broker_service_v1.py",
    "remote_worker_contracts.py", "remote_worker_io.py", "runtime.py",
    "intervention_compiler.py", "remote_intervention_compiler.py", "remote_intervention_records.py",
    "remote_intervention_director.py", "remote_intervention_readset.py", "remote_model_access.py", "source_phase.py",
    "finite_stage_allocation_v3.py", "finite_stage_claim_v3.py", "finite_stage_preparation_v3.py",
    "fixed_role_effect_ownership_v2.py", "fixed_role_target_fence_v2.py",
    "scientific_execution_admission_v1.py", "scientific_worker_claim_v1.py",
    "scientific_replication_admission_v1.py", "scientific_replication_catalog_v1.py",
    "scientific_replication_plan_v1.py", "scientific_replication_records_v2.py",
    "scientific_replication_identity_v1.py")))
POLICY_FIELDS = {"schema_version", "policy_id", "source_sha256", "branch_id", "parent_model_ids", "modes", "arms",
    "training", "evaluation", "hypothesis_id", "evidence_ids", "resources", "worker_release", "producer_policy"}
POINTER_FIELDS = {"schema_version", "compilation_id", "envelope_sha256", "policy_sha256", "branch_id", "session_id",
    "origin_sha256", "delivered_basis_sha256", "scientific_spec_id", "scientific_spec_sha256", "semantic_work_sha256",
    "worker_spec_sha256", "execution_id", "attempt_id", "reservation_nano_usd", "prepare_command_id"}
ASSOCIATION_FIELDS = {"schema_version", "kind", "compilation_id", "envelope_sha256", "policy_sha256",
    "proposal_origin", "delivered_basis_sha256", "semantic_work_sha256", "worker_spec_sha256",
    "execution_id", "attempt_id", "preparation_command_id", "preparation_event_hash"}
STATE_FIELDS = {"schema_version", "session_id", "version", "release_id", "branch_id", "parent_session_id",
    "conversation", "pending_provider", "tool_bindings", "tool_history", "observed_outcomes"}


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _fields(value, keys):
    _need(type(value) is dict and set(value) == set(keys))


def _integer(value, low=1, high=10**15):
    _need(type(value) is int and low <= value <= high)


def _sha(value):
    _need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _id(value):
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,200}", value) is not None)


def _same(a, b):
    return canonical_json(a) == canonical_json(b)


def _plain(value):
    remaining = [100000]
    def check(item, depth=0):
        remaining[0] -= 1
        _need(depth <= 32 and remaining[0] >= 0)
        if type(item) is dict:
            _need(all(type(k) is str and len(k) <= 200 for k in item))
            for child in item.values(): check(child, depth + 1)
        elif type(item) is list:
            for child in item: check(child, depth + 1)
        elif type(item) is str:
            _need(len(item) <= MAX_PRIVATE)
        else:
            _need(item is None or type(item) in {bool, int, float})
            if type(item) is float: _need(math.isfinite(item))
    check(value)
    raw = canonical_json(value)
    _need(len(raw) <= MAX_PRIVATE)
    return json.loads(raw)


def source_fingerprints():
    root = Path(__file__).resolve().parent
    return source_map(root, SOURCE_FILES)


def _meta(connection, key):
    row = connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return json.loads(row[0]) if row else None


def _row(connection, table, identifier):
    _need(table in {"executions", "attempts", "outcomes", "branches", "records", "specifications"})
    row = connection.execute("SELECT * FROM " + table + " WHERE id=?", (identifier,)).fetchone()
    _need(row is not None)
    return dict(row)


def _artifact(runtime, connection, sha, *, purpose="private_continuation", maximum=MAX_PRIVATE):
    _sha(sha)
    row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
    _need(row is not None and row["purpose"] == row["visibility"] == purpose
          and row["media_type"] == "application/json")
    _integer(row["size_bytes"], 1, maximum)
    raw = runtime.artifacts.read(sha)
    _need(len(raw) == row["size_bytes"] and hashlib.sha256(raw).hexdigest() == sha)
    value = json.loads(raw)
    _need(canonical_json(value) == raw)
    return value


def validate_policy(value):
    value = _plain(value); _fields(value, POLICY_FIELDS)
    _integer(value["schema_version"], 1, 1)
    for name in ("policy_id", "branch_id", "hypothesis_id"): _id(value[name])
    _fields(value["source_sha256"], SOURCE_FILES)
    for sha in value["source_sha256"].values(): _sha(sha)
    for key, allowed in (("modes", {"initialize", "continue", "fork_reset_optimizer"}), ("arms", {"dense", "residual"})):
        items = value[key]
        _need(type(items) is list and items and all(type(x) is str and x in allowed for x in items) and len(set(items)) == len(items))
    for key in ("parent_model_ids", "evidence_ids"):
        items = value[key]
        _need(type(items) is list and 1 <= len(items) <= 32 and all(type(x) is str for x in items) and len(set(items)) == len(items))
        for item in items: (_sha if key == "evidence_ids" else _id)(item)
    _fields(value["training"], {"sha256", "identity"})
    for sha in value["training"].values(): _sha(sha)
    _fields(value["evaluation"], {"specification_id", "specification"})
    evaluation = value["evaluation"]["specification"]
    _fields(evaluation, {"backend", "evaluation_name", "evaluation_identity", "data_sha256", "checker_policy_sha256"})
    _need(evaluation["backend"] == "tiny_revision_v1" and evaluation["evaluation_name"] == "dev"
          and specification_id(evaluation) == value["evaluation"]["specification_id"])
    for key in ("evaluation_identity", "data_sha256", "checker_policy_sha256"): _sha(evaluation[key])
    _need(evaluation["data_sha256"] != value["training"]["sha256"] and evaluation["evaluation_identity"] != value["training"]["identity"])
    from .remote_intervention_compiler import _release
    try:
        for mode in value["modes"]:
            _release(value, {"initialize": "initialize", "continue": "train", "fork_reset_optimizer": "fork"}[mode])
    except Exception:
        raise ContractError(REFUSAL) from None
    return value


def compilation_id(material):
    return "rint_" + digest(material)


def compilation_status(envelope):
    compiled = envelope["compiled"]
    return dict(schema_version=1, kind="remote_intervention_compilation_status", compilation_id=envelope["compilation_id"],
        status=compiled["status"], reason=compiled["reason"], dispatch_authorized=False, execution_queued=False,
        scientific_approval="not granted", scientific_claim=None)


def validate_envelope(value):
    # Lazy fixed import avoids a cycle for the compiler's pure v2 receipt parser.
    from .remote_intervention_compiler import compile_remote_training_proposal, validate_proposal_origin
    value = _plain(value)
    _fields(value, {"schema_version", "kind", "compilation_id", "command", "policy_sha256", "owned", "context", "compiled"})
    _integer(value["schema_version"], 1, 1)
    _need(value["kind"] == "remote_intervention_compilation_v1"
          and value["compilation_id"] == compilation_id({k: v for k, v in value.items() if k != "compilation_id"}))
    _sha(value["policy_sha256"])
    command, owned, context = value["command"], value["owned"], value["context"]
    _fields(command, {"identity", "receipt_sha256", "policy_id", "mode", "arm", "expected_version"})
    _fields(owned, {"proposal", "origin", "delivered_basis"})
    origin = validate_proposal_origin(owned["origin"])
    identity = {key: origin[key] for key in ("session_id", "batch_version", "call_id")}
    _need(_same(command["identity"], identity) and command["receipt_sha256"] == origin["receipt_sha256"]
          and digest(owned["proposal"]) == origin["arguments_sha256"] and digest(owned["delivered_basis"]) == origin["delivered_basis_sha256"]
          and _same(context["proposal_origin"], origin) and context["mode"] == command["mode"] and context["arm"] == command["arm"])
    _integer(command["expected_version"], origin["batch_version"] + 1, 100000)
    _need(_same(compile_remote_training_proposal(owned["proposal"], trusted_context=context), value["compiled"]))
    return value


def validate_owned_association(value, *, source=None):
    from .remote_intervention_compiler import validate_proposal_origin
    value = _plain(value); _fields(value, ASSOCIATION_FIELDS)
    _integer(value["schema_version"], 1, 1)
    _need(value["kind"] == "committed_owned_proposal_v1")
    _need(type(value["compilation_id"]) is str and value["compilation_id"].startswith("rint_")); _sha(value["compilation_id"][5:])
    for key in ("envelope_sha256", "policy_sha256", "delivered_basis_sha256", "semantic_work_sha256", "worker_spec_sha256", "preparation_event_hash"): _sha(value[key])
    origin = validate_proposal_origin(value["proposal_origin"])
    _need(value["delivered_basis_sha256"] == origin["delivered_basis_sha256"])
    for key, prefix in (("execution_id", "exec_"), ("attempt_id", "attempt_")):
        _need(type(value[key]) is str and re.fullmatch(prefix + "[0-9a-f]{32}", value[key]) is not None)
    _id(value["preparation_command_id"])
    if source is not None:
        _need(_same(origin, source["proposal_origin"]) and source["branch_id"] == origin["branch_id"])
    return value


def _event(connection, event_hash):
    _sha(event_hash)
    row = connection.execute("SELECT * FROM events WHERE hash=?", (event_hash,)).fetchone(); _need(row is not None)
    row = dict(row); row["payload"] = json.loads(row["payload"])
    _need(digest({k: row[k] for k in ("seq", "id", "kind", "payload", "previous_hash", "created_at")}) == event_hash)
    previous = connection.execute("SELECT hash FROM events WHERE seq=?", (row["seq"] - 1,)).fetchone()
    following = connection.execute("SELECT previous_hash FROM events WHERE seq=?", (row["seq"] + 1,)).fetchone()
    _need(row["previous_hash"] == (previous[0] if previous else "0" * 64) and (following is None or following[0] == event_hash))
    return row


def _command(connection, command_id, kind, payload, result):
    _id(command_id)
    row = connection.execute("SELECT * FROM commands WHERE id=?", (command_id,)).fetchone(); _need(row is not None)
    response = json.loads(row["response"])
    _fields(response, set(result) | {"head"})
    event = _event(connection, response["head"])
    _need(row["request_hash"] == digest(dict(kind=kind, payload=payload)) and event["kind"] == kind
          and _same(event["payload"], {**payload, "result": result}) and _same(response, {**result, "head": event["hash"]}))
    return event


def _provider_history_policy(policy, binding):
    """Closed original policy versions; never infer v2 from an extra field."""
    _need(type(policy) is dict)
    _integer(policy.get("schema_version"), 1, 2)
    fields = {"schema_version", "policy_id", "route", "source_sha256", "reservation_nano_usd",
        "max_request_bytes", "max_output_tokens", "timeout_seconds", "mode",
        "qualification_evidence", "transport_self_qualified"}
    _fields(policy, fields | ({"start_boundary", "transport_timeout_seconds"}
        if policy["schema_version"] == 2 else set()))
    _need(policy["policy_id"] == binding["policy_id"] and digest(policy) == binding["policy_sha256"]
          and _same(policy["source_sha256"], source_fingerprints())
          and type(policy["route"]) is dict and policy["route"].get("name") in ROUTES
          and _same(policy["route"], asdict(ROUTES[policy["route"]["name"]]))
          and policy["mode"] in {"unqualified_live_smoke", "approved_production"}
          and type(policy["qualification_evidence"]) is list
          and (policy["mode"] != "approved_production" or policy["qualification_evidence"])
          and policy["transport_self_qualified"] is False)
    for key, high in (("reservation_nano_usd", 10**15), ("max_request_bytes", MAX_PRIVATE),
                      ("max_output_tokens", 65536), ("timeout_seconds", 7200)):
        _integer(policy[key], 1, high)
    if policy["schema_version"] == 2:
        _need(policy["start_boundary"] == "provider-expiring-start/v1")
        _integer(policy["transport_timeout_seconds"], 1, 7200)
    return policy


def _provider_running_facts(policy, start, facts):
    """Missing running rows cannot skip the v2 start requirement."""
    _need(type(facts) is list and len(facts) <= 128)
    running = [fact for fact in facts if fact["status"] == "running"]
    if policy["schema_version"] == 2:
        _need(len(running) == 1 and type(start) is dict)
    else:
        _need(start is None and len(running) <= 1)
    return running


def _provider_start_record(start, *, policy, binding, attempt, fact, historical, authority):
    """Validate retained start facts against historical proof, without sending.

    The producer hashed require_fresh's return, which extends the historical
    proof by one boolean. Reconstruct those recorded bytes only after the
    original claim has been authenticated; this is not a fresh-check result.
    """
    _fields(start, {"schema", "execution_id", "attempt_id", "request_sha256", "policy_sha256",
        "claim_command_id", "checked_at", "lease_expires_at", "finite_claim_sha256",
        "authority_sha256", "outcome_id"})
    _need(policy["schema_version"] == 2 and historical["historical_validation_only"] is True
          and historical["dispatch_authorized"] is False
          and historical["kind"] == "attempt.claimed"
          and historical["entry"]["binding"]["kind"] == "provider_turn"
          and historical["command_id"] == "provider-dispatch:" + binding["attempt_id"]
          and _same(historical["original"]["binding"], binding))
    checked, deadline = start["checked_at"], start["lease_expires_at"]
    _need(type(checked) in (int, float) and math.isfinite(checked)
          and type(deadline) in (int, float) and math.isfinite(deadline) and checked < deadline
          and deadline == attempt["lease_expires_at"] == historical["result"]["lease_expires_at"]
          and attempt["id"] == binding["attempt_id"] and attempt["execution_id"] == binding["execution_id"]
          and attempt["ordinal"] == 1 and fact["attempt_id"] == attempt["id"]
          and type(authority) is dict and authority.get("released") is True)
    for field in ("source", "ref"):
        _need(type(authority.get(field)) is str and bool(authority[field].strip()))
    _integer(authority.get("budget_nano_usd"), 0, 9_000_000_000_000_000_000)
    expected = dict(schema=policy["start_boundary"], execution_id=binding["execution_id"],
        attempt_id=binding["attempt_id"], request_sha256=binding["request_sha256"],
        policy_sha256=binding["policy_sha256"], claim_command_id=historical["command_id"],
        checked_at=checked, lease_expires_at=attempt["lease_expires_at"],
        finite_claim_sha256=digest({**historical, "fresh_send_checks_passed": True}),
        authority_sha256=digest(authority), outcome_id=fact["id"])
    _need(_same(start, expected))
    return digest(start)


def _provider_running_history(runtime, connection, *, run, attempt, outcome, facts, origin, received_event):
    """Exact provider command/event/start joins, with no current readiness gate."""
    binding = _meta(connection, "provider.execution:" + run["id"])
    _need(type(binding) is dict and binding["execution_id"] == run["id"]
          and binding["attempt_id"] == attempt["id"] and binding["request_sha256"] == origin["request_sha256"])
    policy = _provider_history_policy(_meta(connection, "provider.policy:" + binding["policy_id"]), binding)
    rows = connection.execute("SELECT hash FROM events WHERE kind='provider.policy_installed' "
        "AND json_extract(payload,'$.policy.policy_id')=? ORDER BY seq LIMIT 1", (binding["policy_id"],)).fetchall()
    _need(len(rows) == 1)
    installed = _event(connection, rows[0][0])
    _need(_same(installed["payload"], dict(policy=policy, result=dict(policy_id=policy["policy_id"],
        policy_sha256=digest(policy), mode=policy["mode"], transport_self_qualified=False))))
    start = _meta(connection, "provider.start.v1:" + attempt["id"])
    running = _provider_running_facts(policy, start, facts)
    for fact in running:
        _need(fact["attempt_id"] == attempt["id"] and fact["accepted"] == fact["anomaly"] == 0
              and fact["actual_cost_nano_usd"] is None and json.loads(fact["artifacts"]) == []
              and fact["created_at"] < outcome["created_at"])
        dispatch = dict(kind="provider_dispatch", request_sha256=origin["request_sha256"], policy_sha256=binding["policy_sha256"])
        _need(_same(json.loads(fact["receipt"]), dispatch))
        payload = dict(attempt_id=attempt["id"], status="running", receipt=dispatch, artifacts=[], actual_cost_nano_usd=None)
        _need(fact["fingerprint"] == digest(payload))
        result = dict(execution_id=run["id"], outcome_id=fact["id"], accepted=False,
            anomaly=False, duplicate=False, enrichment=False, status="running")
        if policy["schema_version"] == 2:
            from .finite_stage_claim_v3 import PROOF, require_historical
            # Other historical claim kinds can enter a registered composition.
            # Refuse before that dispatch: this reader owns provider-turn
            # authorship and must remain connection-native after process loss.
            stored = _meta(connection, PROOF + attempt["id"])
            _need(type(stored) is dict and type(stored.get("entry")) is dict
                  and type(stored["entry"].get("binding")) is dict
                  and stored["entry"]["binding"].get("kind") == "provider_turn")
            historical = require_historical(runtime, connection, run["id"])
            grant_binding = {key: binding[key] for key in ("execution_id", "attempt_id", "session_id",
                "bound_session_version", "request_sha256", "policy_sha256")}
            claim_payload = dict(execution_id=run["id"], worker_id="provider-executor-v1",
                lease_seconds=policy["timeout_seconds"], provider_binding=grant_binding)
            _need(_same(historical["payload"], claim_payload))
            claim = _command(connection, "provider-dispatch:" + attempt["id"], "attempt.claimed",
                claim_payload, historical["result"])
            authority = _meta(connection, "authority")
            rows = connection.execute("SELECT hash FROM events WHERE kind='authority.installed' LIMIT 2").fetchall()
            _need(len(rows) == 1)
            authority_event = _event(connection, rows[0][0])
            _need(_same(authority_event["payload"], dict(authority=authority, result=dict(authority=authority))))
            result["provider_start_sha256"] = _provider_start_record(start, policy=policy, binding=binding,
                attempt=attempt, fact=fact, historical=historical, authority=authority)
        event = _command(connection, "provider-running:" + attempt["id"], "attempt.outcome_recorded", payload, result)
        _need(installed["seq"] < event["seq"] < received_event["seq"])
        if policy["schema_version"] == 2:
            _need(installed["seq"] < claim["seq"] < event["seq"] and authority_event["seq"] < claim["seq"])


def _conversation(value):
    _fields(value, Conversation.__dataclass_fields__); _integer(value["schema_version"], 1, 1)
    _integer(value["consumed_responses"], 0, 1024); _integer(value["allowance"], 1, 1024)
    _need(value["consumed_responses"] <= value["allowance"] and value["route_name"] in ROUTES)
    return Conversation(**{**value, **{k: tuple(value[k]) for k in ("turns", "pending", "exposed_evidence")}})


def _state(runtime, connection, session_id, version):
    _integer(version, 1, 100000)
    rows = connection.execute("SELECT hash FROM events WHERE json_extract(payload,'$.result.session_id')=? "
        "AND json_extract(payload,'$.result.version')=? LIMIT 2", (session_id, version)).fetchall()
    _need(len(rows) == 1)
    event = _event(connection, rows[0][0]); head = event["payload"]["result"]
    state = _artifact(runtime, connection, head["artifact_sha256"], maximum=16 * 1024 * 1024)
    _fields(state, STATE_FIELDS); _integer(state["schema_version"], 1, 1)
    _need(state["session_id"] == session_id and type(state["version"]) is int and state["version"] == version)
    conv = _conversation(state["conversation"])
    expected = dict(schema_version=1, session_id=session_id, version=version, artifact_sha256=digest(state),
        release_id=state["release_id"], route_name=conv.route_name, branch_id=state["branch_id"], parent_session_id=state["parent_session_id"],
        outcome="awaiting_provider" if state["pending_provider"] else conv.outcome,
        consumed_responses=conv.consumed_responses, allowance=conv.allowance, pending_tool_count=len(conv.pending))
    if state["pending_provider"] and state["pending_provider"].get("uncertain"): expected["outcome"] = "uncertain"
    _need(conv.investigator_id == session_id and _same(head, expected))
    return state, event


def _receipt(runtime, connection, identity):
    pointer = _meta(connection, "investigator.v2.receipt:" + digest(identity))
    _fields(pointer, {"sha256", "status", "result_kind"})
    receipt = _artifact(runtime, connection, pointer["sha256"])
    _fields(receipt, {"schema_version", "identity", "tool", "tool_sha256", "arguments_sha256", "scope_sha256", "source_head",
        "branch_id", "status", "result_kind", "data", "exposed_evidence", "dependencies", "scientific_claim"})
    _integer(receipt["schema_version"], 2, 2)
    _need(_same(receipt["identity"], identity) and pointer["status"] == receipt["status"] and pointer["result_kind"] == receipt["result_kind"])
    return pointer, receipt


def _historical_model_grants(runtime, connection, scope, version):
    """Complete immutable advertisements at this request, not today's access."""
    _integer(version, 1, 100000)
    result = []
    sources = source_fingerprints()
    for grant_id in model_grant_ids(connection, scope["session_id"]):
        value = validate_model_grant(_meta(connection, MODEL_GRANT + grant_id))
        if value["granted_after_version"] >= version:
            continue
        grant = require_model_grant(runtime, connection, grant_id, scope=scope,
            version=version, source_sha256=sources)
        result.append(dict(grant_id=grant_id, grant_sha256=digest(grant), identity=grant["identity"]))
    return result


def _model_grant_dependency(receipt, scope, grants):
    """Grant permission is not content exposure, scientific evidence or finance."""
    dependencies = receipt["dependencies"]
    _need(type(dependencies) is list and len(dependencies) <= 1024 and all(type(x) is dict for x in dependencies))
    supplied = [item for item in dependencies if item.get("kind") == MODEL_DEPENDENCY]
    if receipt["status"] != "completed" or receipt["tool"] not in {"model_describe", "training_propose"}:
        _need(not supplied)
        return
    model_id = (receipt["data"]["model_id"] if receipt["tool"] == "model_describe"
                else receipt["data"]["proposal"]["parent_model_id"])
    if model_id in scope["model_ids"]:
        _need(not supplied)
    else:
        permitted = [item for item in grants if item["identity"]["model_id"] == model_id]
        _need(len(permitted) == 1 and _same(supplied, [dict(kind=MODEL_DEPENDENCY, **permitted[0])]))


def _model_grant_tools(tools, route, scope, grants):
    _need(type(tools) is list and len(tools) <= 64)
    advertised = [entry if route == "anthropic_direct" else entry["function"] for entry in tools]
    names = [entry["name"] for entry in advertised]
    _need(len(set(names)) == len(names)
          and set(names) & {"model_describe", "training_propose"} == set(scope["tools"]) & {"model_describe", "training_propose"})
    model_ids = sorted(set(scope["model_ids"]) | {item["identity"]["model_id"] for item in grants})
    _need(_same(tools, apply_model_tool_definitions(tools, route, model_ids)))


def _original_origin(runtime, connection, owned):
    """Bounded direct original joins, not mutable latest-session reconstruction."""
    origin, proposal, basis = owned["origin"], owned["proposal"], owned["delivered_basis"]
    session, version = origin["session_id"], origin["batch_version"]
    _row(connection, "branches", origin["branch_id"])
    scope = _meta(connection, "investigator.v2.scope:" + session)
    _need(type(scope) is dict and type(scope["schema_version"]) is int and scope["schema_version"] == 2
          and digest(scope) == origin["scope_sha256"] and scope["branch_id"] == origin["branch_id"]
          and scope["session_id"] == session and scope["release_id"] == origin["release_id"] and "training_propose" in scope["tools"])
    _need(_same(_meta(connection, "investigator.release:" + origin["release_id"]), dict(schema_version=1,
        release_id=origin["release_id"], source_sha256=source_fingerprints(), routes={name: asdict(route) for name, route in ROUTES.items()}, transport_qualified=False)))
    request_state, request_event = _state(runtime, connection, session, origin["request_session_version"])
    bound, bound_event = _state(runtime, connection, session, origin["request_session_version"] + 1)
    prior, _ = _state(runtime, connection, session, version - 1)
    batch, received_event = _state(runtime, connection, session, version)
    delivered, delivery_event = _state(runtime, connection, session, version + 1)
    for state in (request_state, bound, prior, batch, delivered):
        _need(state["branch_id"] == origin["branch_id"] and state["release_id"] == origin["release_id"])
    _need(digest(request_state) == origin["request_state_sha256"] and basis["request_state_sha256"] == origin["request_state_sha256"]
          and basis["request_sha256"] == origin["request_sha256"] and basis["session_id"] == session
          and received_event["hash"] == origin["response_received_event_hash"] and delivery_event["hash"] == origin["delivery_event_hash"]
          and received_event["kind"] == "investigator.response_received" and delivery_event["kind"] == "investigator.v2.tools_delivered"
          and bound_event["kind"] == "investigator.request_bound" and request_event["seq"] < received_event["seq"] < delivery_event["seq"])
    pending = prior["pending_provider"]
    expected_pending = dict(execution_id=origin["execution_id"], attempt_id=origin["attempt_id"], request_sha256=origin["request_sha256"],
        request_session_version=origin["request_session_version"], route_name=request_state["conversation"]["route_name"], uncertain=False)
    _need(type(pending) is dict and _same({**pending, "uncertain": False}, expected_pending)
          and _same(bound["pending_provider"], expected_pending) and request_state["pending_provider"] is None
          and _same(request_state["conversation"], prior["conversation"]) and _same(request_state["tool_history"], prior["tool_history"]))
    _need(_same({k: bound_event["payload"][k] for k in ("session_id", "execution_id", "attempt_id", "request_sha256", "expected_version")},
          dict(session_id=session, execution_id=origin["execution_id"], attempt_id=origin["attempt_id"], request_sha256=origin["request_sha256"], expected_version=origin["request_session_version"])))
    received = received_event["payload"]
    _need(received["session_id"] == session and received["expected_version"] == version - 1
          and all(received[k] == origin[k] for k in ("execution_id", "attempt_id", "outcome_id")))
    run = _row(connection, "executions", origin["execution_id"]); attempt = _row(connection, "attempts", origin["attempt_id"])
    outcome = _row(connection, "outcomes", origin["outcome_id"])
    _need(run["spec_id"] == origin["spec_id"] and run["resource"] == "investigator" and run["investigator_id"] == session
          and attempt["execution_id"] == run["id"] and outcome["attempt_id"] == attempt["id"]
          and outcome["accepted"] == 1 and outcome["anomaly"] == 0 and run["needs_reconciliation"] == 0
          and run["accepted_result_id"] == outcome["id"] and outcome["status"] == "completed")
    facts = [dict(row) for row in connection.execute("SELECT * FROM outcomes WHERE attempt_id=? LIMIT 129", (attempt["id"],))]
    _need(len(facts) <= 128)
    _provider_running_history(runtime, connection, run=run, attempt=attempt, outcome=outcome,
        facts=facts, origin=origin, received_event=received_event)
    # Legitimate later billing enrichment is the same immutable provider effect;
    # it neither replaces authorship nor supplies a second accepted response.
    for fact in facts:
        if fact["status"] == "running":
            continue
        _need(fact["status"] == "completed" and fact["anomaly"] == 0
              and fact["receipt"] == outcome["receipt"] and fact["artifacts"] == outcome["artifacts"]
              and fact["accepted"] == (1 if fact["id"] == outcome["id"] else 0))
    spec = json.loads(_row(connection, "specifications", origin["spec_id"])["body"])
    route = ROUTES[request_state["conversation"]["route_name"]]
    # The catalog's fixed origin closure is also inherited by the remote
    # investigator release; compare pins without importing that consumer.
    producer_sources = source_fingerprints()
    expected_spec = dict(kind="investigator_provider", session_id=session, session_version=origin["request_session_version"],
        route=route.name, model=route.model, endpoint=route.endpoint, continuation_format=route.continuation_format,
        request_sha256=origin["request_sha256"], release_id=origin["release_id"], release_source_digest=digest(producer_sources))
    _need(_same(spec, expected_spec) and specification_id(spec) == origin["spec_id"])
    request_body = _artifact(runtime, connection, origin["request_sha256"])
    model_grants = _original_basis(runtime, connection, origin, basis, request_state, request_event)
    if model_grants:
        _model_grant_tools(request_body.get("tools"), route.name, scope, model_grants)
    system = request_body.get("system")
    if route == KIMI and request_body.get("messages") and request_body["messages"][0].get("role") == "system": system = request_body["messages"][0].get("content")
    adapter = ProviderAdapter(route)
    prepared = adapter.prepare(_conversation(request_state["conversation"]).ready_messages(), max_output_tokens=request_body.get("max_tokens"), tools=request_body.get("tools"), system=system)
    _need(prepared.sha256 == origin["request_sha256"])
    receipt = json.loads(outcome["receipt"]); refs = json.loads(outcome["artifacts"])
    response_sha = received["response_artifact_sha256"]
    _need(response_sha in refs and receipt["response_artifact_sha256"] == response_sha and receipt["request_sha256"] == prepared.sha256)
    response_value = _artifact(runtime, connection, response_sha, maximum=16 * 1024 * 1024)
    _fields(response_value, {"schema_version", "status", "headers", "body_base64"}); _integer(response_value["schema_version"], 1, 1)
    response = TransportResponse(response_value["status"], response_value["headers"], base64.b64decode(response_value["body_base64"], validate=True))
    reply, proof = adapter.normalize(response), adapter.verify_receipt(prepared, response)
    _need(reply.outcome == "completed" and receipt["response_sha256"] == hashlib.sha256(response.body).hexdigest()
          and receipt["proof_artifact_sha256"] in refs)
    retained_proof = _artifact(runtime, connection, receipt["proof_artifact_sha256"], maximum=16 * 1024 * 1024)
    _need(_same(retained_proof, dict(schema_version=1, provider_proof_json=json.dumps(proof, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=True))))
    usage_fields = {"input_tokens", "output_tokens", "prompt_tokens", "completion_tokens", "total_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "reasoning_tokens", "cached_tokens"}
    usage = proof.get("usage") if type(proof.get("usage")) is dict else {}
    usage = {k: v for k, v in usage.items() if k in usage_fields and type(v) in {int, float} and 0 <= v <= 10**12 and math.isfinite(v)}
    request_id = proof.get("provider_request_id")
    expected_receipt = dict(schema_version=1, kind="investigator_provider_receipt", request_sha256=prepared.sha256,
        response_sha256=hashlib.sha256(response.body).hexdigest(), response_artifact_sha256=response_sha,
        proof_artifact_sha256=digest(retained_proof), route=route.name, requested_model=route.model,
        returned_model=route.model if reply.returned_model == route.model else None,
        provider_request_id_sha256=hashlib.sha256(request_id.encode()).hexdigest() if type(request_id) is str else None,
        outcome=reply.outcome, usage=usage, continuation_format=route.continuation_format, cost_status="unsettled", transport_qualified=False)
    _need(_same(receipt, expected_receipt))
    expected_batch = {**prior, "version": version, "pending_provider": None,
        "conversation": asdict(_conversation(prior["conversation"]).receive(reply, route)), "observed_outcomes": [*prior["observed_outcomes"], outcome["id"]]}
    _need(outcome["id"] not in prior["observed_outcomes"] and _same(batch, expected_batch))
    results, history, selected = {}, [], None
    _need(type(batch["conversation"]["pending"]) is list and len(batch["conversation"]["pending"]) <= 128)
    for call in batch["conversation"]["pending"]:
        identity = dict(session_id=session, batch_version=version, call_id=call["id"])
        ptr, result = _receipt(runtime, connection, identity)
        _need(result["tool_sha256"] == digest(call["name"]) and result["arguments_sha256"] == digest(call["arguments"])
              and result["scope_sha256"] == origin["scope_sha256"] and result["branch_id"] == origin["branch_id"] and call["id"] not in results)
        results[call["id"]] = dict(status=result["status"], content=result, exposed_evidence=result["exposed_evidence"])
        _model_grant_dependency(result, scope, model_grants)
        history.append(dict(interface_version=2, identity=identity, receipt_sha256=ptr["sha256"]))
        if call["id"] == origin["call_id"]:
            _need(selected is None and call["name"] == result["tool"] == "training_propose" and _same(call["arguments"], proposal)
                  and ptr["sha256"] == origin["receipt_sha256"] and result["status"] == "completed" and result["result_kind"] == "training_proposal"
                  and _same(result["data"], dict(proposal=proposal, approval="not reviewed", execution_queued=False, dispatch_authorized=False,
                      limitation="Draft only; director compilation and scientific approval are separate.")))
            invocation = {**identity, "tool_sha256": digest("training_propose"), "arguments_sha256": digest(proposal)}
            invocation_result = dict(receipt_sha256=ptr["sha256"], status="completed", result_kind="training_proposal", dispatch_authorized=False)
            event = _command(connection, "v2-tool:" + digest(identity), "investigator.v2.tool_invoked", invocation, invocation_result)
            _need(received_event["seq"] < event["seq"] < delivery_event["seq"])
            selected = result
    _need(selected is not None and delivery_event["payload"]["session_id"] == session and delivery_event["payload"]["expected_version"] == version
          and _same(delivered, {**batch, "version": version + 1, "conversation": asdict(_conversation(batch["conversation"]).deliver(results)), "tool_history": [*batch["tool_history"], *history]}))


def _original_basis(runtime, connection, origin, basis, request_state, request_event):
    fields = {"schema_version", "kind", "session_id", "request_state_sha256", "request_sha256", "initial_state_sha256",
        "actual_content_artifacts", "delivered_receipts", "notebook_content", "advertised_result_grants", "own_output_delivery",
        "inherited_prior_exposure", "limitation"}
    _need(type(basis) is dict)
    _integer(basis.get("schema_version"), 1, 2)
    _fields(basis, fields | ({"advertised_model_grants"} if basis["schema_version"] == 2 else set()))
    _need(basis["kind"] == "owned_proposal_request_basis_v" + str(basis["schema_version"])
          and len(canonical_json(basis)) <= 2 * 1024 * 1024)
    scope = _meta(connection, "investigator.v2.scope:" + origin["session_id"])
    _need(type(scope) is dict and digest(scope) == origin["scope_sha256"])
    model_grants = _historical_model_grants(runtime, connection, scope, origin["request_session_version"])
    if model_grants:
        _need(basis["schema_version"] == 2 and type(basis["advertised_model_grants"]) is list
              and len(basis["advertised_model_grants"]) <= MAX_MODEL_GRANTS
              and _same(basis["advertised_model_grants"], model_grants))
    else:
        _need(basis["schema_version"] == 1)
    initial, _ = _state(runtime, connection, origin["session_id"], 1)
    _need(digest(initial) == basis["initial_state_sha256"])
    for key in ("actual_content_artifacts", "delivered_receipts", "notebook_content", "advertised_result_grants", "own_output_delivery"):
        _need(type(basis[key]) is list and len(basis[key]) <= 1024)
    seen = set()
    for ref in basis["actual_content_artifacts"]:
        _fields(ref, {"sha256", "size_bytes", "media_type", "visibility"}); _sha(ref["sha256"])
        _need(ref["sha256"] not in seen and ref["visibility"] in {"evidence", "development"}); seen.add(ref["sha256"])
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (ref["sha256"],)).fetchone(); _need(row is not None)
        _need(_same(ref, {key: row[key] for key in ref}) and row["purpose"] in ({"evidence", "load_receipt"} if ref["visibility"] == "evidence" else {"development"}))
        _integer(ref["size_bytes"], 1, 32 * 1024 * 1024)
        blob = runtime.artifacts.read(ref["sha256"])
        _need(len(blob) == ref["size_bytes"] and hashlib.sha256(blob).hexdigest() == ref["sha256"])
    retained_history = []
    for item in basis["delivered_receipts"]:
        _fields(item, {"interface_version", "identity", "receipt_sha256", "delivery_event_hash", "status", "result_kind"})
        _integer(item["interface_version"], 2, 2)
        _need(item["identity"]["session_id"] == origin["session_id"])
        pointer, receipt = _receipt(runtime, connection, item["identity"])
        _need(pointer["sha256"] == item["receipt_sha256"] and receipt["status"] == item["status"] and receipt["result_kind"] == item["result_kind"])
        delivered, event = _state(runtime, connection, origin["session_id"], item["identity"]["batch_version"] + 1)
        history = {key: item[key] for key in ("interface_version", "identity", "receipt_sha256")}
        _need(event["hash"] == item["delivery_event_hash"] and event["kind"] == "investigator.v2.tools_delivered"
              and event["seq"] <= request_event["seq"] and sum(_same(row, history) for row in delivered["tool_history"]) == 1)
        if any(dep.get("kind") == MODEL_DEPENDENCY for dep in receipt["dependencies"]) or (
                receipt["status"] == "completed" and receipt["tool"] in {"model_describe", "training_propose"}):
            before_batch, _ = _state(runtime, connection, origin["session_id"], item["identity"]["batch_version"] - 1)
            pending = before_batch["pending_provider"]
            _need(type(pending) is dict)
            receipt_grants = _historical_model_grants(runtime, connection, scope, pending["request_session_version"])
            _model_grant_dependency(receipt, scope, receipt_grants)
        retained_history.append(history)
    _need(_same(retained_history, request_state["tool_history"]))
    for item in basis["notebook_content"]:
        _fields(item, {"record_id", "origin_branch_id", "body_sha256", "owner", "publication_event_hash", "receipt_sha256", "relationship"})
        row = _row(connection, "records", item["record_id"]); body = json.loads(row["body"])
        event = _event(connection, item["publication_event_hash"])
        _need(row["branch_id"] == item["origin_branch_id"] and digest(body) == item["body_sha256"]
              and _same(_meta(connection, "investigator.v2.record:" + item["record_id"]), item["owner"])
              and event["kind"] == "record.published" and event["seq"] <= request_event["seq"] and _same(event["payload"]["record"], body)
              and item["receipt_sha256"] in {entry["receipt_sha256"] for entry in retained_history}
              and item["relationship"] in {"own_authored_content", "delivered_notebook_read"})
    for item in basis["advertised_result_grants"]:
        _fields(item, {"grant_id", "grant_sha256", "identity"})
        grant = _meta(connection, "investigator.remote.result_grant.v1:" + item["grant_id"])
        _need(type(grant) is dict and digest(grant) == item["grant_sha256"] and _same(grant["identity"], item["identity"])
              and grant["session_id"] == origin["session_id"] and grant["granted_after_version"] < origin["request_session_version"])
    inherited = basis["inherited_prior_exposure"]
    fork = _meta(connection, "investigator.remote.fork.v1:" + origin["session_id"])
    if inherited is None:
        _need(fork is None)
    else:
        _fields(inherited, {"fork_id", "fork_sha256", "exposed_evidence", "output_exposure", "record_origins", "result_grants"})
        _need(type(fork) is dict and inherited["fork_id"] == fork["fork_id"] and inherited["fork_sha256"] == digest(fork)
              and _same(inherited["exposed_evidence"], fork["inherited_exposed_evidence"])
              and _same(inherited["output_exposure"], fork["inherited_output_exposure"])
              and _same(inherited["record_origins"], fork["record_grants"]) and _same(inherited["result_grants"], fork["result_grants"]))
    return model_grants


def require_compilation(runtime, connection, compilation_identifier):
    _need(type(compilation_identifier) is str and re.fullmatch("rint_[0-9a-f]{64}", compilation_identifier) is not None)
    pointer = _meta(connection, COMPILATION + compilation_identifier)
    _fields(pointer, {"schema_version", "envelope_sha256", "status_sha256", "compile_command_id"}); _integer(pointer["schema_version"], 1, 1)
    envelope = validate_envelope(_artifact(runtime, connection, pointer["envelope_sha256"]))
    _need(envelope["compilation_id"] == compilation_identifier)
    policy = validate_policy(_meta(connection, POLICY + envelope["command"]["policy_id"]))
    _need(digest(policy) == envelope["policy_sha256"] and _same(policy["source_sha256"], source_fingerprints()))
    installs = connection.execute("SELECT hash FROM events WHERE kind='remote.intervention.policy_installed' "
        "AND json_extract(payload,'$.policy.policy_id')=? LIMIT 2", (policy["policy_id"],)).fetchall()
    _need(len(installs) == 1)
    installed = _event(connection, installs[0][0])
    installation_payload = dict(policy=policy)
    installation_result = dict(policy_id=policy["policy_id"], policy_sha256=digest(policy), dispatch_authorized=False)
    installation_request = digest(dict(kind="remote.intervention.policy_installed", payload=installation_payload))
    commands = connection.execute("SELECT id FROM commands WHERE request_hash=? AND json_extract(response,'$.head')=? LIMIT 2",
        (installation_request, installed["hash"])).fetchall()
    _need(len(commands) == 1)
    _command(connection, commands[0][0], "remote.intervention.policy_installed", installation_payload, installation_result)
    evaluation = policy["evaluation"]
    _need(_same(json.loads(_row(connection, "specifications", evaluation["specification_id"])["body"]), evaluation["specification"]))
    context, owned = envelope["context"], envelope["owned"]
    _need(policy["branch_id"] == context["branch_id"] == owned["origin"]["branch_id"]
          and owned["proposal"]["parent_model_id"] in policy["parent_model_ids"] and context["mode"] in policy["modes"] and context["arm"] in policy["arms"])
    for key in ("training", "evaluation", "hypothesis_id", "resources", "worker_release", "producer_policy"):
        _need(_same(context[key], policy[key]))
    _need(_same(context["evidence"], policy["evidence_ids"]))
    basis = owned["delivered_basis"]
    _need(set(policy["evidence_ids"]) <= {item["sha256"] for item in basis["actual_content_artifacts"]}
          and policy["hypothesis_id"] in {item["record_id"] for item in basis["notebook_content"]})
    status = _artifact(runtime, connection, pointer["status_sha256"], purpose="evidence", maximum=65536)
    _need(_same(status, compilation_status(envelope)))
    compiled_event = _command(connection, pointer["compile_command_id"], "remote.intervention.compiled", envelope["command"], {**status, "status_sha256": pointer["status_sha256"]})
    _need(installed["seq"] < compiled_event["seq"])
    _original_origin(runtime, connection, owned)
    return dict(envelope=envelope, pointer=pointer, policy=policy, status=status)


def require_prepared_origin(runtime, connection, *, intent):
    request = validate_request(intent["request"], release=intent["release"])
    execution_id = request["binding"]["execution_id"]
    compilation_identifier = _meta(connection, EXECUTION + execution_id)
    retained = require_compilation(runtime, connection, compilation_identifier)
    envelope, pointer = retained["envelope"], _meta(connection, PREPARED + compilation_identifier)
    _fields(pointer, POINTER_FIELDS); _integer(pointer["schema_version"], 1, 1)
    compiled, origin = envelope["compiled"], envelope["owned"]["origin"]
    _need(compiled["status"] == "compiled")
    expected = dict(schema_version=1, compilation_id=compilation_identifier, envelope_sha256=retained["pointer"]["envelope_sha256"],
        policy_sha256=envelope["policy_sha256"], branch_id=origin["branch_id"], session_id=origin["session_id"], origin_sha256=digest(origin),
        delivered_basis_sha256=origin["delivered_basis_sha256"], scientific_spec_id=compiled["scientific_spec_id"],
        scientific_spec_sha256=digest(compiled["scientific_spec"]), semantic_work_sha256=compiled["semantic_work_sha256"],
        worker_spec_sha256=compiled["worker_spec_sha256"], execution_id=execution_id, attempt_id=request["binding"]["attempt_id"],
        reservation_nano_usd=compiled["worker_spec"]["resources"]["max_cost_nano_usd"], prepare_command_id=pointer["prepare_command_id"])
    _need(_same(pointer, expected) and _same(_meta(connection, WORK + pointer["semantic_work_sha256"]), pointer)
          and _meta(connection, SPEC + pointer["scientific_spec_id"]) == compilation_identifier
          and _same(intent["original_spec"], compiled["scientific_spec"]) and _same(intent["scientific_context"], compiled["scientific_context"]))
    _need(_same(request["spec"], compiled["worker_spec"]) and request["worker_spec_sha256"] == pointer["worker_spec_sha256"]
          and request["binding"]["spec_id"] == pointer["scientific_spec_id"])
    command = connection.execute("SELECT response FROM commands WHERE id=?", (pointer["prepare_command_id"],)).fetchone(); _need(command is not None)
    event = _event(connection, json.loads(command[0])["head"])
    payload = {k: v for k, v in event["payload"].items() if k != "result"}; _fields(payload, {"compilation_id", "expected_version"})
    _integer(payload["expected_version"], envelope["command"]["expected_version"], 100000)
    _need(payload["compilation_id"] == compilation_identifier)
    result = {**pointer, "status": "queued", "deduplicated": False, "dispatch_authorized": False, "execution_queued": True}
    _command(connection, pointer["prepare_command_id"], "remote.intervention.prepared", payload, result)
    run = _row(connection, "executions", execution_id); attempt = _row(connection, "attempts", pointer["attempt_id"])
    spec = json.loads(_row(connection, "specifications", pointer["scientific_spec_id"])["body"])
    _need(run["spec_id"] == pointer["scientific_spec_id"] == specification_id(spec) and _same(spec, compiled["scientific_spec"])
          and run["resource"] == "cpu" and run["replication_of"] is None and run["investigator_id"] == origin["session_id"]
          and run["original_reservation_nano_usd"] == pointer["reservation_nano_usd"] and attempt["execution_id"] == execution_id
          and attempt["ordinal"] == 1 and attempt["reservation_nano_usd"] == pointer["reservation_nano_usd"])
    return validate_owned_association(dict(schema_version=1, kind="committed_owned_proposal_v1", compilation_id=compilation_identifier,
        envelope_sha256=pointer["envelope_sha256"], policy_sha256=envelope["policy_sha256"], proposal_origin=origin,
        delivered_basis_sha256=origin["delivered_basis_sha256"], semantic_work_sha256=pointer["semantic_work_sha256"],
        worker_spec_sha256=pointer["worker_spec_sha256"], execution_id=execution_id, attempt_id=pointer["attempt_id"],
        preparation_command_id=pointer["prepare_command_id"], preparation_event_hash=event["hash"]), source=spec)
