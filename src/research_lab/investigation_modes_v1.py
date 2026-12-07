"""Trusted owner mode commands and opt-in dispatch gate; never provider authority.

This additive runtime must be installed explicitly at all new claim entrypoints.
The original Runtime remains a trusted bypass, not a sandbox boundary.
"""
from __future__ import annotations

import hashlib
import json

from .contracts import Conflict, ContractError, canonical_json
from .runtime import LIMITS, Runtime, _money

PREFIX = "investigation_modes_v1:"


def _put(connection, key, value):
    connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       (PREFIX + key, canonical_json(value).decode()))


def _get(connection, key):
    row = connection.execute("SELECT value FROM meta WHERE key=?", (PREFIX + key,)).fetchone()
    return json.loads(row[0]) if row else None


def _state(connection, branch_id):
    Runtime._row(connection, "branches", branch_id)
    return _get(connection, "branch:" + branch_id) or {
        "schema_version": 1, "branch_id": branch_id, "version": 0,
        "mode": "Exploration", "plan_digest": None}


def _version(state, expected):
    if type(expected) is not int or expected != state["version"]:
        raise Conflict("Investigation version is stale")


def _plan(value):
    if type(value) is dict and value.get("schema_version") == 2:
        from .investigator_plan_admission_v1 import normalize_plan
        return normalize_plan(value, LIMITS)
    if not isinstance(value, dict) or set(value) != {"objective", "allowed_spec_ids", "resources", "max_reservation_nano_usd"}:
        raise ContractError("Plan requires objective, exact allowed_spec_ids, resources and reservation bound")
    if not isinstance(value["objective"], str) or not value["objective"].strip():
        raise ContractError("Plan objective is required")
    ids = value["allowed_spec_ids"]
    if not isinstance(ids, list) or not ids or len(ids) > 256 or any(not isinstance(x, str) or not x for x in ids) or len(set(ids)) != len(ids):
        raise ContractError("Plan requires distinct exact specification identities")
    resources = value["resources"]
    if not isinstance(resources, list) or not resources or any(not isinstance(x, str) or x not in LIMITS for x in resources) or len(set(resources)) != len(resources):
        raise ContractError("Invalid plan resources")
    _money(value["max_reservation_nano_usd"])
    blob = canonical_json(value)
    if len(blob) > 65536:
        raise ContractError("Plan exceeds 64 KiB")
    return json.loads(blob), hashlib.sha256(blob).hexdigest()


class ModeStore:
    """Owner-authenticated command surface; do not expose to investigator tools."""

    def __init__(self, runtime: Runtime):
        self.runtime = runtime

    def read(self, branch_id):
        with self.runtime._read() as connection:
            return {**_state(connection, branch_id), "head": self.runtime._head(connection), "read_only": True}

    def accept_plan(self, branch_id, plan, *, expected_version, expected_head=None, command_id=None):
        plan, digest = _plan(plan)
        def action(connection):
            state = _state(connection, branch_id)
            _version(state, expected_version)
            # Replacing a plan deliberately returns to Planning, never auto-executes.
            state.update(version=state["version"] + 1, mode="Planning", plan_digest=digest)
            _put(connection, "plan:" + digest, plan)
            _put(connection, "branch:" + branch_id, state)
            return state
        return self.runtime._mutate("investigation.plan_accepted.v1", {
            "branch_id": branch_id, "plan_digest": digest, "expected_version": expected_version}, action,
            expected_head=expected_head, command_id=command_id)

    def set_mode(self, branch_id, mode, *, expected_version, expected_head=None, command_id=None):
        if mode not in ("Exploration", "Planning", "Execution"):
            raise ContractError("Unknown investigation mode")
        def action(connection):
            state = _state(connection, branch_id)
            _version(state, expected_version)
            if mode == "Execution" and not state["plan_digest"]:
                raise Conflict("Execution requires an owner-accepted plan")
            state.update(version=state["version"] + 1, mode=mode)
            _put(connection, "branch:" + branch_id, state)
            return state
        return self.runtime._mutate("investigation.mode_changed.v1", {
            "branch_id": branch_id, "mode": mode, "expected_version": expected_version}, action,
            expected_head=expected_head, command_id=command_id)

    def bind_execution(self, branch_id, execution_id, *, expected_version, expected_head=None, command_id=None):
        def action(connection):
            state = _state(connection, branch_id)
            _version(state, expected_version)
            if not state["plan_digest"]:
                raise Conflict("Binding requires an accepted plan")
            if _get(connection, "binding:" + execution_id):
                raise Conflict("Execution binding is immutable")
            if not _get(connection, "new:" + execution_id):
                raise Conflict("Historical or unqualified execution cannot be adopted")
            run = Runtime._row(connection, "executions", execution_id)
            attempts = connection.execute("SELECT ordinal,status FROM attempts WHERE execution_id=?", (execution_id,)).fetchall()
            if run["status"] != "queued" or len(attempts) != 1 or attempts[0]["ordinal"] != 1 or attempts[0]["status"] != "queued":
                raise Conflict("Only never-claimed executions can be bound")
            binding = {"branch_id": branch_id, "plan_digest": state["plan_digest"], "execution_id": execution_id}
            _check_scope(connection, run, binding)
            _put(connection, "binding:" + execution_id, binding)
            return binding
        return self.runtime._mutate("investigation.execution_bound.v1", {
            "branch_id": branch_id, "execution_id": execution_id, "expected_version": expected_version}, action,
            expected_head=expected_head, command_id=command_id)


def _check_scope(connection, run, binding):
    plan = _get(connection, "plan:" + binding["plan_digest"])
    if plan is None or _plan(plan)[1] != binding["plan_digest"]:
        raise Conflict("Accepted plan content is missing or corrupt")
    # The accepted bound is cumulative for this execution, not a reusable
    # per-attempt allowance. Recovery may retain/create obligations independently;
    # a claim must account for those obligations plus already settled spend.
    ledger = Runtime._ledger(connection)[run["id"]]
    exposure = (run["settled_spend_nano_usd"] or 0) + ledger["effective_hold"]
    if (run["resource"] not in plan["resources"]
            or max(run["original_reservation_nano_usd"], exposure) > plan["max_reservation_nano_usd"]):
        raise Conflict("Execution is outside accepted plan scope")
    if plan.get("schema_version") == 2 and run["resource"] == "investigator":
        from .investigator_plan_admission_v1 import require_bound
        require_bound(connection, run, binding)
    elif run["spec_id"] not in plan["allowed_spec_ids"]:
        raise Conflict("Execution is outside accepted plan scope")
    spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
    if "branch_id" in spec and spec["branch_id"] != binding["branch_id"]:
        raise Conflict("Specification branch disagrees with execution binding")


class GatedRuntime(Runtime):
    """Adds an atomic mode gate while retaining base budget/pause/replay checks."""

    def _mutate(self, kind, payload, action, *, expected_head=None, command_id=None):
        def guarded(connection):
            if kind == "attempt.claimed":
                binding = _get(connection, "binding:" + payload["execution_id"])
                if binding is None:
                    raise Conflict("Execution has no investigation plan binding")
                state = _state(connection, binding["branch_id"])
                if state["mode"] != "Execution" or state["plan_digest"] != binding["plan_digest"]:
                    raise Conflict("Investigation mode or accepted plan does not permit a new claim")
                _check_scope(connection, Runtime._row(connection, "executions", payload["execution_id"]), binding)
            result = action(connection)
            if kind == "execution.submitted" and not result["deduplicated"]:
                _put(connection, "new:" + result["execution_id"], True)
            return result
        return super()._mutate(kind, payload, guarded, expected_head=expected_head, command_id=command_id)
