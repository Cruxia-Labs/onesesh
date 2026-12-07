"""Immutable model-access proofs only; no catalog, investigator or execution calls."""
from __future__ import annotations

import json
import re
from copy import deepcopy

from .contracts import canonical_json, digest, require, require_digest

MODEL_GRANT = "investigator.remote.model_grant.v1:"
MODEL_OWNER = "investigator.remote.model_owner.v1:"
MODEL_COMMAND = "investigator.remote.model_command.v1:"
MODEL_EVENT = "investigator.remote.model_granted"
MODEL_DEPENDENCY = "remote_model_access_grant_v1"
MAX_MODEL_GRANTS = 128
AUTHORSHIP = "coordinator_supplied_model_access_not_scientific_evidence"
IDENTITY_FIELDS = {"publication_id", "publication_sha256", "model_id", "model_sha256", "parent_model_id",
    "load_receipt_sha256", "binding_sha256", "owned_proposal_sha256", "scientific_spec_sha256",
    "catalog_release_sha256", "checkpoint_name", "acceptance_id", "execution_id", "attempt_id", "outcome_id"}


def _same(left, right):
    return canonical_json(left) == canonical_json(right)


def _id(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value), "Invalid model-access identifier")


def _meta(connection, key):
    row = connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return None if row is None else json.loads(row[0])


def validate_model_grant(value):
    require(type(value) is dict and set(value) == {"schema_version", "grant_id", "session_id", "branch_id",
        "scope_sha256", "release_id", "release_source_sha256", "granted_after_version", "grant_command_id",
        "identity", "permissions", "authorship"}, "Exact model-access grant required")
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
        and type(value["granted_after_version"]) is int and 0 < value["granted_after_version"] < 100000
        and value["permissions"] == ["model_describe", "training_propose"] and value["authorship"] == AUTHORSHIP,
        "Invalid model-access grant contract")
    for key in ("session_id", "branch_id", "release_id", "grant_command_id"):
        _id(value[key])
    for key in ("scope_sha256", "release_source_sha256"):
        require_digest(value[key])
    identity = value["identity"]
    require(type(identity) is dict and set(identity) == IDENTITY_FIELDS, "Exact learned-model identity required")
    for key, item in identity.items():
        (require_digest if key.endswith("sha256") else _id)(item)
    require(re.fullmatch(r"checkpoint_(0|[1-9][0-9]{0,3})", identity["checkpoint_name"]), "Exact checkpoint boundary required")
    require(value["grant_id"] == "img_" + digest({k: v for k, v in value.items() if k != "grant_id"}),
        "Model-access grant digest changed")
    return json.loads(canonical_json(value))


def model_grant_ids(connection, session_id):
    """Bounded reverse-complete inventory; deleted owner pointers cannot hide grants."""
    _id(session_id)
    prefix = MODEL_OWNER + session_id + ":"
    owners = connection.execute("SELECT key,value FROM meta WHERE substr(key,1,?)=? ORDER BY key LIMIT 129",
        (len(prefix), prefix)).fetchall()
    grants = connection.execute("SELECT key,value FROM meta WHERE substr(key,1,?)=? "
        "AND json_extract(value,'$.session_id')=? ORDER BY key LIMIT 129", (len(MODEL_GRANT), MODEL_GRANT, session_id)).fetchall()
    events = connection.execute("SELECT payload FROM events WHERE kind=? AND json_extract(payload,'$.session_id')=? "
        "ORDER BY seq LIMIT 129", (MODEL_EVENT, session_id)).fetchall()
    require(max(len(owners), len(grants), len(events)) <= MAX_MODEL_GRANTS, "Model-access inventory exceeds bound")
    ids = []
    for row in owners:
        grant_id = json.loads(row["value"])
        require(type(grant_id) is str and row["key"] == prefix + grant_id, "Model owner index changed")
        ids.append(grant_id)
    actual = []
    for row in grants:
        grant = validate_model_grant(json.loads(row["value"]))
        require(row["key"] == MODEL_GRANT + grant["grant_id"], "Model grant index changed")
        actual.append(grant["grant_id"])
    recorded = [json.loads(row[0])["grant_id"] for row in events]
    require(len(set(ids)) == len(ids) and sorted(ids) == sorted(actual) == sorted(recorded),
        "Model-access grant, owner and event inventories differ")
    return sorted(ids)


def _event(connection, event_hash):
    require_digest(event_hash)
    row = connection.execute("SELECT * FROM events WHERE hash=?", (event_hash,)).fetchone()
    require(row is not None, "Model grant event is missing")
    event = {k: row[k] for k in ("seq", "id", "kind", "previous_hash", "created_at")}
    event["payload"] = json.loads(row["payload"])
    require(digest(event) == row["hash"], "Model grant event bytes changed")
    return {**event, "hash": row["hash"]}


def _artifact(runtime, connection, sha, *, visibility, purpose):
    require_digest(sha)
    row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
    require(row is not None and row["visibility"] == visibility and row["purpose"] == purpose
        and row["media_type"] == "application/json" and type(row["size_bytes"]) is int
        and 0 < row["size_bytes"] <= 32 * 1024 * 1024, "Exact bounded metadata artifact required")
    raw = runtime.artifacts.read(sha)
    require(len(raw) == row["size_bytes"], "Model grant artifact length changed")
    value = json.loads(raw)
    require(canonical_json(value) == raw and digest(value) == sha, "Model grant artifact changed")
    return value


def _state(runtime, connection, session_id, version):
    candidates = connection.execute("SELECT hash FROM events WHERE json_extract(payload,'$.result.session_id')=? "
        "AND json_extract(payload,'$.result.version')=? LIMIT 2", (session_id, version)).fetchall()
    require(len(candidates) == 1, "Model grant state has no unique event")
    event = _event(connection, candidates[0][0])
    head = event["payload"]["result"]
    state = _artifact(runtime, connection, head["artifact_sha256"], visibility="private_continuation", purpose="private_continuation")
    require(state["session_id"] == session_id and type(state["version"]) is int and state["version"] == version
        and state["release_id"] == head["release_id"] and state["branch_id"] == head["branch_id"]
        and state["parent_session_id"] == head["parent_session_id"], "Model grant state identity changed")
    return state, event


def require_model_grant(runtime, connection, grant_id, *, scope, version, source_sha256):
    """Historical grant proof. Callers must separately check current catalog facts."""
    grant = validate_model_grant(_meta(connection, MODEL_GRANT + grant_id))
    require(type(version) is int and grant["granted_after_version"] < version <= 100000
        and grant["session_id"] == scope["session_id"] and grant["branch_id"] == scope["branch_id"]
        and grant["scope_sha256"] == digest(scope) and grant["release_id"] == scope["release_id"]
        and grant["release_source_sha256"] == digest(source_sha256)
        and _meta(connection, MODEL_OWNER + scope["session_id"] + ":" + grant_id) == grant_id
        and _meta(connection, MODEL_COMMAND + grant["grant_command_id"]) == grant_id,
        "Model grant owner, original request boundary or source changed")
    payload = dict(session_id=grant["session_id"], publication_id=grant["identity"]["publication_id"],
        expected_version=grant["granted_after_version"], grant_id=grant_id)
    command = connection.execute("SELECT * FROM commands WHERE id=?", (grant["grant_command_id"],)).fetchone()
    require(command is not None and command["request_hash"] == digest(dict(kind=MODEL_EVENT, payload=payload)),
        "Model grant command changed")
    response = json.loads(command["response"])
    event = _event(connection, response["head"])
    require(event["kind"] == MODEL_EVENT and _same(event["payload"], {**payload, "result": {k: v for k, v in response.items() if k != "head"}}),
        "Model grant event differs from committed command")
    before, earlier = _state(runtime, connection, grant["session_id"], grant["granted_after_version"])
    after, later = _state(runtime, connection, grant["session_id"], grant["granted_after_version"] + 1)
    require(earlier["seq"] < later["seq"] and later["hash"] == event["hash"]
        and _same(after, {**before, "version": before["version"] + 1})
        and before["pending_provider"] is None and before["conversation"]["outcome"] == "ready"
        and not before["conversation"]["pending"], "Model grant changed content or was not committed at a ready boundary")
    identity = grant["identity"]
    publication = _meta(connection, "remote.catalog.publication.v1:" + identity["publication_id"])
    require(type(publication) is dict and digest(publication) == identity["publication_sha256"]
        and publication["model_id"] == identity["model_id"]
        and publication["catalog_release_sha256"] == identity["catalog_release_sha256"]
        and publication["arguments"] == dict(acceptance_id=identity["acceptance_id"], parent_model_id=identity["parent_model_id"],
            checkpoint_name=identity["checkpoint_name"], release_id=publication["arguments"]["release_id"]),
        "Model grant original publication changed")
    row = connection.execute("SELECT body FROM models WHERE id=?", (identity["model_id"],)).fetchone()
    require(row is not None, "Granted model is missing")
    body = json.loads(row[0]); model = dict(id=identity["model_id"], **body)
    require(digest(model) == identity["model_sha256"] and model["parents"] == [identity["parent_model_id"]]
        and model["verified_load_receipt"]["sha256"] == identity["load_receipt_sha256"]
        and "binding:" + identity["binding_sha256"] in model["provenance"], "Granted model metadata changed")
    load = _artifact(runtime, connection, identity["load_receipt_sha256"], visibility="evidence", purpose="load_receipt")
    science = load["scientific_association"]
    require(science["association"] == "committed_owned_investigator_proposal"
        and science["scientific_spec_sha256"] == identity["scientific_spec_sha256"]
        and digest(science["owned_proposal"]) == identity["owned_proposal_sha256"]
        and science["owned_proposal"]["proposal_origin"]["session_id"] == scope["session_id"]
        and science["owned_proposal"]["proposal_origin"]["branch_id"] == scope["branch_id"]
        and all(science["owned_proposal"][key] == identity[key] for key in ("execution_id", "attempt_id"))
        and load["outcome_id"] == identity["outcome_id"] and load["acceptance_id"] == identity["acceptance_id"],
        "Granted model was not produced by this investigator's owned intervention")
    accepted = _meta(connection, "remote.acceptance.effect.v1:" + identity["acceptance_id"])
    require(type(accepted) is dict and accepted["acceptance_id"] == identity["acceptance_id"]
        and identity["acceptance_id"] == "racc_" + digest(accepted["receipt"])
        and accepted["outcome_id"] == identity["outcome_id"]
        and digest(accepted["receipt"]) == load["accepted_effect_sha256"], "Granted model acceptance identity changed")
    effect = connection.execute("SELECT attempt_id,receipt FROM outcomes WHERE id=?", (identity["outcome_id"],)).fetchone()
    attempt = connection.execute("SELECT execution_id FROM attempts WHERE id=?", (identity["attempt_id"],)).fetchone()
    execution = connection.execute("SELECT spec_id FROM executions WHERE id=?", (identity["execution_id"],)).fetchone()
    spec = None if execution is None else connection.execute("SELECT body FROM specifications WHERE id=?", (execution[0],)).fetchone()
    require(effect is not None and effect["attempt_id"] == identity["attempt_id"]
        and _same(json.loads(effect["receipt"]), accepted["receipt"])
        and attempt is not None and attempt["execution_id"] == identity["execution_id"]
        and spec is not None and digest(json.loads(spec["body"])) == identity["scientific_spec_sha256"],
        "Granted model acceptance, training attempt and scientific execution differ")
    return grant


def model_tool_schema(name, model_ids):
    require(name in {"model_describe", "training_propose"}, "Unknown model-access tool")
    require(type(model_ids) is list and model_ids == sorted(set(model_ids)) and len(model_ids) <= 256,
        "Bounded sorted model-access inventory required")
    for model_id in model_ids:
        _id(model_id)
    selection = {"type": "string", "enum": model_ids}
    properties = {"model_id": selection} if name == "model_describe" else {
        "parent_model_id": selection, "hypothesis": {"type": "string"}, "training": {
            "type": "object", "properties": {"updates": {"type": "integer", "minimum": 1, "maximum": 1000000},
            "learning_rate": {"type": "number", "exclusiveMinimum": 0, "maximum": 1},
            "trainable_scope": {"type": "array", "items": {"type": "string"}, "maxItems": 32}},
            "required": ["updates", "learning_rate", "trainable_scope"], "additionalProperties": False}}
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def apply_model_tool_definitions(ordinary_tools, route, model_ids):
    result = deepcopy(ordinary_tools)
    for entry in result:
        value = entry if route == "anthropic_direct" else entry["function"]
        if value["name"] in {"model_describe", "training_propose"}:
            value["input_schema" if route == "anthropic_direct" else "parameters"] = model_tool_schema(value["name"], model_ids)
    return result
