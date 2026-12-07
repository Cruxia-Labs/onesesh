"""Request-bound visible provenance; not a prompt viewer or selection authority.

Version2 keeps the original nine/ten-field authority binding untouched.
Capture is retained by the original preparation transaction. Reads never repair,
prepare, collect, send or settle. Unmapped/private protocol material stays opaque.
"""
import hashlib
import json
import re
from pathlib import Path

from .source_phase import source_map

from .contracts import Conflict, canonical_json, digest, require, require_digest
from .providers import KIMI

SCHEMA = "request-context/1"
PREFIX = "provider.request_context.v2:"
RETENTION_SCHEMA = "request-context-retention/2"
SIDECAR_SCHEMA = "provider-request-context-sidecar/2"
LEGACY_PROVIDER_SHA256 = "8cc5df9f44a27aab8b4739d9d0a139a3a06445d6707cc5e26e845b7adbdee36f"
SAVED_FIELDS = frozenset({"schema_version", "preparation_payload", "session_id", "request_session_version",
    "policy_id", "policy_sha256", "request_sha256", "execution_id", "attempt_id"})
MAX_ITEMS = 4096
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_SAFE_INTEGER = 2**53 - 1
CAPABILITY = dict(schema=SCHEMA, query="/api/request-context/{execution_id}",
                  selection_supported=False, source_body_accessor=False)
COVERAGE = dict(candidate_universe="immutable_scope_and_owned_result_grants",
    visible_occurrences="typed_human_inputs_initial_evidence_and_tool_results",
    private_protocol="not_exposed", complete_prompt_visible=False)


def _identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", value), "Exact context identity required")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _occurrence(index, path, value):
    size = len(canonical_json(value))
    require(type(index) is int and 0 <= index <= MAX_MANIFEST_BYTES and size <= MAX_MANIFEST_BYTES,
            "Bounded exact request occurrence required")
    return dict(message_index=index, content_path=path, json_value_bytes=size)


def capture(store, c, state, prepared):
    """Build metadata from genuine typed records and exact bytes, without writes.

Legacy/non-human preparations stay unmapped. No later read fabricates their
preparation-time owner, candidate inventory, or omission decisions.
"""
    from .investigator_remote_tools import InvestigatorRemoteTools, GRANT
    from .human_initial_input_v1 import HumanInitialInput, OWNER, OCCURRENCE, INTENT
    from .human_followups_v1 import HumanFollowups, OCCURRENCE as FOLLOWUP
    from .human_inbox_v2 import HumanInboxV2
    if type(store) is not InvestigatorRemoteTools:
        return None
    runtime = store.runtime
    item_id = runtime._meta(c, OWNER + state["session_id"])
    if item_id is None:
        return None
    initial = HumanInitialInput(store)
    occurrence = runtime._meta(c, OCCURRENCE + item_id)
    intent = runtime._meta(c, INTENT + item_id)
    require(type(occurrence) is dict and type(intent) is dict, "Complete original initial occurrence required")
    initial._release(c, occurrence["release_id"], occurrence["release_sha256"])
    item, text = initial._source(c, item_id)
    first, event = store._proposal_state(c, state["session_id"], 1)
    scope = store._scope(c, state)
    turn = first["conversation"]["turns"][0]
    require(occurrence["destination_id"] == state["session_id"] and occurrence["source"] == item["source"]
        and occurrence["intent_sha256"] == digest(intent) and occurrence["initial_event_hash"] == event["hash"]
        and occurrence["turn_index"] == 0 and occurrence["turn_sha256"] == digest(turn)
        and state["conversation"]["turns"][0] == turn and event["kind"] == "investigator.v2.started"
        and first["parent_session_id"] is None, "Original initial source differs")
    envelope = json.loads(turn["content"])
    require(set(envelope) == {"question", "evidence", "tool_interface", "capabilities", "branch_id", "limitations"}
        and envelope["question"] == text and envelope["capabilities"] == intent["capabilities"]
        and envelope["branch_id"] == state["branch_id"] == item["source"]["branch_id"]
        and envelope["evidence"] == store._visible(c, scope, intent["evidence"]), "Exact initial visible material required")
    body = json.loads(prepared.body)
    offset = int(prepared.route == KIMI and bool(body["messages"]) and body["messages"][0].get("role") == "system")
    turns = state["conversation"]["turns"]
    require(body["messages"][offset:] == turns, "Manifest must describe exact retained request messages")
    store._provider_history(c, state)
    items = []

    def add(kind, source, sha, size, occurrences):
        require(len(items) < MAX_ITEMS, "Bounded context source required")
        require_digest(sha)
        require(type(size) is int and 0 <= size <= MAX_SAFE_INTEGER, "Exact source byte measurement required")
        identity = dict(kind=kind, source_ref=source)
        result = dict(id="context_" + digest(identity), **identity,
            label={"human_message": "Owner message", "evidence": "Permitted evidence", "tool_result": "Owned tool result"}[kind],
            source_sha256=sha, source_bytes=size, available=True, selected=bool(occurrences),
            omission_reason=None if occurrences else "not_in_request", occurrences=occurrences, selectable=False)
        require(all(x["id"] != result["id"] for x in items), "Duplicate context source identity")
        items.append(result)

    def human(source, value, index, path):
        require(source["session_id"] == item["source"]["session_id"], "Foreign owner context refused")
        raw = value.encode("utf-8")
        add("human_message", {k: source[k] for k in ("session_id", "message_id", "branch_id", "ordinal")},
            _sha(raw), len(raw), [_occurrence(index + offset, path, value)])

    human(item["source"], text, 0, ["content_json", "question"])
    for index, candidate in enumerate(turns):
        if candidate.get("role") != "user" or type(candidate.get("content")) is not str:
            continue
        try:
            content = json.loads(candidate["content"])
        except ValueError:
            continue
        if type(content) is not dict or content.get("kind") != "owner_followup_v1":
            continue
        _identifier(content.get("item_id"))
        followup = runtime._meta(c, FOLLOWUP + content["item_id"])
        require(type(followup) is dict and followup["destination_id"] == state["session_id"]
            and followup["inserted_version"] <= state["version"] and followup["turn_index"] == index,
            "Original followup occurrence required")
        HumanFollowups(store)._release(c, followup["release_id"], followup["release_sha256"])
        checked, exact = HumanInboxV2(store)._occurrence(c, followup["item_id"],
            dict(followup_release_id=followup["release_id"], followup_release_sha256=followup["release_sha256"]))
        require(checked == followup and exact == candidate, "Followup request occurrence changed")
        human(followup["source"], content["text"], index, ["content_json", "text"])

    candidates = set(scope["evidence_ids"])
    for grant_id in store._grants(c, state["session_id"]):
        value = runtime._meta(c, GRANT + grant_id)
        require(type(value) is dict and type(value.get("granted_after_version")) is int, "Typed grant required")
        if value["granted_after_version"] < state["version"]:
            _, view = store._grant(c, state, scope, grant_id)
            candidates.add(view["identity"]["result_sha256"])
    evidence_occurrences = {sha: [] for sha in candidates}
    for index, value in enumerate(envelope["evidence"]):
        require(value["sha256"] in candidates, "Initial evidence exceeds grants")
        evidence_occurrences[value["sha256"]].append(_occurrence(offset, ["content_json", "evidence", index], value))
    for history in state["tool_history"]:
        pointer, result = store._receipt(c, history["identity"])
        require(history["interface_version"] == 2 and pointer["sha256"] == history["receipt_sha256"], "Original typed receipt required")
        store._check_receipt(c, state, scope, result)
        wrapper = dict(status=result["status"], content=result, exposed_evidence=result["exposed_evidence"])
        raw = canonical_json(wrapper)
        found = []
        call_id = history["identity"]["call_id"]
        for index, candidate in enumerate(turns):
            if candidate.get("role") == "tool" and candidate.get("tool_call_id") == call_id and candidate.get("content") == raw.decode():
                found.append(_occurrence(index + offset, ["content_json"], wrapper))
            if candidate.get("role") == "user" and type(candidate.get("content")) is list:
                for block_index, block in enumerate(candidate["content"]):
                    if block.get("type") == "tool_result" and block.get("tool_use_id") == call_id and block.get("content") == raw.decode():
                        found.append(_occurrence(index + offset, ["content", block_index, "content_json"], wrapper))
        require(len(found) == 1, "One exact complete typed delivery occurrence required")
        add("tool_result", dict(session_id=state["session_id"], batch_version=history["identity"]["batch_version"],
            call_ref_sha256=digest(history["identity"])), _sha(raw), len(raw), found)
        # Mere exposure is not full evidence delivery (e.g. output pages). Only
        # this original full evidence result maps evidence bytes independently.
        if result["result_kind"] == "evidence_observation":
            for index, value in enumerate(result["data"]["artifacts"]):
                require(value["sha256"] in candidates and value == store._visible(c, scope, [value["sha256"]])[0],
                    "Exact evidence lookup bytes and grant required")
                base = found[0]
                evidence_occurrences[value["sha256"]].append(_occurrence(base["message_index"],
                    [*base["content_path"], "content", "data", "artifacts", index], value))
    for sha in sorted(candidates):
        store._guard_artifacts(c, [sha], scope["branch_id"], scope)
        metadata = c.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(metadata is not None and metadata["visibility"] in {"evidence", "development"}, "Visible registered candidate required")
        # Omitted source sizes are original registration measurements, not a
        # new full-body read or a claim that a future tool-size policy will fit.
        add("evidence", dict(sha256=sha), sha, metadata["size_bytes"], evidence_occurrences[sha])
    value = dict(schema=SCHEMA, human_session_id=item["source"]["session_id"], session_id=state["session_id"],
        request_session_version=state["version"], request_sha256=prepared.sha256, request_bytes=len(prepared.body),
        scope_sha256=digest(scope), coverage=dict(COVERAGE), items=items)
    require(len(canonical_json(value)) <= MAX_MANIFEST_BYTES, "Complete context manifest bound exceeded")
    return value


def commitment(manifest):
    return dict(schema=RETENTION_SCHEMA, state="not_applicable" if manifest is None else "captured",
                manifest_sha256=None if manifest is None else digest(manifest))


def _saved(binding):
    require(type(binding) is dict and set(binding) in (SAVED_FIELDS, SAVED_FIELDS | {"bound_session_version"})
        and type(binding["schema_version"]) is int and binding["schema_version"] == 1,
        "Original closed provider binding required")
    return {k: binding[k] for k in sorted(SAVED_FIELDS)}


def _contract(executor, c, binding):
    # Original source/policy authentication is never replaced by this marker.
    policy = executor._policy(c, binding["policy_id"], binding["policy_sha256"])
    sources = policy["source_sha256"]
    require("request_context_v1.py" not in sources, "Context retention v1 is unsupported by v2")
    if "request_context_v2.py" in sources:
        current = source_map(Path(__file__).parent, ("request_context_v2.py",))
        require(sources["request_context_v2.py"] == current["request_context_v2.py"],
                "Exact current context source contract required")
        return "v2"
    require(sources.get("provider_execution.py") == LEGACY_PROVIDER_SHA256,
            "Unknown context source contract")
    return "legacy808"


def retain(executor, c, binding, manifest, *, command_id):
    """Inside original retention writer; no independent event, repair or grant."""
    saved = _saved(binding)
    require(_contract(executor, c, saved) == "v2", "Fresh context needs the v2 source contract")
    state, _ = executor.store._load(c, saved["session_id"])
    _, _, request = executor.store._request_binding(c, state, saved["execution_id"],
        saved["attempt_id"], saved["request_sha256"], queued=True)
    require(capture(executor.store, c, state, request) == manifest, "Context changed before preparation commit")
    require(type(command_id) is str and bool(command_id.strip()), "Original retention command required")
    value = dict(schema=SIDECAR_SCHEMA, binding=saved, retention_command_id=command_id,
        prepared_at_head=executor.runtime._head(c), request_context=commitment(manifest), manifest=manifest)
    require(executor.runtime._meta(c, PREFIX + saved["execution_id"]) is None, "Context is immutable")
    c.execute("INSERT INTO meta VALUES(?,?)", (PREFIX + saved["execution_id"], canonical_json(value).decode()))


def _retention_event(runtime, c, binding):
    rows = c.execute("SELECT * FROM events WHERE kind='provider.preparation_retained' "
        "AND json_extract(payload,'$.binding.execution_id')=? LIMIT 2", (binding["execution_id"],)).fetchall()
    require(len(rows) == 1, "One original context retention event required")
    event = dict(rows[0]); payload = json.loads(event["payload"])
    material = {key: event[key] for key in ("seq", "id", "kind", "previous_hash", "created_at")}
    require(digest({**material, "payload": payload}) == event["hash"], "Context retention event changed")
    previous = c.execute("SELECT hash FROM events WHERE seq=?", (event["seq"] - 1,)).fetchone()
    following = c.execute("SELECT previous_hash FROM events WHERE seq=?", (event["seq"] + 1,)).fetchone()
    require(event["previous_hash"] == (previous[0] if previous else "0" * 64)
        and (following is None or following[0] == event["hash"]), "Context retention event chain changed")
    return {**event, "payload": payload}


def _legacy(executor, c, binding):
    require(_contract(executor, c, binding) == "legacy808", "Only exact legacy source may lack context")
    saved = _saved(binding)
    event = _retention_event(executor.runtime, c, binding)
    require(event["payload"] == dict(binding=saved, result={k: saved[k] for k in ("execution_id", "attempt_id")})
        and executor.runtime._meta(c, PREFIX + binding["execution_id"]) is None
        and executor.runtime._meta(c, "provider.request_context.v1:" + binding["execution_id"]) is None,
        "Fresh context cannot be relabelled legacy")
    commands = c.execute("SELECT * FROM commands WHERE json_extract(response,'$.head')=? LIMIT 2",
                         (event["hash"],)).fetchall()
    payload = dict(binding=saved)
    result = {k: saved[k] for k in ("execution_id", "attempt_id")}
    require(len(commands) == 1
        and commands[0]["request_hash"] == digest(dict(kind=event["kind"], payload=payload))
        and json.loads(commands[0]["response"]) == {**result, "head": event["hash"]},
        "Legacy original command proof differs")


def validate_bound(executor, c, binding, state, prepared):
    saved = _saved(binding)
    if _contract(executor, c, binding) == "legacy808":
        _legacy(executor, c, binding)
        return None
    value = executor.runtime._meta(c, PREFIX + binding["execution_id"])
    require(type(value) is dict and set(value) == {"schema", "binding", "retention_command_id",
        "prepared_at_head", "request_context", "manifest"} and value["schema"] == SIDECAR_SCHEMA
        and value["binding"] == saved and value["request_context"] == commitment(value["manifest"])
        and type(value["retention_command_id"]) is str and bool(value["retention_command_id"].strip())
        and executor.runtime._meta(c, "provider.request_context.v1:" + binding["execution_id"]) is None,
        "Prepared context sidecar missing or changed")
    require_digest(value["prepared_at_head"])
    event = _retention_event(executor.runtime, c, binding)
    result = {k: saved[k] for k in ("execution_id", "attempt_id")}
    payload = dict(binding=saved, request_context=value["request_context"])
    require(value["prepared_at_head"] == event["previous_hash"]
        and event["payload"] == {**payload, "result": result}, "Context retention event differs")
    command = c.execute("SELECT * FROM commands WHERE id=?", (value["retention_command_id"],)).fetchone()
    require(command is not None and command["request_hash"] == digest(dict(kind=event["kind"], payload=payload))
        and json.loads(command["response"]) == {**result, "head": event["hash"]}, "Context command proof differs")
    require(capture(executor.store, c, state, prepared) == value["manifest"],
            "Prepared context no longer matches exact request")
    return value


def read(assembly, human_session_id, execution_id, attempt_id, request_sha256, expected_head, *, director_root_sha256=None):
    """Fixed owner query. Director enrollment is supplied by the selected service."""
    from .onesesh_assembly_v1 import OneSeshAssembly
    from .provider_execution import EXECUTION_PREFIX, COLLECTION_PREFIX
    require(type(assembly) is OneSeshAssembly, "Exact owner assembly required")
    _identifier(execution_id); _identifier(attempt_id); require_digest(request_sha256); require_digest(expected_head)
    graph = assembly._graph
    runtime, store = graph.runtime, graph.investigators
    with runtime._read() as c:
        head = runtime._head(c)
        if head != expected_head:
            raise Conflict("Context snapshot head changed")
        config = assembly._validated(c)
        require(human_session_id == config["human_session_id"], "Configured owner required")
        binding = runtime._meta(c, EXECUTION_PREFIX + execution_id)
        require(type(binding) is dict and binding["request_sha256"] == request_sha256
            and binding["attempt_id"] == attempt_id, "Owned exact prepared request/attempt required")
        require(type(binding["request_session_version"]) is int and 1 <= binding["request_session_version"] <= 100000,
                "Bounded original request version required")
        actors = {config["discussion_session_id"], *config["worker_session_ids"]}
        if binding["session_id"] not in actors and director_root_sha256 is not None:
            from .finite_stage_preparation_v3 import _policy
            from . import finite_director_continuation_v1 as director
            require_digest(director_root_sha256)
            policy = _policy(runtime, c)
            require(policy is not None and digest(policy["root"]) == director_root_sha256, "Installed director root required")
            matches = [b for b in policy["root"]["director_batches"] if b["human_session_id"] == human_session_id
                       and b["session_id"] == binding["session_id"]]
            require(len(matches) == 1, "Unique configured director required")
            owner, _, _ = director.validate_batch(runtime, c, policy["root"], matches[0])
            owner._owner(c, binding["session_id"], owner._validated(c))
            actors.add(binding["session_id"])
        require(binding["session_id"] in actors, "Request outside configured owner actors")
        run = runtime._row(c, "executions", execution_id)
        attempt = runtime._row(c, "attempts", attempt_id)
        require(run["investigator_id"] == binding["session_id"] and run["resource"] == "investigator"
            and attempt["execution_id"] == execution_id, "Request ownership changed")
        base = dict(schema=SCHEMA, human_session_id=human_session_id, execution_id=execution_id,
            attempt_id=attempt_id, request_sha256=request_sha256,
            request_session_version=binding["request_session_version"], head=head, read_only=True,
            dispatch_authorized=False, retry_authorized=False, selection_supported=False)
        record = runtime._meta(c, PREFIX + execution_id)
        if _contract(graph.provider, c, binding) == "legacy808":
            _legacy(graph.provider, c, binding)
            return {**base, "availability": "unavailable", "reason": "manifest_not_retained", "prepared_at_head": None,
                "manifest_sha256": None, "request_bytes": None, "delivery": dict(state="acknowledgement_unknown", outcome_id=None),
                "coverage": dict(COVERAGE), "items": []}
        require(record is not None, "Typed context manifest missing")
        original, _ = store._proposal_state(c, binding["session_id"], binding["request_session_version"])
        run, attempt, prepared = store._request_binding(c, original, execution_id, attempt_id, request_sha256, queued=False)
        record = validate_bound(graph.provider, c, binding, original, prepared)
        manifest = record["manifest"]
        require(manifest is not None, "Typed context manifest not applicable")
        require(manifest["human_session_id"] == human_session_id, "Manifest belongs to another owner")
        current, _ = store._load(c, binding["session_id"])
        current_scope = store._scope(c, current)
        for item in manifest["items"]:
            if item["kind"] == "evidence":
                sha = item["source_ref"]["sha256"]
                store._guard_artifacts(c, [sha], current_scope["branch_id"], current_scope)
                require(c.execute("SELECT visibility FROM artifacts WHERE sha256=?", (sha,)).fetchone()[0]
                    in {"evidence", "development"}, "Current candidate visibility changed")
        delivery = dict(state="prepared" if run["status"] == attempt["status"] == "queued" else "acknowledgement_unknown", outcome_id=None)
        collected = runtime._meta(c, COLLECTION_PREFIX + attempt_id)
        if not run["needs_reconciliation"] and collected is not None:
            require(collected["execution_id"] == execution_id and collected["attempt_id"] == attempt_id
                and collected["outcome_id"] in current["observed_outcomes"], "Original consumed response required")
            row = c.execute("SELECT * FROM outcomes WHERE id=?", (collected["outcome_id"],)).fetchone()
            require(row is not None, "Original response outcome missing")
            receipt = json.loads(row["receipt"])
            graph.provider._committed_grant(c, binding)
            reply = store._receipt_reply(c, run, attempt, row, prepared, receipt.get("response_artifact_sha256"))
            if reply is not None:
                delivery = dict(state="request_acknowledged", outcome_id=row["id"])
        require(runtime._head(c) == head, "Context read head changed")
        return {**base, "availability": "available", "reason": None, "prepared_at_head": record["prepared_at_head"],
            "manifest_sha256": record["request_context"]["manifest_sha256"], "request_bytes": manifest["request_bytes"],
            "delivery": delivery, "coverage": dict(COVERAGE), "items": json.loads(canonical_json(manifest["items"]))}
