"""Version-2 read-only provenance; retained claim history prevents freshness.

This finite source slice reuses original compilation, acceptance, model and
command readers on one actual Runtime. It never submits, installs, claims,
settles or sends. A native Runtime replica is deliberately reported as lacking
accepted-plan and finite-stage proof until their versioned writers exist.
No historical pointer is rewritten or overlaid. Retry attempts and chained
replication are refused. Structural verification is not numerical improvement.
"""
import json
from pathlib import Path

from .contracts import canonical_json, digest, specification_id
from .runtime import Runtime
from .source_phase import source_map
from .remote_catalog import RemoteCatalog
from .remote_acceptance import RemoteAcceptance
from . import remote_intervention_records as original
from . import scientific_replication_plan_v1 as plans

_READ = Runtime._read
_LEDGER = Runtime._ledger
_MODEL = RemoteCatalog.require_model
_PUBLICATION = RemoteCatalog._publication
_ACCEPTED = RemoteAcceptance.require_accepted
_COMPILATION = original.require_compilation
_PREPARED = original.require_prepared_origin
_COMMAND = original._command
FALSE = dict(plan_acceptance_verified=False, finite_stage_verified=False,
    dispatch_authorized=False, execution_created=False, settlement_authorized=False,
    reservation_released=False, continuation_authorized=False)


def need(value, message="Scientific replication provenance refused"):
    plans.provider.need(value, message)


def source_fingerprints():
    root = Path(__file__).resolve().parent
    return {**RemoteCatalog.source_fingerprints(),
        **source_map(root, (
            "investigator_plan_admission_v1.py", "scientific_replication_plan_v1.py",
            "scientific_replication_records_v2.py"))}


def _custody(runtime, models):
    need(type(runtime) is Runtime and type(models) is RemoteCatalog and models.runtime is runtime
         and type(models.acceptance) is RemoteAcceptance and models.acceptance.runtime is runtime,
         "Original same-Runtime catalog required")
    for owner, name, method in ((Runtime, "_read", _READ), (Runtime, "_ledger", _LEDGER),
            (RemoteCatalog, "require_model", _MODEL), (RemoteCatalog, "_publication", _PUBLICATION),
            (RemoteAcceptance, "require_accepted", _ACCEPTED),
            (original, "require_compilation", _COMPILATION),
            (original, "require_prepared_origin", _PREPARED), (original, "_command", _COMMAND)):
        need(getattr(owner, name) is method, "Original provenance reader changed")
    # Calls below use captured class methods, not replaceable instance methods.
    # Physical installed source ownership/origin qualification remains external.


def _one_attempt(c, execution_id, attempt_id):
    run = original._row(c, "executions", execution_id)
    attempts = c.execute("SELECT * FROM attempts WHERE execution_id=?", (execution_id,)).fetchall()
    need(len(attempts) == 1 and attempts[0]["id"] == attempt_id and attempts[0]["ordinal"] == 1,
         "Exactly one original attempt required; recovery is separate")
    return run, dict(attempts[0])


def _financial(financial, run, attempt, ledger):
    """Original billing reader supplies facts; never infer settlement from success."""
    state = financial["state"]
    need(state in {"unknown_held", "verified_final_bill_held", "verified_final_bill_settled"})
    held = ledger["effective_hold"]
    if state == "verified_final_bill_settled":
        need(attempt["settled"] == 1 and run["reservation_nano_usd"] == held == 0
             and run["settled_spend_nano_usd"] == financial["actual_cost_nano_usd"])
    else:
        need(attempt["settled"] == 0 and run["settled_spend_nano_usd"] is None
             and run["reservation_nano_usd"] >= run["original_reservation_nano_usd"]
             and held >= max(run["original_reservation_nano_usd"], financial["actual_cost_nano_usd"] or 0),
             "Original unsettled liability must remain fully held")
        if state == "unknown_held":
            need(financial["actual_cost_nano_usd"] is None)
    return dict(state=state, actual_cost_nano_usd=financial["actual_cost_nano_usd"],
                effective_hold_nano_usd=held, settled_spend_nano_usd=run["settled_spend_nano_usd"])


def _original(runtime, c, models, entry):
    publication = _PUBLICATION(models, c, entry["original_publication_id"])
    model = _MODEL(models, c, publication["model_id"])
    accepted = _ACCEPTED(models.acceptance, c, publication["arguments"]["acceptance_id"], use="effect")
    association = _PREPARED(runtime, c, intent=accepted["intent"])
    compilation = _COMPILATION(runtime, c, entry["original_compilation_id"])
    envelope = compilation["envelope"]
    pointer = original._meta(c, original.PREPARED + entry["original_compilation_id"])
    compiled = envelope["compiled"]
    need(entry["original_preparation_sha256"] == digest(pointer)
         and association["compilation_id"] == entry["original_compilation_id"]
         and association["execution_id"] == entry["original_execution_id"]
         and association["attempt_id"] == entry["original_attempt_id"]
         and association["semantic_work_sha256"] == entry["semantic_work_sha256"]
         and compiled["scientific_spec_id"] == entry["scientific_spec_id"]
         and pointer["session_id"] == entry["session_id"] and pointer["branch_id"] == entry["branch_id"]
         and entry["reservation_nano_usd"] >= compiled["worker_spec"]["resources"]["max_cost_nano_usd"],
         "Original entry joins differ or new reservation underfunds unchanged worker")
    run, attempt = _one_attempt(c, entry["original_execution_id"], entry["original_attempt_id"])
    earliest = c.execute("SELECT id,created_at FROM executions WHERE spec_id=? ORDER BY created_at LIMIT 2",
                         (entry["scientific_spec_id"],)).fetchall()
    need(earliest and earliest[0]["id"] == run["id"] and
         (len(earliest) == 1 or earliest[0]["created_at"] < earliest[1]["created_at"]),
         "Replication must point to the unambiguous earliest original")
    need(run["replication_of"] is None and run["status"] == attempt["status"] == "completed"
         and not run["needs_reconciliation"] and run["accepted_result_id"] == accepted["acceptance"]["outcome_id"],
         "Completed uncontested original required")
    need(model["current_usable"] is True and model["verification_kind"] == "structural_load_v1"
         and model["financial_status"] == accepted["financial_status"])
    # Original adoption may have several legitimate command publications of the
    # same immutable model. Authenticate its earliest publication, not an
    # arbitrary later receipt, and require it before any proposed replica.
    published = c.execute("SELECT hash FROM events WHERE kind='remote.catalog.checkpoint_published' "
        "AND json_extract(payload,'$.result.publication_id')=? ORDER BY seq LIMIT 1",
        (publication["publication_id"],)).fetchone()
    need(published is not None, "Original catalog publication event missing")
    request_hash = digest(dict(kind="remote.catalog.checkpoint_published", payload=publication["arguments"]))
    commands = c.execute("SELECT id FROM commands WHERE request_hash=? AND json_extract(response,'$.head')=? LIMIT 2",
                         (request_hash, published[0])).fetchall()
    need(len(commands) == 1, "Original catalog publication command missing or ambiguous")
    result = dict(publication_id=publication["publication_id"], model_id=publication["model_id"], retained=True,
        verification_kind="structural_load_v1", settlement_authorized=False, reservation_released=False,
        continuation_authorized=False)
    publication_event = _COMMAND(c, commands[0][0], "remote.catalog.checkpoint_published", publication["arguments"], result)
    need(publication_event["seq"] > original._event(c, association["preparation_event_hash"])["seq"])
    finance = _financial(accepted["financial_status"], run, attempt, _LEDGER(c)[run["id"]])
    return dict(association=association, pointer=pointer, compiled=compiled, run=run,
                model_id=publication["model_id"], publication_sha256=digest(publication),
                publication_event=publication_event, financial=finance)


def _no_claim_history(c, execution_id, attempt_id):
    """Contradictory retained history cannot be erased by queued projections.

    The original claim action publishes attempt.claimed, including when called
    through the scientific claim facade. Refuse any matching claim event.
    Independently refuse original claim-shaped command responses even if their
    event link is missing/corrupt. This is a refusal, not authentication of an
    orphaned command, and applies only to the purported fresh native replica.
    """
    event = c.execute("SELECT 1 FROM events WHERE kind='attempt.claimed' AND ("
        "json_extract(payload,'$.execution_id')=? OR "
        "json_extract(payload,'$.result.execution_id')=? OR "
        "json_extract(payload,'$.result.attempt_id')=?) LIMIT 1",
        (execution_id, execution_id, attempt_id)).fetchone()
    need(event is None, "Native replica has retained claim event history")
    command = c.execute("SELECT 1 FROM commands WHERE ("
        "json_extract(response,'$.execution_id')=? OR json_extract(response,'$.attempt_id')=?) AND ("
        "json_extract(response,'$.dispatch_authorized')=1 OR "
        "json_extract(response,'$.status')='dispatching' OR "
        "json_type(response,'$.lease_expires_at') IS NOT NULL) LIMIT 1",
        (execution_id, attempt_id)).fetchone()
    need(command is None, "Native replica has retained claim command history")


def inspect_preparation(runtime, models, *, plan, entry_id, execution_id, attempt_id,
                        submission_command_id=None):
    """Resolve exact retained provenance; a caller-supplied plan is ONLY a candidate.

    For the original, the original director preparation command is revalidated.
    For a distinct native replica, require its exact execution.submitted command,
    immutable same-spec body, earliest-original pointer and separate full hold.
    This result MUST NOT substitute for a future accepted-plan allocation proof.
    It deliberately refuses already dispatched replica/recovery/lost-cost states.
    """
    selected = plans.select_entry(plan, entry_id)
    entry = selected["entry"]
    plans.provider.identifier(execution_id); plans.provider.identifier(attempt_id)
    _custody(runtime, models)
    with _READ(runtime) as c:
        source = _original(runtime, c, models, entry)
        original_execution = entry["original_execution_id"]
        if execution_id == original_execution:
            need(attempt_id == entry["original_attempt_id"] and submission_command_id is None)
            kind = "original_owned_preparation/v1"
            command_id = source["association"]["preparation_command_id"]
            event_hash = source["association"]["preparation_event_hash"]
            hold = source["financial"]["effective_hold_nano_usd"]
            status = source["run"]["status"]
        else:
            plans.provider.identifier(submission_command_id)
            run, attempt = _one_attempt(c, execution_id, attempt_id)
            spec = source["compiled"]["scientific_spec"]
            need(run["replication_of"] == original_execution and run["spec_id"] == entry["scientific_spec_id"]
                 == specification_id(spec) and run["resource"] == "cpu" and run["investigator_id"] == entry["session_id"]
                 and run["original_reservation_nano_usd"] == run["reservation_nano_usd"]
                 == attempt["reservation_nano_usd"] == entry["reservation_nano_usd"]
                 and run["status"] == attempt["status"] == "queued" and not run["needs_reconciliation"]
                 and run["accepted_result_id"] is None and run["settled_spend_nano_usd"] is None
                 and attempt["settled"] == 0 and attempt["worker_id"] is None
                 and attempt["lease_expires_at"] is None
                 and attempt["created_at"] == run["created_at"] > source["run"]["created_at"],
                 "Fresh fully held same-spec replica required")
            need(c.execute("SELECT COUNT(*) FROM outcomes WHERE attempt_id=?", (attempt_id,)).fetchone()[0] == 0)
            need(json.loads(original._row(c, "specifications", run["spec_id"])["body"]) == spec)
            payload = dict(spec=spec, resource="cpu", reservation_nano_usd=entry["reservation_nano_usd"],
                           replication=True, investigator_id=entry["session_id"], tool_call_id=None)
            result = dict(execution_id=execution_id, attempt_id=attempt_id, spec_id=run["spec_id"],
                          status="queued", deduplicated=False)
            event = _COMMAND(c, submission_command_id, "execution.submitted", payload, result)
            need(event["seq"] > source["publication_event"]["seq"],
                 "Original verified model must have been published before replica submission")
            _no_claim_history(c, execution_id, attempt_id)
            hold = _LEDGER(c)[execution_id]["effective_hold"]
            need(hold == entry["reservation_nano_usd"])
            kind, command_id, event_hash = "native_replica_provenance_only/v1", submission_command_id, event["hash"]
            status = run["status"]
        value = dict(schema_version=1, kind=kind, **selected, execution_id=execution_id, attempt_id=attempt_id,
            original_execution_id=original_execution, original_attempt_id=entry["original_attempt_id"],
            original_association=source["association"], original_model_id=source["model_id"],
            original_publication_sha256=source["publication_sha256"], original_financial_status=source["financial"],
            original_publication_event_hash=source["publication_event"]["hash"],
            effective_hold_nano_usd=hold, preparation_command_id=command_id, preparation_event_hash=event_hash,
            observed_execution_status=status, observed_head=Runtime._head(c), read_only=True, **FALSE)
        return json.loads(canonical_json(value))
