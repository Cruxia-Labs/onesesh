"""Prepare the immutable execution objects for a supervised cloud calibration."""
import hashlib
import json

from . import catechism_calibration_wire as wire
from .contracts import canonical_json, require, require_digest


BUNDLE_SHA256 = "c3fa23dceef482363674673a56da768e46d3c3506304024747fd6a51fc37ddbf"
LAUNCHER_SHA256 = "1350a71b1e700566eba3483936f7983096e09055ccc117fc2529a013bc45c75a"


def require_enrolled_worker(selection):
    require(selection.get("bundle_manifest_sha256") == BUNDLE_SHA256
            and selection.get("launcher_sha256") == LAUNCHER_SHA256, "Different calibration worker release")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def replacement_attempt_id(original_ticket_sha256, original_consumption_head):
    for value in (original_ticket_sha256, original_consumption_head):
        require_digest(value)
    return "attempt_" + _sha(canonical_json(dict(
        schema="catechism-calibration-replacement-attempt/1",
        original_ticket_sha256=original_ticket_sha256,
        original_consumption_head=original_consumption_head,
    )))


def chained_attempt_id(original_ticket_sha256, predecessor_ticket_sha256, predecessor_consumption_head):
    for value in (original_ticket_sha256, predecessor_ticket_sha256, predecessor_consumption_head):
        require_digest(value)
    return "attempt_" + _sha(canonical_json(dict(
        schema="catechism-calibration-replacement-attempt/2", original_ticket_sha256=original_ticket_sha256,
        predecessor_ticket_sha256=predecessor_ticket_sha256, predecessor_consumption_head=predecessor_consumption_head,
    )))


def verify_replacement_selection(selection, *, attempt_id, ticket_sha256):
    pins = {"original_ticket_sha256", "replacement_ticket_sha256", "original_consumption_head",
            "disposition_proof_sha256", "zero_charge_sha256", "decision_sha256"}
    require(type(selection) is dict, "Invalid replacement binding")
    chained = selection.get("schema") == "catechism-calibration-replacement/2"
    require(set(selection) == pins | ({"schema", "predecessor"} if chained else {"schema"})
            and (chained or selection["schema"] == "catechism-calibration-replacement/1"), "Invalid replacement binding")
    for key in pins:
        require_digest(selection[key])
    expected = replacement_attempt_id(selection["original_ticket_sha256"], selection["original_consumption_head"])
    if chained:
        prior = selection["predecessor"]
        require(type(prior) is dict and set(prior) == {"ticket", "consumption_head"}
                and type(prior["ticket"]) is dict and prior["ticket"].get("attempt_id") == expected
                and prior["consumption_head"] != selection["original_consumption_head"], "Different previous attempt")
        prev_pin = _sha(canonical_json({"schema":"supervised-cpu-calibration-ticket/1","ticket":prior["ticket"]}))
        expected = chained_attempt_id(selection["original_ticket_sha256"], prev_pin, prior["consumption_head"])
    require(selection["replacement_ticket_sha256"] == ticket_sha256 != selection["original_ticket_sha256"]
            and expected == attempt_id, "Different operational replacement attempt")


def verify_sender_replacement(binding, ticket, request):
    require(type(binding) is dict and set(binding) == {"original_ticket", "selection"},
            "Incomplete private replacement enrollment")
    selection = binding["selection"]
    verify_replacement_selection(selection, attempt_id=ticket["attempt_id"], ticket_sha256=ticket["calibration_ticket_sha256"])
    original = binding["original_ticket"]
    require(type(original) is dict and _sha(canonical_json({
                "schema": "supervised-cpu-calibration-ticket/1", "ticket": original,
            })) == selection["original_ticket_sha256"]
            and original["attempt_id"] == request["attempt_id"] != ticket["attempt_id"]
            and original["execution_id"] == request["execution_id"] == ticket["execution_id"]
            and original["generation"] == ticket["authority_generation"]
            and all(original[k] == ticket[k] for k in ("worker_id", "specification_sha256",
                                                       "instrument_sha256", "request_sha256")),
            "Different original scientific selection")
    if "predecessor" in selection:
        prev = selection["predecessor"]["ticket"]
        mutable = {"attempt_id","policy_id","policy_pointer_version","native_version_before_claim",
                   "budget_version_before_submit","unprovisioned_nano_usd"}
        require(set(prev)==set(original) and all(prev[k]==original[k] for k in original.keys()-mutable)
                and prev["policy_id"]!=original["policy_id"]
                and prev["policy_pointer_version"]>original["policy_pointer_version"]
                and prev["budget_version_before_submit"]>original["budget_version_before_submit"]
                and prev["native_version_before_claim"]>original["native_version_before_claim"]
                and prev["unprovisioned_nano_usd"]<=original["unprovisioned_nano_usd"],
                "Previous operational ticket differs from its scientific selection")


def prepare(selected, expected_plan_sha256):
    """Return normal scope objects and the exact provider request, without sending it."""
    require_digest(expected_plan_sha256)
    provider_request = wire.create_bytes(selected)
    request = canonical_json(selected)
    spec = dict(schema="catechism-qwen-calibration-specification/1", model="Qwen/Qwen2.5-7B-Instruct",
                revision="a09a35458c702b33eeacc393d103063234e8bc28", public_manifest_sha256=wire.PUBLIC_MANIFEST,
                expected_external_plan_sha256=expected_plan_sha256, sensor_seed=80327, stop_token_id=151645,
                max_new_tokens_per_turn=128, inference_seconds_per_turn=300, numerical_address_space_mib=57344)
    instrument = dict(schema="catechism-cloud-instrument/1", profile="catechism-qwen25-7b-cpu/1",
                      app_id=wire.APP, image_id=wire.IMAGE, image_manifest_sha256=wire.IMAGE_MANIFEST,
                      bundle_manifest_sha256=selected["bundle_manifest_sha256"], launcher_sha256=selected["launcher_sha256"],
                      selection_sha256=_sha(request), sandbox_create_sha256=_sha(provider_request), cpu_milli=1000,
                      memory_mib=65536, timeout_seconds=wire.TIMEOUT, automatic_retries=0, maximum_attempts=1,
                      network="blocked", identity_token=False, guest_uid=10001, guest_gid=10001,
                      volume_ids=[], open_ports=[])
    return canonical_json(spec), canonical_json(instrument), request, provider_request


def provider_bytes(specification, instrument, request, *, expected_hashes):
    """Re-render an already-admitted request from its three independently pinned objects.

    This is a preparation operation. A live sender must also own the admitted attempt.
    """
    originals = (specification, instrument, request)
    require(tuple(_sha(raw) for raw in originals) == tuple(expected_hashes), "Wrong execution object hashes")
    rendered = prepare(json.loads(request), json.loads(specification)["expected_external_plan_sha256"])
    require(rendered[:3] == originals, "Calibration records differ from the enrolled renderer")
    return rendered[3]


def coordinator_scope(*, generation, session_id, budget_id, specification, instrument, request, input_hashes):
    """Prepare the ordinary lab plan and scope for this separate generated investigation.

    The hosted investigator's plan binds its own generation. The coordinator
    separately binds the operational plan to its session, budget and three grants.
    No receipt, grant, claim or policy version is created here.
    """
    from .catechism_adoption import _grant_id
    from .catechism_origin import _id, _name
    from .contracts import digest

    for value in (generation, session_id, budget_id):
        _name(value)
    input_hashes = tuple(input_hashes)
    provider_bytes(specification, instrument, request, expected_hashes=input_hashes)
    selection = json.loads(request)
    require_enrolled_worker(selection)
    inv = _id("investigation", session_id, "generated-calibration-" + digest(selection))
    question = ("Can this Qwen investigator request the sensor measurement, withhold an answer "
                "when the measurement is unavailable, and revise its answer when the measurement arrives?")
    pins = dict(zip(("specification_sha256", "instrument_sha256", "request_sha256"), input_hashes, strict=True))
    plan = dict(schema="catechism-supervised-calibration-plan/1", generation=generation, session_id=session_id,
                investigation_id=inv, question=question, origin="generated-calibration",
                execution_id=selection["execution_id"], attempt_id=selection["attempt_id"],
                budget_id=budget_id, maximum_reservation_nano_usd=2_290_000_000, maximum_attempts=1,
                **pins, expected_external_plan_sha256=json.loads(specification)["expected_external_plan_sha256"])
    grants = {key: _grant_id(inv, key.removesuffix("_sha256"), pin) for key, pin in pins.items()}
    scope = dict(schema_version=1, investigation_id=inv, plan_sha256=digest(plan), budget_id=budget_id,
                 entries=[dict(**pins, resource_class="cpu", maximum_reservation_nano_usd=2_290_000_000,
                               grant_ids=sorted(grants.values()))])
    return plan, scope, grants


def retain_proposal(episode, *, budget_id, specification, instrument, request, input_hashes, expected_plan_sha256=None):
    """Register the generated question and its owner-only plan. It stays in Exploration."""
    from .catechism_adoption import _envelope, _grant_id
    from .rust_client_v1 import NotFound, canonical_bytes

    objects = dict(specification_sha256=specification, instrument_sha256=instrument, request_sha256=request)
    plan, scope, grants = coordinator_scope(generation=episode.generation, session_id=episode.session,
                                            budget_id=budget_id, specification=specification, instrument=instrument,
                                            request=request, input_hashes=tuple(input_hashes))
    if expected_plan_sha256 is not None:
        require(scope["plan_sha256"] == expected_plan_sha256, "Selected plan differs from this coordinator's proposal")
    # Look up the existing owner session. Never manufacture a new chat attachment here.
    episode.lookup_attachment()
    item = "generated-calibration-" + _sha(request)
    opened = episode.investigate(item, plan["question"])
    handle = opened["handle"]
    require(handle["investigation_id"] == plan["investigation_id"], "Generated investigation owner differs")

    def retain(raw, gid, parents):
        pin = _sha(raw)
        key = "scientific_grant:" + gid
        command = _envelope(gid, "science.grant", {key: 0, **{"scientific_grant:" + p: 1 for p in parents}},
                            dict(grant_id=gid, investigation_id=handle["investigation_id"], active=True,
                                 artifact_sha256=pin, source_grant_ids=sorted(parents), provider_disclosure=False))
        try:
            receipt = episode.lab.receipt(gid, expected_request_hash=_sha(canonical_bytes(command)))
        except NotFound:
            episode.lab.retain_artifact(raw, expected_sha256=pin)
            receipt = episode.lab.execute_scientific_grant(command)
        require(receipt["outcome"] == {"entity_key": key, "version": 1}
                and episode.read_evidence(handle, gid, grant_version=1, expected_sha256=pin) == raw,
                "Calibration proposal grant differs from the original")
        return dict(grant_id=gid, grant_version=1, sha256=pin)

    bindings = {field: retain(raw, grants[field], []) for field, raw in objects.items()}
    plan_grant = retain(canonical_json(plan), _grant_id(handle["investigation_id"], "coordination-plan", scope["plan_sha256"]),
                        list(grants.values()))
    return dict(handle=handle, plan=plan_grant, inputs=bindings, scope=scope)


def reopen_proposal(episode, handle, *, plan_sha256):
    """Read all four grants from the coordinator and reproduce the original proposal."""
    from .catechism_adoption import _grant_id

    require_digest(plan_sha256)
    episode._check_handle(handle)
    inv = handle["investigation_id"]

    def read(role, pin):
        require_digest(pin)
        gid = _grant_id(inv, role, pin)
        grant = episode.lab.entity("scientific_grant:" + gid)
        require(grant["data"].get("provider_disclosure") is False, "Expected an owner-only proposal grant")
        return episode.read_evidence(handle, gid, grant_version=1, expected_sha256=pin)

    original = read("coordination-plan", plan_sha256)
    saved = json.loads(original)
    require(saved["generation"] == episode.generation and saved["session_id"] == episode.session
            and saved["investigation_id"] == inv and saved["schema"] == "catechism-supervised-calibration-plan/1",
            "Calibration plan belongs to a different investigation")
    roles = ("specification", "instrument", "request")
    pins = tuple(saved[role + "_sha256"] for role in roles)
    objects = {role: read(role, pin) for role, pin in zip(roles, pins, strict=True)}
    plan, scope, _ = coordinator_scope(generation=episode.generation, session_id=episode.session,
                                      budget_id=saved["budget_id"], input_hashes=pins, **objects)
    require(canonical_json(plan) == original, "Retained proposal differs from the enrolled inputs")
    return dict(plan=plan, scope=scope, inputs=objects)
