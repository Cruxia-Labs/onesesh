"""Use a retained tool-use calibration as the predecessor of an explicit ORDER acceptance."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .catechism_decoder_selection import protocol as selected_protocol
from . import local_lookup_journal as journal
from .catechism_origin import _id
from .contracts import canonical_json, digest, require
from .rust_client_v1 import Conflict, NotFound, request_hash

if TYPE_CHECKING:
    from .catechism_mounted_qualification import MountedAttempt


def same_investigator(target_plan, source_plan):
    require(target_plan["model"] == source_plan["model"]
            and target_plan.get("chat_renderer") == source_plan.get("chat_renderer")
            and target_plan["limits"]["stop_token_ids"] == source_plan["limits"]["stop_token_ids"],
            "The proposed investigator, tokenizer, prompt renderer or stopping rules differ from calibration")
    visit_impl, calibration_impl = target_plan["implementation"], source_plan["implementation"]
    require(visit_impl["turn_validation_sha256"] == calibration_impl["supervisor_sha256"]
            and visit_impl["outbox_sha256"] == calibration_impl["journal_sha256"]
            and all(visit_impl.get(k) == calibration_impl.get(k)
                    for k in ("prompt_format_source_sha256", "chat_renderer_source_sha256")),
            "The shared turn, result-return or chat implementation differs from calibration")


def selection(episode, target, target_plan, target_pin, source, source_plan, source_pin):
    """Read four original returns. The caller commits their versions with its ordinary plan acceptance."""
    episode._check_handle(target)
    episode._check_handle(source)
    require(source["investigation_id"] != target["investigation_id"], "Select a separate calibration investigation")
    same_investigator(target_plan, source_plan)
    start_head = episode.lab.info()["head"]
    calibration = selected_protocol(order=False, plan=source_plan)
    view = calibration.lookup(episode, source, plan=source_plan, expected_plan_sha256=source_pin)
    require(view["outcome"] == "passed", "The calibration has not passed: " + view["outcome"])
    grant = source_plan["source"]
    checks = {"scientific_grant:" + grant["grant_id"]: grant["grant_version"]}
    returned = {}
    for phase in calibration.PHASES:
        stage = view["stages"][phase]
        item = journal.item_id(source, source_pin, phase)
        receipt = episode.lab.receipt(_id("return", item))
        # lookup() verified the exact return command hash and read back the
        # complete original bytes, including the independently withheld response.
        outcome = receipt["outcome"]
        require(stage["status"] == outcome["status"] == "returned" and outcome["entity_key"] == "queue:" + item,
                "Calibration return does not belong to its original queue item")
        checks[outcome["entity_key"]] = outcome["version"]
        returned[phase] = {"result_sha256":stage["sha256"], "return_id":receipt["command_id"],
                           "request_hash":receipt["request_hash"], "sequence":receipt["sequence"]}
    if episode.lab.info()["head"] != start_head:
        raise Conflict("Calibration changed during qualification readback")
    evidence = {"schema":"catechism-calibrated-order-selection/1", "generation":source["generation"],
                "session_id":source["session_id"], "calibration_investigation_id":source["investigation_id"],
                "order_investigation_id":target["investigation_id"], "calibration_plan_sha256":source_pin,
                "order_plan_sha256":target_pin, "parent_model_id":view["model_id"],
                "model_selection_sha256":digest(target_plan["model"]), "source_grant":grant, "returns":returned}
    return evidence, checks


def _slots(target, pin):
    from itertools import count
    for index in count():
        yield _id("order-calibration-locator", target["generation"], target["investigation_id"], pin, str(index))


def _creation_id(gid, inv, pin):
    return _id("order-locator-grant", gid, inv, pin)


def locator_grants(episode, target, pin, source, source_plan, acceptance, *, prepare=False):
    """Resolve two original calibration-scoped bindings, preparing them only for a new decision."""
    from . import catechism_calibration_plan as plans
    from .catechism_mounted_qualification import MountedAttempt

    if isinstance(source_plan, MountedAttempt):
        parent = source_plan.binding
        locator = {"schema": "catechism-order-mounted-calibration-locator/1", "attempt_id": source_plan.attempt_id}
    else:
        source_pin = digest(source_plan)
        parent = plans._binding(source, source_pin)
        if prepare:
            plans.retain_plan(episode, source, source_plan, source_pin)
        locator = {"schema": "catechism-order-calibration-locator/1", "calibration_plan_sha256": source_pin}
    locator.update(source_handle=source, order_plan_sha256=pin, order_investigation_id=target["investigation_id"],
                   acceptance_id=acceptance)
    raw = canonical_json(locator)
    sha = digest(locator)
    require(len(raw) <= 2048, "Calibration locator exceeds its bound")
    inv = source["investigation_id"]
    for gid in _slots(target, pin):
        binding = dict(grant_id=gid, grant_version=1, sha256=sha)
        creation = _creation_id(gid, inv, sha)
        key = "scientific_grant:" + gid
        try:
            row = episode.lab.entity(key)
        except NotFound:
            if not prepare:
                raise NotFound("No accessible retained qualification for this accepted ORDER plan") from None
            try:
                plans.owner_derived_grant(episode, source, binding, parent, raw=raw, command_id=creation)
            except Conflict as conflict:
                try:
                    row = episode.lab.entity(key)
                except NotFound:
                    raise conflict
            else:
                row = episode.lab.entity(key)
        data = row["data"]
        if data["investigation_id"] != inv or data["artifact_sha256"] != sha:
            continue
        try:
            episode.lab.receipt(creation)
        except NotFound:
            continue  # A foreign grant may coincidentally contain identical bytes.
        plans.owner_derived_grant(episode, source, binding, parent, command_id=creation)
        require(plans._read(episode, source, binding) == raw, "Retained calibration locator differs")
        return {key: 1, "scientific_grant:" + parent["grant_id"]: parent["grant_version"]}


def recover_selection(episode, target, plan, pin, *, optional=False):
    """Resolve the committed calibration selection using only this ORDER plan's preparation slots."""
    import json
    from . import catechism_calibration_plan as plans

    head = episode.lab.info()["head"]
    inaccessible = False
    for gid in _slots(target, pin):
        try:
            row = episode.lab.entity("scientific_grant:" + gid)
        except NotFound:
            if optional:
                if inaccessible:
                    raise Conflict("An original ORDER qualification locator is inaccessible")
                return None
            raise NotFound("No accessible retained qualification for this accepted ORDER plan. "
                           "Older acceptances may require the original calibration and ORDER files.") from None
        data = row["data"]
        creation = _creation_id(gid, data["investigation_id"], data["artifact_sha256"])
        try:
            grant_receipt = episode.lab.receipt(creation)
        except NotFound:
            continue
        if grant_receipt["outcome"] != {"entity_key": "scientific_grant:" + gid, "version": 1}:
            continue
        if (row["version"] != 1 or data["active"] is not True or data.get("provider_disclosure") is not False
                or not 0 < data["size_bytes"] <= 2048):
            inaccessible = True
            continue
        binding = dict(grant_id=gid, grant_version=1, sha256=data["artifact_sha256"])
        try:
            # The Rust read requires the original calibration investigation's current scope and parents.
            raw = episode.lab.read_episode_evidence(target["session_id"], data["investigation_id"], gid,
                generation=target["generation"], grant_version=1, expected_sha256=binding["sha256"],
                expected_size_bytes=data["size_bytes"])
        except (NotFound, Conflict):
            inaccessible = True
            continue
        locator = json.loads(raw)
        require(canonical_json(locator) == raw and locator["schema"] in (
                "catechism-order-calibration-locator/1", "catechism-order-mounted-calibration-locator/1")
                and locator["order_plan_sha256"] == pin and locator["order_investigation_id"] == target["investigation_id"],
                "Different ORDER qualification locator")
        source = locator["source_handle"]
        episode._check_handle(source)
        require(source["investigation_id"] == data["investigation_id"] and source["session_id"] == target["session_id"],
                "Different calibration investigation")
        try:
            accepted = episode.lab.receipt(locator["acceptance_id"])
        except NotFound:
            continue  # A prepared candidate is not evidence of a committed acceptance.
        if locator["schema"] == "catechism-order-mounted-calibration-locator/1":
            from .catechism_mounted_qualification import qualify
            proof, source_input = qualify(episode, target, plan, pin, source, locator["attempt_id"])
            parent = source_input.binding
        else:
            source_pin = locator["calibration_plan_sha256"]
            parent = plans._binding(source, source_pin)
            source_input = json.loads(plans.open_accepted_plan(episode, source, expected_sha256=source_pin))
            proof = selection(episode, target, plan, pin, source, source_input, source_pin)
        plans.owner_derived_grant(episode, source, binding, parent, command_id=creation)
        expected_id = _id("accept-qualified-order-v2", target["generation"], target["investigation_id"], pin, digest(proof[0]))
        require(accepted["command_id"] == expected_id and
                accepted["outcome"]["entity_key"] == "investigation:" + target["investigation_id"]
                and type(accepted["outcome"]["version"]) is int and accepted["outcome"]["version"] > 1,
                "Different calibration acceptance receipt")
        if episode.lab.info()["head"] != head:
            raise Conflict("Lab changed while reopening the qualified acceptance")
        return proof, accepted["outcome"]["version"] - 1, (source, source_input)


@dataclass(frozen=True)
class OrderAcceptance:
    receipt: dict | None
    grant_versions: dict
    mounted_attempt: MountedAttempt | None


def _standalone_acceptance(episode, target, plan, pin):
    from . import catechism_calibration_plan as plans

    inv, source = target["investigation_id"], plan["source"]
    key = "investigation:" + inv
    for tag in ("accept-order-plan-v2", "accept-plan"):
        identity = _id(tag, target["generation"], inv, pin)
        try:
            outcome = episode.lab.receipt(identity)["outcome"]
        except NotFound:
            continue
        require(outcome.get("entity_key") == key and type(outcome.get("version")) is int and outcome["version"] > 1,
                "Standalone receipt does not accept this investigation's plan")
        grants = {"scientific_grant:" + source["grant_id"]: source["grant_version"]}
        if tag == "accept-order-plan-v2":
            binding = plans._binding(target, pin, order=True)
            grants["scientific_grant:" + binding["grant_id"]] = binding["grant_version"]
        command = dict(schema_version=2, command_id=identity, type="plan.accept",
                       payload=dict(investigation_id=inv, plan_sha256=pin),
                       preconditions={key: outcome["version"] - 1, **grants})
        receipt = episode.lab.receipt(identity, expected_request_hash=request_hash(command))
        return OrderAcceptance(receipt, grants, None)
    return None


def read_order_acceptance(episode, target, plan, pin, *, allow_historical_local=False):
    """Read the selected decision and its scope without substituting for withdrawn scientific evidence."""
    from . import catechism_local_cli as cli
    from .catechism_mounted_qualification import MountedAttempt

    key = "investigation:" + target["investigation_id"]
    head = episode.lab.info()["head"]
    current = episode.lab.entity(key)["data"]
    require(current["session_id"] == target["session_id"] and current["accepted_plan_sha256"] == pin,
            "The ORDER target has a different owner or accepted plan")
    selected = recover_selection(episode, target, plan, pin, optional=True)
    if selected is None:
        decision = _standalone_acceptance(episode, target, plan, pin)
        if decision is None:
            if not allow_historical_local:
                raise NotFound("No committed standalone ORDER acceptance or accessible qualifying decision")
            # Older local clients accepted hashes before recoverable locators existed.
            # They remain subject to the caller's full local executable checks.
            decision = OrderAcceptance(None, {}, None)
    else:
        proof, original_version, inputs = selected
        result, checks = cli._decision(episode, target, plan, pin, "read-qualified-plan", original_version,
                                       protocol=selected_protocol(order=True, plan=plan),
                                       calibrated=proof, calibration_inputs=inputs)
        grants = {identifier: version for identifier, version in checks.items() if identifier != key}
        mounted = inputs[1] if isinstance(inputs[1], MountedAttempt) else None
        decision = OrderAcceptance(result["receipt"], grants, mounted)
    if episode.lab.info()["head"] != head:
        raise Conflict("Lab changed while reading the ORDER plan's acceptance")
    return decision
