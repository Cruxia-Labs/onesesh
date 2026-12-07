"""Render the private supervised calibration selection from an observed stopped ledger.

The first stage needs only the source cut and the bounded decision. Its policy
fields can therefore enter the sender selection before its own enrollment exists.
The second stage receives that target and computes the complete policy and all
preparation commands. Neither stage opens a service or issues a command.
"""

import json
from hashlib import sha256

from .contracts import canonical_json, require, require_digest

CAPABILITY = "catechism-qwen25-7b-calibration"
ANCHOR = "6c1d035403e078d1110803ca9afc325e9754ea76834cbd79956f5a7c417c6236"
PLAN = "b80bcc0c77f10259d160b6d5e8e955e905dc7a6471bc72f921ae4f6646c3f515"
SCOPE = "836fad4a7d8dd0f830122a199089c6b9e86de574b911da718115335d96c310d0"
UNUSED_HEAD = "8d00c77e7e9e76e587a25dd3adbd8065ba290f05dc709114e8be9095097e8a8e"
BOUNDED_DECISION = "024d1d07b81446f448021d6532b7769f5e723a106cc8aec977eb2e70736d97fb"


def _hash(value):
    return sha256(canonical_json(value)).hexdigest()


def ticket_record(ticket):
    return {"schema": "supervised-cpu-calibration-ticket/1", "ticket": ticket}


def select(plan, scope, facts, decision, decision_bytes):
    require(
        facts["schema"] == "catechism-calibration-stopped-ledger-facts/1"
        and facts["sequence"] == 1543
        and facts["head"] == ANCHOR,
        "expected the witnessed stopped Catechism source cut",
    )
    require(
        _hash(plan) == PLAN and _hash(scope) == SCOPE and scope["plan_sha256"] == PLAN,
        "the plan or scope differs from the selected investigation",
    )
    require(
        sha256(decision_bytes).hexdigest() == BOUNDED_DECISION
        and json.loads(decision_bytes) == decision
        and decision["cpu_attempts"] == 1
        and decision["automatic_retries"] == 0
        and decision["new_gpu_jobs"] == 0
        and decision["new_volumes"] == 0,
        "different bounded capacity decision",
    )
    (entry,) = scope["entries"]
    old = facts["prior_activation_document"]
    require(
        _hash(old) == facts["prior_activation_id"]
        and old["profile"] == "supervised_olmo_three_update_v7"
        and old["budget_id"] == plan["budget_id"] == facts["budget_id"]
        and old["target_generation"] == plan["generation"] == facts["generation"]
        and facts["paused"] is True,
        "different predecessor, budget or pause state",
    )
    require(
        facts["native_version"] > 0
        and facts["budget_version"] > 0
        and facts["policy_pointer_version"] > 0
        and facts["prior_native_attempt"] != plan["attempt_id"],
        "missing occupied CPU or budget version",
    )
    require_digest(facts["imported_cpu_sha256"])
    reservation = entry["maximum_reservation_nano_usd"]
    require(
        reservation == plan["maximum_reservation_nano_usd"] == decision["proposed_reservation_nano_usd"]
        and reservation
        <= decision["existing_unprovisioned_nano_usd"]
        <= decision["owner_ceiling_nano_usd"],
        "capacity decision does not fund this exact reservation",
    )
    ids = {
        k: plan[k]
        for k in (
            "generation",
            "investigation_id",
            "budget_id",
            "execution_id",
            "attempt_id",
            "specification_sha256",
            "instrument_sha256",
            "request_sha256",
        )
    }
    require(
        all(ids[k] == entry[k] for k in ("specification_sha256", "instrument_sha256", "request_sha256")),
        "scope does not select the approved work",
    )
    policy_id = "catechism-calibration-" + PLAN[:32]
    ticket = dict(
        ids,
        decision_sha256=BOUNDED_DECISION,
        plan_sha256=PLAN,
        scope_id="cx-calibration-scope-" + SCOPE,
        worker_id="catechism-calibration-" + SCOPE[:32],
        reservation_nano_usd=reservation,
        unprovisioned_nano_usd=decision["existing_unprovisioned_nano_usd"],
        prior_native_attempt=facts["prior_native_attempt"],
        native_version_before_claim=facts["native_version"],
        budget_version_before_submit=facts["budget_version"],
        imported_cpu_sha256=facts["imported_cpu_sha256"],
        policy_id=policy_id,
        policy_pointer_version=facts["policy_pointer_version"] + 1,
    )
    policy_before_enrollment = dict(
        schema_version=1,
        profile="supervised_operating_policy_v1",
        policy_id=policy_id,
        generation=ticket["generation"],
        release_sha256=old["target_release_sha256"],
        budget_id=ticket["budget_id"],
        authority_reference_sha256=old["source_authority_sha256"],
        capabilities=[CAPABILITY],
        maximum_investigators=2,
        maximum_cpu_jobs=2,
        maximum_gpu_jobs=0,
    )
    return ticket, policy_before_enrollment


def prepare(plan, scope, facts, decision, decision_bytes, target):
    ticket, policy_fields = select(plan, scope, facts, decision, decision_bytes)
    old = facts["prior_activation_document"]
    return _prepare_selected(scope, facts, ticket, policy_fields, old, target, accepted=False)


def select_replacement(plan, scope, original_facts, decision, decision_bytes, prior, prior_target, facts):
    """Rebind a verified, unused predecessor while retaining its scientific and financial identities."""
    original = prepare(plan, scope, original_facts, decision, decision_bytes, prior_target)
    require(prior == original, "predecessor differs from the selected original preparation")
    ticket = prior["ticket"]
    active = _hash(prior["activation"])
    existing_policy = prior["policy"]
    expected_grants = dict.fromkeys(scope["entries"][0]["grant_ids"], 1)
    require(
        facts["schema"] == "catechism-calibration-unused-deployment/1"
        and facts["sequence"] == 1553 and facts["head"] == UNUSED_HEAD
        and facts["prior_preparation_sha256"] == _hash(prior)
        and facts["prior_activation_id"] == active
        and facts["prior_target_sha256"] == _hash(prior_target)
        and facts["prior_work_root"] == prior_target["work_root"]
        and facts["installed_policy_sha256"] == _hash(existing_policy)
        and facts["policy_id"] == ticket["policy_id"]
        and facts["policy_pointer_version"] == ticket["policy_pointer_version"]
        and facts["activation_pointer_version"] == original_facts["activation_pointer_version"] + 2,
        "original deployment or active policy differs from the verified stopped cut",
    )
    require(
        facts["paused"] is True
        and facts["investigation_mode"] == "planning"
        and facts["investigation_version"] == 3
        and facts["accepted_plan_sha256"] == ticket["plan_sha256"]
        and facts["grant_versions"] == expected_grants
        and facts["admission_versions"] == dict.fromkeys(
            ("execution_scope", "operational_scope", "execution", "attempt"), 0
        ),
        "replacement requires the original accepted plan and grants before admission",
    )
    require(
        all(facts[k] == original_facts[k] for k in (
            "generation", "budget_id", "budget_version", "control_version", "native_version",
            "prior_native_attempt", "imported_cpu_sha256", "handoff_version",
        )),
        "replacement changes the budget, capacity or preserved obligations",
    )
    policy_id = "catechism-calibration-rebind-" + active
    ticket = dict(ticket, policy_id=policy_id, policy_pointer_version=ticket["policy_pointer_version"] + 1)
    policy = {k: v for k, v in existing_policy.items() if k not in ("activation_sha256", "host_enrollment_sha256")}
    return ticket, dict(policy, policy_id=policy_id)


def prepare_replacement(plan, scope, original_facts, decision, decision_bytes, prior, prior_target, facts, target):
    ticket, fields = select_replacement(
        plan, scope, original_facts, decision, decision_bytes, prior, prior_target, facts
    )
    require(
        target["work_root"] == prior_target["work_root"] and target != prior_target
        and set(target) == set(prior_target),
        "replacement must retain the same journal and enroll the corrected sender",
    )
    return _prepare_selected(scope, facts, ticket, fields, prior["activation"], target, accepted=True)


def _prepare_selected(scope, facts, ticket, policy_fields, old, target, *, accepted):
    require(target["capability_id"] == CAPABILITY, "different calibration target")
    enrollment = dict(
        schema_version=1,
        profile="lightsail_calibration_activation_v1",
        handoff_id=old["handoff_id"],
        source_records_sha256=old["obligation_mapping_sha256"],
        targets=[target],
    )
    bound_fields = {
        k: ticket[k]
        for k in (
            "scope_id",
            "execution_id",
            "attempt_id",
            "worker_id",
            "specification_sha256",
            "instrument_sha256",
            "request_sha256",
        )
    }
    capability = dict(
        bound_fields,
        kind="catechism_calibration",
        capability_id=CAPABILITY,
        target_enrollment_sha256=_hash(target),
    )
    verifier = dict(
        schema="catechism-calibration-activation-verifier/1",
        target_release_sha256=old["target_release_sha256"],
    )
    successor = dict(
        old,
        schema_version=8,
        profile="supervised_catechism_qwen25_7b_cpu_v8",
        capabilities=[capability],
        enrollment_sha256=_hash(enrollment),
        verifier_sha256=_hash(verifier),
    )
    active = _hash(successor)
    policy = dict(policy_fields, activation_sha256=active, host_enrollment_sha256=_hash(enrollment))
    ticket_sha = _hash(ticket_record(ticket))
    reason = dict(
        schema="catechism-calibration-predecessor-retirement/1",
        prior_activation_id=facts["prior_activation_id"],
        successor_activation_id=active,
        ticket_sha256=ticket_sha,
    )
    commands = []

    def add(name, kind, payload, preconditions):
        commands.append(
            dict(
                schema_version=2,
                command_id=f"calibration-{ticket_sha[:40]}-prepare-{name}",
                expected_head=None,
                type=kind,
                payload=payload,
                preconditions=preconditions,
            )
        )

    q = ticket["investigation_id"]
    inv = "investigation:" + q
    control = "lab:control"
    budget = "budget:" + ticket["budget_id"]
    pointer = "authority_activation_current:" + old["handoff_id"]
    v = facts["activation_pointer_version"]
    limits = {control: facts["control_version"], budget: facts["budget_version"]}
    if not accepted:
        add("plan", "investigation.mode", dict(investigation_id=q, mode="planning"), {inv: 1})
        add("accept", "plan.accept", dict(investigation_id=q, plan_sha256=PLAN), {inv: 2})
    add(
        "revoke",
        "authority.handoff_revoke",
        dict(activation_id=facts["prior_activation_id"], reason_sha256=_hash(reason)),
        {pointer: v},
    )
    add(
        "activate",
        "authority.handoff_activate",
        dict(activation_sha256=active),
        {
            **limits,
            pointer: v + 1,
            "authority_activation:" + active: 0,
            "authority_handoff:" + old["handoff_id"]: facts["handoff_version"],
        },
    )
    add(
        "policy",
        "operating_policy.install",
        policy,
        {
            **limits,
            pointer: v + 2,
            "operating_policy:" + ticket["policy_id"]: 0,
            "operating_policy_current:active": facts["policy_pointer_version"],
        },
    )
    scope_id = ticket["scope_id"]
    add(
        "scope",
        "execution.scope_admit",
        dict(investigation_id=q, scope_id=scope_id, scope_sha256=SCOPE),
        {
            inv: 3,
            budget: facts["budget_version"],
            pointer: v + 2,
            "execution_scope:" + scope_id: 0,
            "operational_scope:" + scope_id: 0,
            **{"scientific_grant:" + g: 1 for g in scope["entries"][0]["grant_ids"]},
        },
    )
    add("execution", "investigation.mode", dict(investigation_id=q, mode="execution"), {inv: 3})
    add(
        "unpause",
        "lab.pause",
        dict(paused=False),
        {
            control: facts["control_version"],
            inv: 4,
            pointer: v + 2,
            "operating_policy_current:active": ticket["policy_pointer_version"],
            "execution_scope:" + scope_id: 1,
            "operational_scope:" + scope_id: 1,
        },
    )
    add("pause", "lab.pause", dict(paused=True), {control: facts["control_version"] + 1})
    return dict(
        schema="catechism-calibration-preparation/1",
        prior_activation_id=facts["prior_activation_id"],
        activation=successor,
        policy=policy,
        ticket=ticket,
        commands=commands,
    )


def operating_descriptors(preparation, target, wire_bytes, window_bytes, originals, *, previous_window_bytes=None):
    """Bind the verified originals to their fixed manager-controlled guest paths."""
    from .catechism_calibration_contract import provider_bytes

    window = json.loads(window_bytes)
    ticket = preparation["ticket"]
    pins = tuple(ticket[field + "_sha256"] for field in ("specification", "instrument", "request"))
    require(
        wire_bytes == provider_bytes(*originals, expected_hashes=pins), "unregistered provider input"
    )
    (capability,) = preparation["activation"]["capabilities"]
    require(
        window_bytes == canonical_json(window)
        and window["schema"] == "catechism-calibration-source-window/1"
        and window["activation_sha256"] == _hash(preparation["activation"])
        and window["generation"] == ticket["generation"]
        and window["retirement_receipt_sha256"] == preparation["activation"]["retirement_receipt_sha256"]
        and window["valid_from_unix_seconds"] < window["valid_until_unix_seconds"]
        and _hash(target) == capability["target_enrollment_sha256"],
        "source or target selection differs",
    )
    if previous_window_bytes is not None:
        prior_window = json.loads(previous_window_bytes)
        require(
            previous_window_bytes == canonical_json(prior_window)
            and prior_window["activation_sha256"] == preparation["prior_activation_id"]
            and window == dict(prior_window, activation_sha256=window["activation_sha256"],
                               release_sha256=window["release_sha256"]),
            "replacement changes the prior reporting window, host or observer",
        )
    base = "/etc/1sesh/catechism-calibration/"

    def pin(name, raw):
        return dict(path=base + name, sha256=sha256(raw).hexdigest())

    enrollment = dict(
        ticket_sha256=_hash(ticket_record(ticket)),
        target=target,
        provider_wire=pin("create-request.pb", wire_bytes),
        source_window=pin("source-window.json", window_bytes),
        prior_activation_id=preparation["prior_activation_id"],
    )
    initial = dict(
        schema="catechism-private-calibration-operating/1",
        preparation=pin("preparation.json", canonical_json(preparation)),
        authority=pin("authority.json", canonical_json(enrollment)),
    )
    return enrollment, initial, dict(initial, controller=initial["authority"])


def main():
    import argparse
    import os
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proposal-directory", type=Path, required=True)
    parser.add_argument("--ledger-facts", type=Path, required=True)
    parser.add_argument("--replace-preparation", type=Path, help="Immutable original deployed preparation")
    parser.add_argument("--prior-target", type=Path, help="Original enrolled sender and journal identity")
    parser.add_argument("--replacement-facts", type=Path, help="Verified unused state at the stopped replacement cut")
    parser.add_argument("--target", type=Path)
    parser.add_argument("--source-window", type=Path)
    parser.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args()
    if args.source_window and not args.target:
        parser.error("--source-window requires --target")
    replacement_args = (args.replace_preparation, args.prior_target, args.replacement_facts)
    if any(replacement_args) and not all(replacement_args):
        parser.error("--replace-preparation, --prior-target and --replacement-facts are required together")
    directory = args.proposal_directory.resolve(strict=True)
    plan = json.loads((directory / "ohio-calibration-plan.json").read_bytes())
    scope = json.loads((directory / "ohio-scope.json").read_bytes())
    facts = json.loads(args.ledger_facts.read_bytes())
    decision_raw = (directory.parent / "approved-calibration-capacity-scope.json").read_bytes()
    decision = json.loads(decision_raw)
    basis = (plan, scope, facts, decision, decision_raw)
    if args.replace_preparation:
        basis += tuple(json.loads(path.read_bytes()) for path in replacement_args)
        ticket, prepolicy = select_replacement(*basis)
    else:
        ticket, prepolicy = select(*basis)
    records = {
        "ticket.json": ticket,
        "ticket-record.json": ticket_record(ticket),
        "prepolicy.json": prepolicy,
    }
    if args.target:
        target = json.loads(args.target.read_bytes())
        render = prepare_replacement if args.replace_preparation else prepare
        records["preparation.json"] = render(*basis, target)
    if args.source_window:
        previous_window_bytes = None
        if args.replace_preparation:
            package = args.replace_preparation.parent
            previous_window_bytes = (package / "source-window.json").read_bytes()
            original_authority = json.loads((package / "authority.json").read_bytes())
            require(
                original_authority["target"] == basis[-2]
                and original_authority["ticket_sha256"] == _hash(ticket_record(basis[-3]["ticket"]))
                and original_authority["source_window"]["sha256"] == sha256(previous_window_bytes).hexdigest(),
                "previous source window does not match the selected original authority",
            )
        originals = tuple(
            (directory / (n + ".json")).read_bytes() for n in ("specification", "instrument", "request")
        )
        enrollment, before, after = operating_descriptors(
            records["preparation.json"],
            target,
            (directory / "create-request.pb").read_bytes(),
            args.source_window.read_bytes(),
            originals,
            previous_window_bytes=previous_window_bytes,
        )
        records.update(
            {
                "authority.json": enrollment,
                "calibration-operating-initial.json": before,
                "calibration-operating-after-policy.json": after,
            }
        )
    args.output_directory.mkdir(mode=0o700, exist_ok=False)
    for filename, record in records.items():
        fd = os.open(args.output_directory / filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(canonical_json(record))
    print(f"Rendered {len(records)} scoped records for ticket {_hash(ticket_record(ticket))}")


if __name__ == "__main__":
    main()
