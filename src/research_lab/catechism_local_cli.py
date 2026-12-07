"""Supervise or reopen a saved-model investigation from its originating Codex chat."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from . import catechism_local_investigation as investigation
from . import catechism_calibration_plan as calibration_plan
from .catechism_decoder_selection import protocol as selected_protocol
from .backends.catechism_adapter_learn import read_original
from .catechism_adoption import _grant
from .catechism_codex import CodexEpisodeClient, _id
from .contracts import canonical_json, require
from .draining_service import _read_token
from .instruments.catechism_local_lookup import generated_source
from .rust_client_v1 import Conflict, NotFound, RustLabClient, RustLabError, UncertainOutcome, request_hash


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Authenticated lab on a numeric loopback address")
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--handle", type=Path, required=True, help="The handle object from catechism_codex investigate")
    parser.add_argument("--protocol", choices=("calibration", "order"), default="calibration",
                        help="Select the calibration or the first ORDER investigation")
    commands = parser.add_subparsers(dest="action", required=True)
    enroll = commands.add_parser("enroll-generated", help="Grant generated calibration readings to this episode")
    enroll.add_argument("--seed", type=int, required=True)
    propose = commands.add_parser("make-plan", help="Write exact canonical plan bytes to stdout")
    propose.add_argument("--source", type=Path, required=True, help="Exact grant binding from enrollment")
    propose.add_argument("--parent", type=Path, required=True)
    propose.add_argument("--decoder", choices=("uncached-v1", "kv-cache-v1"), default="uncached-v1",
                         help="Numerical decoder for this new plan and each of its future turns")
    propose.add_argument("--prompt-format", choices=("raw", "smollm2-chatml", "qwen25-chatml"), default="raw",
                         help="Select how this checkpoint receives the question and subsequent observations")
    propose.add_argument("--max-new-tokens", type=int, required=True)
    propose.add_argument("--stop-token", type=int, action="append", default=[])
    propose.add_argument("--timeout-seconds", type=int, required=True)
    propose.add_argument("--memory-mib", type=int, required=True)
    mounted = commands.add_parser("make-mounted-order-plan", help="Propose the first ORDER visit with a retained mounted investigator")
    mounted.add_argument("--source", type=Path, required=True, help="Granted ORDER predecision memo binding")
    mounted.add_argument("--calibration-handle", type=Path, required=True)
    mounted.add_argument("--mounted-attempt", required=True, help="Physical numerical attempt in the calibration episode")
    for action, help_text in (
        ("claim-order-turn", "Claim one supervised turn without sending work to a provider"),
        ("read-order-consumption", "Find the original queue claim for one ORDER phase"),
        ("prepare-order-request", "Read the worker request for an outstanding ORDER claim"),
        ("check-order-result", "Check a worker result against its original ORDER claim"),
        ("admit-order-worker", "Reserve the stated maximum and claim one supervised CPU attempt"),
        ("read-order-worker", "Read the physical execution and attempt for one supervised turn"),
        ("read-order-start", "Inspect the installed worker selection for this funded turn"),
        ("start-order-worker", "Consume the installed worker start for this turn or read its original receipt"),
    ):
        command = commands.add_parser(action, help=help_text)
        command.add_argument("--plan-sha256", required=True)
        command.add_argument("--phase", required=True, choices=("initial", "revision"))
        if action == "claim-order-turn":
            command.add_argument("--check", type=Path, help="Reviewed comparison grant for a new revision")
        if action == "admit-order-worker":
            command.add_argument("--budget-id", required=True, help="Budget with released authority")
            command.add_argument("--maximum-reservation-nano-usd", type=int, required=True,
                                 help="Worst-case reservation for this attempt, in billionths of a US dollar")
        if action == "check-order-result":
            command.add_argument("--request-sha256", required=True)
            command.add_argument("--result", required=True, type=Path, help="Original complete numerical result")
    recover = commands.add_parser("open-accepted-plan", help="Read this investigation’s exact accepted plan")
    recover.add_argument("--plan-sha256", help="Check the accepted plan against a previously observed digest")
    calibration = commands.add_parser("run-calibration", help="Continue the accepted calibration from its retained stages")
    calibration.add_argument("--plan-sha256", required=True)
    calibration.add_argument("--parent", type=Path, required=True)
    calibration.add_argument("--workdir", type=Path, required=True)
    calibration.set_defaults(plan=None)
    prepare_run = commands.add_parser("make-training-operation", help="Freeze one zero-cost CPU operation without starting it")
    prepare_run.add_argument("--inputs", type=Path, required=True)
    prepare_run.add_argument("--selection-sha256", required=True)
    prepare_run.add_argument("--plan-sha256", required=True)
    prepare_run.add_argument("--budget-id", required=True, help="Existing budget for this supervised run")
    recover_run = commands.add_parser("open-training-operation", help="Recover the operation file from its episode")
    recover_run.add_argument("--execution-id", required=True)
    recover_teaching = commands.add_parser("open-teaching-proposal", help="Read a proposed training selection from the episode")
    recover_teaching.add_argument("--record-id", required=True, help="Teaching proposal ID from the episode's record list")
    recover_teaching.add_argument("--inputs", type=Path, help="Stage the granted writer inputs in a private local directory")
    for name, description in (
        ("make-training-config", "Write the fixed local worker configuration to stdout"),
        ("admit-training", "Register the frozen operation in the lab"),
        ("start-training", "Ask the enrolled daemon to run this specific intervention"),
        ("reconcile-training", "Verify and collect the existing attempt's result"),
        ("training-status", "Read the recorded attempt and any result"),
        ("training-proof", "Read the exact collected child manifest and adapter references"),
        ("training-decision", "Open the recorded decision for the child this attempt produced"),
        ("settle-training", "Settle a collected local operation"),
    ):
        cmd = commands.add_parser(name, help=description)
        cmd.add_argument("--operation", type=Path, required=True)
        cmd.add_argument("--operation-sha256", required=True)
        if name in ("start-training", "reconcile-training"):
            cmd.add_argument("--config-sha256", required=True, help="The enrolled worker configuration digest")
        if name == "make-training-config":
            for field in ("parent", "inputs", "output-directory"):
                cmd.add_argument("--" + field, type=Path, required=True)
        if name == "settle-training":
            cmd.add_argument("--expected-version", type=int, required=True)
    for action, help_text in (
        ("accept-plan", "Accept the pinned proposal for this investigation"),
        ("accept-qualified-plan", "Accept a fresh ORDER proposal using its investigator's verified calibration"),
        ("read-qualified-plan", "Read that exact calibration-bound acceptance"),
        ("enter-execution", "Switch this investigation to execution for its accepted plan"),
        ("lookup", "Read the verified status of all stages"),
        ("inspect-input", "Measure the complete ORDER input and output allowance without starting a turn"),
        ("run-stage", "Admit and perform one phase or reopen its committed result"),
        ("collect-stage", "Collect a claimed phase's already saved output"),
        ("read-stage", "Write a verified original stage to stdout"),
        ("publish-turn", "Publish an ORDER interpretation from the returned model turn"),
        ("read-interpretation", "Reopen the source-linked ORDER scientific record"),
        ("prepare-teaching", "Prepare supervised learning from selected model words and the delivered result"),
    ):
        command = commands.add_parser(action, help=help_text)
        command.add_argument("--plan", type=Path, required=action not in ("lookup", "read-stage", "read-qualified-plan", "enter-execution"))
        command.add_argument("--plan-sha256", required=action not in ("lookup", "read-stage", "read-qualified-plan"))
        if action in ("accept-plan", "accept-qualified-plan", "read-qualified-plan", "enter-execution"):
            command.add_argument("--expected-version", type=int, required=action != "read-qualified-plan",
                                 help="Observed investigation version at this decision")
        if action in ("accept-qualified-plan", "read-qualified-plan"):
            command.add_argument("--calibration-handle", type=Path, required=action == "accept-qualified-plan")
            route = command.add_mutually_exclusive_group(required=action == "accept-qualified-plan")
            route.add_argument("--calibration-plan", type=Path)
            route.add_argument("--mounted-attempt", help="Physical attempt with retained mounted scientific evidence")
            command.add_argument("--calibration-plan-sha256")
        if action.endswith("-stage") or action in ("inspect-input", "publish-turn", "read-interpretation"):
            command.add_argument("--phase", required=True, help="ORDER uses initial and revision")
        if action == "prepare-teaching":
            command.add_argument("--proposal", type=Path, required=True, help="Selected source identities, spans and limits")
            command.add_argument("--development", type=Path, required=True, help="Frozen development protocol")
            command.add_argument("--development-sha256", required=True)
            command.add_argument("--inputs", type=Path, help="Stage the five writer inputs in a private directory")
        if action not in ("accept-plan", "enter-execution", "prepare-teaching"):
            command.add_argument("--check", type=Path, help="Reviewed comparison grant receipt for the ORDER revision")
        if action in ("run-stage", "collect-stage"):
            command.add_argument("--workdir", type=Path, required=True, help="Private episode result directory")
        if action in ("run-stage", "inspect-input"):
            command.add_argument("--parent", type=Path, required=True)
    return parser


def _admit(episode, handle, plan, pin, action, version, *, protocol=investigation, calibrated=None, calibration_inputs=None):
    entry = None
    if action == "enter-execution" and plan["schema"].startswith("catechism-local-order-visit-plan/"):
        from .catechism_investigator_qualification import read_order_acceptance
        entry = read_order_acceptance(episode, handle, plan, pin, allow_historical_local=True)
    result, _ = _decision(episode, handle, plan, pin, action, version, protocol=protocol,
                          calibrated=calibrated, calibration_inputs=calibration_inputs, entry=entry)
    return result


def _decision(episode, handle, plan, pin, action, version, *, protocol, calibrated=None, calibration_inputs=None, entry=None):
    lookup = action == "read-qualified-plan"
    require((calibrated is not None) == (action in ("accept-qualified-plan", "read-qualified-plan")),
            "The qualified operation requires its verified calibration selection")
    from .catechism_mounted_qualification import MountedAttempt
    mounted = (calibration_inputs is not None and isinstance(calibration_inputs[1], MountedAttempt)
               or entry is not None and entry.mounted_attempt is not None)
    protocol.check_plan(episode, handle, plan, pin, verify_executable=not lookup and not mounted)
    source = plan["source"]
    if mounted:
        # The operator may run on another OS. Actual stage execution still checks the numerical runtime.
        if not lookup:
            protocol._verify_implementation(plan)
        _, cutoff = protocol._memo(episode, handle, source)
        require(cutoff == plan["available_by_commit"], "The ORDER memo differs from its evidence cutoff")
    else:
        episode.read_evidence(handle, source["grant_id"], grant_version=source["grant_version"],
                              expected_sha256=source["sha256"])
    require(version >= 1, "Expected a positive investigation version")
    inv = handle["investigation_id"]
    key = "investigation:" + inv
    accept = action == "accept-plan" or calibrated is not None
    payload = {"investigation_id": inv}
    if accept:
        payload["plan_sha256"] = pin
    else:
        payload["mode"] = "execution"
    # Each decision has one command ID. An exact replay reads the receipt.
    # Reusing the decision with a newer expected version conflicts.
    command_id = _id(action, handle["generation"], inv, pin)
    checks = {key: version, "scientific_grant:" + source["grant_id"]: source["grant_version"]}
    if entry is not None and mounted:
        command_id = _id("enter-mounted-order-v1", handle["generation"], inv, pin, entry.receipt["request_hash"])
        checks.update(entry.grant_versions)
    if calibrated is not None:
        witness, extra = calibrated
        command_id = _id("accept-qualified-plan", handle["generation"], inv, pin,
                         hashlib.sha256(canonical_json(witness)).hexdigest())
        checks.update(extra)
    command = {"schema_version": 2, "command_id": command_id,
               "type": "plan.accept" if accept else "investigation.mode", "payload": payload,
               "preconditions": checks}
    def existing(identity, *, exact=False):
        try:
            return episode.lab.receipt(identity, expected_request_hash=request_hash(command) if exact else None)
        except NotFound:
            return None

    receipt = existing(command_id, exact=True)
    if receipt is None:
        # Keep historical receipt IDs and hashes available. New ORDER decisions also bind the
        # recovery grants at the Rust commit, so a concurrent revocation blocks acceptance.
        order = accept and plan["schema"].startswith("catechism-local-order-visit-plan/")
        if order:
            if calibrated is None:
                command_id = _id("accept-order-plan-v2", handle["generation"], inv, pin)
            else:
                command_id = _id("accept-qualified-order-v2", handle["generation"], inv, pin,
                                 hashlib.sha256(canonical_json(witness)).hexdigest())
            command["command_id"] = command_id
        committed = order and existing(command_id) is not None
        if not committed:
            if lookup:
                raise NotFound("No matching qualified ORDER acceptance receipt")
            row = episode.lab.entity(key)
            state = row["data"]
            require(state["session_id"] == handle["session_id"] and row["version"] == version,
                    "Investigation ownership or version changed")
            require(state["mode"] in ("exploration", "planning"), "Investigation already has an active execution mode")
            require(state["accepted_plan_sha256"] == (None if accept else pin),
                    "Expected a new investigation for acceptance, or this exact accepted plan for execution")
            if accept:
                calibration_plan.retain_plan(episode, handle, plan, pin, order=order)
        if order:
            selected = calibration_plan._binding(handle, pin, order=True)
            checks["scientific_grant:" + selected["grant_id"]] = 1
            if committed:
                require(calibration_plan._read(episode, handle, selected) == canonical_json(plan),
                        "Original ORDER plan grant is unavailable or differs")
        if calibrated is not None:
            from .catechism_investigator_qualification import locator_grants
            source_handle, source_plan = calibration_inputs
            checks.update(locator_grants(episode, handle, pin, source_handle, source_plan,
                                         command_id, prepare=not committed))
        receipt = (episode.lab.receipt(command_id, expected_request_hash=request_hash(command)) if committed
                   else episode.lab.execute(command))
    current = episode.lab.entity(key)
    result = {"receipt": receipt, "current_version": current["version"], "current_mode": current["data"]["mode"],
              "current_plan_sha256": current["data"]["accepted_plan_sha256"]}
    if calibrated is not None:
        result["calibration_selection"] = witness
    return result, checks


def _order_binding(path, *, initial, handle):
    """Accept the native grant commands' receipts or an explicit versioned selection."""
    record = json.loads(read_original(path, 16384))
    require(type(record) is dict, "Expected a JSON grant binding or receipt")
    if set(record) == {"grant_id", "grant_version", "sha256"}:
        return record
    require(record.get("investigation_id") == handle["investigation_id"], "Grant receipt belongs to a different investigation")
    require(type(record.get("creation_receipt")) is dict and type(record.get("grant_id")) is str
            and record["creation_receipt"].get("command_id") == record["grant_id"] and "packet_sha256" in record
            and (initial or "grant_version" in record),
            "Expected the original grant receipt")
    # The git-source bridge returns the original creation at version 1. The runtime
    # rechecks that version and the exact source bytes through authenticated reads.
    return {"grant_id": record["grant_id"], "grant_version": record.get("grant_version", 1),
            "sha256": record["packet_sha256"]}


def _dispatch(args, episode, handle):
    episode._check_handle(handle)
    episode._check_generation()
    order = args.protocol == "order"
    if args.action in ("claim-order-turn", "read-order-consumption", "prepare-order-request", "check-order-result",
                       "admit-order-worker", "read-order-worker", "read-order-start", "start-order-worker"):
        from . import catechism_order_operation as operation
        from . import order_visit_journal as journal
        from .backends.catechism_proposal import MAX_RECEIPT_BYTES
        require(order, "Select the ORDER protocol for its numerical worker")
        if args.action == "read-order-consumption":
            item = journal.item_id(handle, args.plan_sha256, args.phase)
            return episode.lab.order_consumption(handle["session_id"], handle["investigation_id"], item)
        if args.action in ("read-order-worker", "read-order-start", "start-order-worker"):
            from . import catechism_order_execution
            action = {"read-order-worker": catechism_order_execution.progress,
                      "read-order-start": catechism_order_execution.start_enrollment,
                      "start-order-worker": catechism_order_execution.start_worker}[args.action]
            return action(episode, handle, expected_plan_sha256=args.plan_sha256, phase=args.phase)
        raw = calibration_plan.open_accepted_plan(episode, handle, expected_sha256=args.plan_sha256, order=True)
        options = dict(plan=json.loads(raw), expected_plan_sha256=args.plan_sha256, phase=args.phase)
        if args.action == "claim-order-turn":
            check = _order_binding(args.check, initial=False, handle=handle) if args.check is not None else None
            return operation.claim_turn(episode, handle, **options, check=check)
        if args.action == "admit-order-worker":
            from . import catechism_order_execution
            return catechism_order_execution.admit_and_claim(episode, handle, **options, budget_id=args.budget_id,
                        maximum_reservation_nano_usd=args.maximum_reservation_nano_usd)
        if args.action == "prepare-order-request":
            return operation.prepare_turn(episode, handle, **options)
        return operation.verify_turn(episode, handle, **options, expected_request_sha256=args.request_sha256,
                                     result=read_original(args.result, MAX_RECEIPT_BYTES))
    if args.action == "make-mounted-order-plan":
        from .catechism_mounted_qualification import make_plan
        require(order, "Select the ORDER protocol for a mounted investigator")
        memo = _order_binding(args.source, initial=True, handle=handle)
        source = json.loads(read_original(args.calibration_handle, 16384))
        return canonical_json(make_plan(episode, handle, memo, source, args.mounted_attempt))
    if args.action == "open-teaching-proposal":
        from .catechism_teaching_return import reopen
        from .catechism_teaching_inputs import stage

        require(order, "Select the ORDER investigation protocol for its teaching proposal")
        prepared = reopen(episode, handle, args.record_id)
        if args.inputs is not None:
            prepared["staging"] = stage(episode, handle, prepared, args.inputs)
        return prepared
    if args.action in ("make-training-operation", "open-training-operation") or hasattr(args, "operation"):
        from . import catechism_learning_operation as learning
        require(order, "Select the ORDER protocol for its learning operation")
        if args.action == "open-training-operation":
            return learning.open_operation(episode, handle, args.execution_id)
        if args.action == "make-training-operation":
            return canonical_json(learning.prepare(episode, handle, args.inputs, selection_sha256=args.selection_sha256,
                                                  plan_sha256=args.plan_sha256, budget_id=args.budget_id))
        raw = read_original(args.operation, 1024**2)
        require(hashlib.sha256(raw).hexdigest() == args.operation_sha256, "Learning operation file differs")
        operation = learning.LearningOperation(episode, handle, json.loads(raw), args.operation_sha256)
        if args.action == "make-training-config":
            return canonical_json(operation.configuration(args.parent, args.inputs, args.output_directory))
        if args.action == "admit-training":
            return operation.admit()
        if args.action == "start-training":
            return operation.start(args.config_sha256)
        if args.action == "reconcile-training":
            return operation.reconcile(args.config_sha256)
        if args.action == "settle-training":
            return operation.settle(args.expected_version)
        if args.action == "training-proof":
            return operation.proof()
        if args.action == "training-decision":
            return operation.decision()
        return operation.status()
    protocol = selected_protocol(order=order, decoder=getattr(args, "decoder", "uncached-v1"))
    if args.action in ("inspect-input", "publish-turn", "read-interpretation", "prepare-teaching") or getattr(args, "check", None):
        require(order, "This operation requires the ORDER investigation protocol")
    if hasattr(args, "phase"):
        require(args.phase in protocol.PHASES, "Unknown phase for the selected investigation protocol")
    if args.action in ("enroll-generated", "make-plan"):
        row = episode.lab.entity("investigation:" + handle["investigation_id"])
        require(row["data"]["session_id"] == handle["session_id"], "Investigation belongs to another session")
        if args.action == "enroll-generated":
            require(not order, "ORDER uses a previously granted memo")
            raw = generated_source(args.seed)
            return _grant(episode, handle, "calibration-readings", raw, hashlib.sha256(raw).hexdigest())
        limits = dict(max_new_tokens=args.max_new_tokens, stop_token_ids=args.stop_token,
                      timeout_seconds=args.timeout_seconds, memory_mib=args.memory_mib)
        if order:
            source = _order_binding(args.source, initial=True, handle=handle)
            plan = protocol.make_plan(episode, handle, args.parent, source, prompt_format=args.prompt_format, **limits)
        else:
            source = json.loads(read_original(args.source, 4096))
            plan = protocol.make_plan(handle, args.parent, source, prompt_format=args.prompt_format, **limits)
        episode.read_evidence(handle, source["grant_id"], grant_version=source["grant_version"],
                              expected_sha256=source["sha256"])
        return canonical_json(plan)
    if args.action == "open-accepted-plan":
        return calibration_plan.open_accepted_plan(episode, handle, expected_sha256=args.plan_sha256, order=order)
    if args.action == "run-calibration":
        require(not order, "run-calibration requires the calibration protocol")
    if args.plan is None:
        require(args.action in ("lookup", "read-stage", "read-qualified-plan", "run-calibration", "enter-execution"),
                "Supply the reviewed plan file and SHA-256")
        raw = calibration_plan.open_accepted_plan(episode, handle, expected_sha256=args.plan_sha256, order=order)
        plan_sha256 = hashlib.sha256(raw).hexdigest()
    else:
        raw = read_original(args.plan, 1024 * 1024)
        plan_sha256 = args.plan_sha256
        require(hashlib.sha256(raw).hexdigest() == plan_sha256, "Plan file differs from the reviewed SHA-256")
    plan = json.loads(raw)
    require(type(plan) is dict and canonical_json(plan) == raw, "Expected the original canonical plan bytes")
    protocol = selected_protocol(order=order, plan=plan)
    if args.action in ("accept-qualified-plan", "read-qualified-plan"):
        from .catechism_investigator_qualification import recover_selection, selection

        read_head = episode.lab.info()["head"] if args.action == "read-qualified-plan" else None
        require(order, "Qualified acceptance selects the first ORDER investigation")
        supplied = (args.calibration_handle, args.calibration_plan, args.calibration_plan_sha256)
        if args.mounted_attempt is not None:
            from .catechism_mounted_qualification import qualify
            require(args.calibration_handle is not None and args.calibration_plan_sha256 is None
                    and type(args.expected_version) is int, "Supply the mounted attempt, source handle and decision version together")
            cal_handle = json.loads(read_original(args.calibration_handle, 16384))
            calibrated, attempt = qualify(episode, handle, plan, plan_sha256, cal_handle, args.mounted_attempt)
            version, inputs = args.expected_version, (cal_handle, attempt)
        elif args.action == "read-qualified-plan" and not any(supplied):
            calibrated, version, inputs = recover_selection(episode, handle, plan, plan_sha256)
            require(args.expected_version in (None, version), "Different original acceptance version")
        else:
            require(all(supplied) and type(args.expected_version) is int,
                    "Supply all original calibration arguments and acceptance version or omit them together")
            cal_raw = read_original(args.calibration_plan, 1024 * 1024)
            cal_plan = json.loads(cal_raw)
            require(hashlib.sha256(cal_raw).hexdigest() == args.calibration_plan_sha256
                    and canonical_json(cal_plan) == cal_raw, "Calibration plan differs from its original bytes")
            cal_handle = json.loads(read_original(args.calibration_handle, 16384))
            inputs = (cal_handle, cal_plan)
            calibrated = selection(episode, handle, plan, plan_sha256, cal_handle, cal_plan,
                                   args.calibration_plan_sha256)
            version = args.expected_version
        result = _admit(episode, handle, plan, plan_sha256, args.action, version, protocol=protocol,
                        calibrated=calibrated, calibration_inputs=inputs)
        if read_head is not None and episode.lab.info()["head"] != read_head:
            raise Conflict("Lab changed while reading the qualified ORDER acceptance")
        return result
    if args.action in ("accept-plan", "enter-execution"):
        return _admit(episode, handle, plan, plan_sha256, args.action, args.expected_version, protocol=protocol)
    options = {"plan": plan, "expected_plan_sha256": plan_sha256}
    if args.action == "prepare-teaching":
        from .catechism_order_teaching import prepare
        protocol_raw = read_original(args.development, 2 * 1024**2)
        require(hashlib.sha256(protocol_raw).hexdigest() == args.development_sha256,
                "Development file differs from its frozen byte digest")
        if args.inputs is not None:
            require(not args.development.resolve().is_relative_to(args.inputs.resolve()),
                    "Keep development material outside the training input directory")
        prepared = prepare(episode, handle, **options, proposal=json.loads(read_original(args.proposal, 1024**2)),
                           protocol=json.loads(protocol_raw), expected_protocol_sha256=args.development_sha256)
        if args.inputs is not None:
            from .catechism_teaching_inputs import stage
            prepared["staging"] = stage(episode, handle, prepared, args.inputs)
        return prepared
    if getattr(args, "check", None):
        require(args.action == "lookup" or getattr(args, "phase", None) == "revision",
                "Only the ORDER revision can select a comparison result")
        options["check"] = _order_binding(args.check, initial=False, handle=handle)
    if args.action in ("publish-turn", "read-interpretation"):
        from .catechism_order_records import interpretation_record
        return interpretation_record(episode, handle, phase=args.phase, publish=args.action == "publish-turn", **options)
    if args.action == "inspect-input":
        return protocol.inspect_input(episode, handle, **options, phase=args.phase, parent=args.parent)
    if args.action == "run-calibration":
        view = protocol.lookup(episode, handle, **options)
        for phase in ("request", "measurement", "withheld", "revision"):
            if view["outcome"].startswith("request_"):
                break
            status = view["stages"][phase]["status"]
            if status == "returned":
                continue
            if status not in ("not_started", "queued", "prepared"):
                raise Conflict(f"Calibration phase {phase} is {status}; reconcile its original attempt")
            protocol.run_stage(episode, handle, **options, phase=phase, workdir=args.workdir, parent=args.parent)
            view = protocol.lookup(episode, handle, **options)
        return view
    if args.action == "lookup":
        return protocol.lookup(episode, handle, **options)
    if args.action == "read-stage":
        return protocol.read_stage(episode, handle, **options, phase=args.phase)
    if args.action == "collect-stage":
        if order:
            from . import catechism_order_operation as operation
            from . import order_visit_journal as journal
            item = journal.item_id(handle, plan_sha256, args.phase)
            try:
                ownership = episode.lab.order_consumption(handle["session_id"], handle["investigation_id"], item)
            except NotFound:
                pass  # Earlier local releases perform their original receipt check in collect_stage.
            else:
                if ownership["consume_id"] == operation.supervised_claim_id(item):
                    raise Conflict("This supervised turn requires the verified result of its physical worker")
        return protocol.collect_stage(episode, handle, **options, phase=args.phase, workdir=args.workdir)
    return protocol.run_stage(episode, handle, **options, phase=args.phase, workdir=args.workdir, parent=args.parent)


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        thread = os.environ.get("CODEX_THREAD_ID")
        require(thread, "Open this command from its originating Codex chat")
        lab = RustLabClient(args.url, token=_read_token(args.token_file))
        episode = CodexEpisodeClient(lab, generation=args.generation, host=args.host_id, thread=thread)
        result = _dispatch(args, episode, json.loads(read_original(args.handle, 8192)))
        if isinstance(result, bytes):
            sys.stdout.buffer.write(result)
        else:
            print(json.dumps(result, ensure_ascii=False))
    except UncertainOutcome as exc:
        parser.exit(2, f"Outcome uncertain. Look up command {exc.command_id} with request hash {exc.request_hash}.\n")
    except (ValueError, OSError, RustLabError) as exc:
        parser.exit(1, f"{type(exc).__name__}: {exc}\n")


if __name__ == "__main__":
    main()
