"""Supervised Codex intake and readback using the existing Rust episode service.

The trusted IDE bridge supplies an origin and selected visible question. A handle
is a locator, never a credential. Keep the owner client outside investigator tools.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import catechism_capture
from .catechism_origin import _id, _name, session_id
from .catechism_git import git_source_coverage, git_source_grant, git_source_packet
from .rust_client_v1 import (
    Conflict, NotFound, ProtocolError, RustLabClient, RustLabError, UncertainOutcome,
    canonical_bytes, director_message_topic_policy, request_hash,
)


def _workbench_origin(value: str) -> str:
    """Validate an operator-supplied browser origin locally, without resolving the host."""
    message = "Expected a bare HTTPS workbench origin or HTTP loopback origin, optionally with a port"
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except (ValueError, UnicodeError):
        raise ValueError(message) from None
    if not host or parsed.scheme not in ("http", "https") or port == 0 or "%" in host:
        raise ValueError(message)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(host) > 253 or not all(re.fullmatch(label, part) for part in host.split(".")):
            raise ValueError(message) from None
    if parsed.scheme == "http" and host != "localhost" and not (address and address.is_loopback):
        raise ValueError(message)
    authority = f"[{host}]" if address and address.version == 6 else host
    if port is not None:
        authority += f":{port}"
    origin = f"{parsed.scheme}://{authority}"
    if not value.isascii() or origin != value.removesuffix("/").lower():
        raise ValueError(message)
    return origin


class CodexEpisodeClient:
    """The caller owns the connection to one authenticated authority generation."""

    def __init__(self, lab: RustLabClient, *, generation: str, host: str, thread: str):
        self.lab = lab
        self.session = session_id(generation, host, thread)
        self.generation = generation
        self.host = host

    def _check_generation(self):
        if self.lab.info().get("generation") != self.generation:
            raise ValueError("Connected lab generation differs from the attachment")

    def _attachment(self):
        return {"schema_version": 2, "type": "session.create",
                "command_id": self.session, "payload": {"session_id": self.session}}

    def attach_chat(self):
        self._check_generation()
        return self.lab.execute(self._attachment())

    def lookup_attachment(self):
        """Find the original chat attachment after a disconnect, using reads only."""
        self._check_generation()
        return self.lab.receipt(self.session, expected_request_hash=request_hash(self._attachment()))

    def _question(self, item: str, question: str):
        investigation = _id("investigation", self.session, _name(item))
        return self._question_by_id(investigation, question)

    def _question_by_id(self, investigation: str, question: str):
        return {"schema_version": 2, "type": "investigation.create", "command_id": investigation,
                "payload": {"session_id": self.session, "investigation_id": investigation,
                            "question": question}}

    def investigate(self, item: str, question: str):
        """Open an exploration from an explicitly selected item. Authorizes no work."""
        self._check_generation()
        command = self._question(item, question)
        receipt = self.lab.execute(command)
        return {"handle": self.handle(item), "receipt": receipt}

    def lookup_question(self, item: str, question: str):
        """Recover a possibly committed question by its original content, without sending."""
        self._check_generation()
        command = self._question(item, question)
        receipt = self.lab.receipt(command["command_id"], expected_request_hash=request_hash(command))
        return {"handle": self.handle(item), "receipt": receipt}

    def handle(self, item: str):
        return {"schema": "catechism-codex-episode/1", "generation": self.generation,
                "session_id": self.session, "origin_item": _name(item),
                "investigation_id": _id("investigation", self.session, item)}

    def _check_handle(self, handle: dict):
        if type(handle) is not dict or self.handle(handle.get("origin_item")) != handle:
            raise ValueError("Episode locator differs from the originating chat or generation")

    def list_investigations(self, *, limit=20, after=None, expected_head=None):
        page = self.lab.session_investigations(self.session, limit=limit, after=after, expected_head=expected_head)
        if page["generation"] != self.generation:
            raise ValueError("Investigation directory returned from another authority generation")
        return page

    def list_messages(self, view, *, investigation_id=None, after=0, snapshot=None, limit=100,
                      latest=False, before=None):
        """Read one view of the originating chat's recorded message history."""
        page = self.lab.message_history(self.session, view, investigation_id=investigation_id,
                                        after=after, snapshot=snapshot, limit=limit, latest=latest, before=before)
        if page["generation"] != self.generation:
            raise ValueError("Message history returned from another authority generation")
        return page

    def read_message_topic(self, message_id, *, command_id=None):
        topic = self.lab.message_topic(self.session, message_id, command_id=command_id)
        if topic["generation"] != self.generation:
            raise ValueError("Message topic returned from another authority generation")
        return topic

    def read_director_proposal(self, investigation_id, batch_id, call_index):
        return self.lab.director_proposal(self.session, investigation_id, batch_id, call_index, generation=self.generation)

    def grant_selected_item(self, handle, *, item_id, role, text):
        return catechism_capture.selected_item(self, handle, item_id=item_id, role=role, text=text)

    def lookup_selected_item(self, handle, *, item_id, role, text):
        return catechism_capture.selected_item(self, handle, item_id=item_id, role=role, text=text, lookup=True)

    def capture_page(self, handle, page):
        return catechism_capture.capture(self, handle, page, lookup=False)

    def lookup_capture_page(self, handle, page):
        return catechism_capture.capture(self, handle, page, lookup=True)

    def capture_status(self, handle):
        return catechism_capture.status(self, handle)

    def read_capture_page(self, handle, cursor):
        return catechism_capture.read_page(self, handle, cursor)

    def _source_grant(self, handle, digest):
        self._check_handle(handle)
        self._check_generation()
        if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Expected the source packet SHA-256")
        investigation = handle["investigation_id"]
        if self.lab.entity("investigation:" + investigation)["data"]["session_id"] != self.session:
            raise ValueError("Investigation belongs to a different session")
        return git_source_grant(investigation, digest)

    def lookup_git_source(self, handle, digest):
        """Recover the original grant receipt without a checkout or a new grant."""
        command = self._source_grant(handle, digest)
        expected = hashlib.sha256(canonical_bytes(command)).hexdigest()
        return self.lab.receipt(command["command_id"], expected_request_hash=expected)

    def grant_git_source(self, handle, *, repository, inventory, inventory_sha256, path, include_commit_dates=False):
        self._check_handle(handle)
        packet = git_source_packet(repository, inventory, inventory_sha256, path, include_commit_dates=include_commit_dates)
        digest = hashlib.sha256(packet).hexdigest()
        command = self._source_grant(handle, digest)
        grant = command["command_id"]
        expected = hashlib.sha256(canonical_bytes(command)).hexdigest()
        try:
            receipt = self.lab.receipt(grant, expected_request_hash=expected)
        except NotFound:
            self.lab.retain_artifact(packet, expected_sha256=digest)
            receipt = self.lab.execute_scientific_grant(command)
        return {"investigation_id": handle["investigation_id"], "grant_id": grant, "packet_sha256": digest,
                "source_sha256": json.loads(packet)["source_sha256"], "creation_receipt": receipt}

    def _context(self, handle, grant_ids, excluded_grant_ids, route, max_output_tokens, max_source_bytes, *,
                 lookup, offer_message_topic):
        self._check_handle(handle)
        self._check_generation()
        if (type(offer_message_topic) is not bool
                or not isinstance(grant_ids, (tuple, list)) or not isinstance(excluded_grant_ids, (tuple, list))
                or len(grant_ids) + len(excluded_grant_ids) > 64
                or route not in ("anthropic_direct", "openrouter_inferencenet")
                or type(max_output_tokens) is not int or not 1 <= max_output_tokens <= 65_536
                or type(max_source_bytes) is not int or not 1 <= max_source_bytes <= 1_048_576):
            raise ValueError("Invalid context selection or limits")
        grants = [_name(grant) for grant in grant_ids]
        excluded = [_name(grant) for grant in excluded_grant_ids]
        inventory = grants + excluded
        if len(set(inventory)) != len(inventory):
            raise ValueError("Select or exclude each grant only once")
        investigation = handle["investigation_id"]
        investigation_data = self.lab.entity("investigation:" + investigation)["data"]
        if investigation_data["session_id"] != self.session:
            raise ValueError("Investigation belongs to a different session")
        question = investigation_data["question"]
        self.lookup_question(handle["origin_item"], question)
        grant_versions = {}
        size = len(question.encode("utf-8"))
        for grant in inventory:
            key = "scientific_grant:" + grant
            row = self.lab.entity(key)
            data = row["data"]
            if data["grant_id"] != grant or data["investigation_id"] != investigation or data["active"] is not True:
                raise Conflict("Source grant is inactive or belongs to another investigation")
            grant_versions[grant] = row["version"]
            if grant in grants:
                if data.get("provider_disclosure") is False:
                    raise Conflict("Selected source is restricted to local evidence")
                size += data["size_bytes"]
        if size > max_source_bytes:
            raise ValueError("Selected question and complete sources exceed the context byte limit")
        # The native wire includes the message ID. A new grant version must produce a distinct
        # request original, because the old request digest retains its original access requirements.
        source_decision = hashlib.sha256(canonical_bytes(grant_versions)).hexdigest()
        message = _id("question-message", investigation, source_decision)
        append = {"schema_version": 2, "command_id": message, "type": "message.append",
                  "payload": {"message_id": message, "session_id": self.session, "content": question}}
        selected = ["grant:" + grant for grant in grants]
        policy = {"investigation_id": investigation, "message_ids": [message], "inventory_grant_ids": inventory,
                  "include_scientific_head": False, "route": route, "max_output_tokens": max_output_tokens,
                  "max_source_bytes": max_source_bytes, "ordered_ids": selected, "pinned_ids": selected,
                  "excluded_ids": ["grant:" + grant for grant in excluded]}
        if offer_message_topic:
            policy["tool_policy"] = director_message_topic_policy()
        context = _id("context", hashlib.sha256(canonical_bytes(policy)).hexdigest())
        policy["context_id"] = context
        versions = {"scientific_grant:" + grant: version for grant, version in grant_versions.items()}
        versions.update({"message:" + message: 1, "research_context:" + context: 0})

        try:
            self.lab.receipt(message, expected_request_hash=request_hash(append))
        except NotFound:
            if lookup:
                raise
            self.lab.execute(append)
        retain = {"schema_version": 2, "command_id": context, "expected_head": None,
                  "type": "context.retain", "preconditions": versions, "payload": policy}
        digest = hashlib.sha256(canonical_bytes(retain)).hexdigest()
        try:
            receipt = self.lab.receipt(context, expected_request_hash=digest)
        except NotFound:
            if lookup:
                raise
            receipt = self.lab.retain_context(retain)
        # The native inspector rechecks current grants against the frozen binding after commit or recovery.
        view = self.lab.context(context)
        if view["context"]["data"].get("policy") != policy:
            raise ProtocolError("Returned context differs from the selected unsent request")
        result = {"investigation_id": investigation, "message_id": message, "context_id": context,
                  "grant_ids": grants, "grant_versions": grant_versions, "creation_receipt": receipt,
                  "delivery": view["delivery"]}
        if excluded:
            result["excluded_grant_ids"] = excluded
        return result

    def prepare_context(self, handle, *, grant_ids, route, excluded_grant_ids=(), max_output_tokens=512,
                        max_source_bytes=1_048_576, offer_message_topic=False):
        """Retain the question, ordered sources and explicit exclusions for an unsent request."""
        return self._context(handle, grant_ids, excluded_grant_ids, route, max_output_tokens, max_source_bytes,
                             lookup=False, offer_message_topic=offer_message_topic)

    def lookup_context(self, handle, *, grant_ids, route, excluded_grant_ids=(), max_output_tokens=512,
                       max_source_bytes=1_048_576, offer_message_topic=False):
        """Recover an already retained and currently accessible request using reads only."""
        return self._context(handle, grant_ids, excluded_grant_ids, route, max_output_tokens, max_source_bytes,
                             lookup=True, offer_message_topic=offer_message_topic)

    def list_contexts(self, investigation_id, *, limit=32, before_sequence=None, expected_head=None):
        return self.lab.episode_contexts(self.session, investigation_id, generation=self.generation,
                                         limit=limit, before_sequence=before_sequence, expected_head=expected_head)

    def inspect_context(self, handle, context_id):
        """Read the verified original request and manifest for one context in this episode."""
        self._check_handle(handle)
        return self.inspect_selected_context(handle["investigation_id"], context_id)

    def inspect_selected_context(self, investigation_id, context_id):
        try:
            return self.lab.episode_context(self.session, investigation_id, context_id, generation=self.generation)
        except NotFound:
            raise NotFound("Context is unavailable in this episode or belongs to another investigation") from None

    def read_evidence(self, handle, grant_id, *, grant_version=None, expected_sha256=None):
        """Read a granted source or result in the originating chat without preparing a request."""
        self._check_handle(handle)
        self._check_generation()
        return self._read_granted_evidence(handle["investigation_id"], grant_id, grant_version, expected_sha256)

    def read_selected_evidence(self, investigation_id, grant_id, *, grant_version=None, expected_sha256=None):
        self.reopen_selected(investigation_id)
        return self._read_granted_evidence(investigation_id, grant_id, grant_version, expected_sha256)

    def _read_granted_evidence(self, investigation, grant_id, grant_version, expected_sha256):
        grant = _name(grant_id)
        row = self.lab.entity("scientific_grant:" + grant)
        data = row["data"]
        if data["investigation_id"] != investigation or data["grant_id"] != grant or data["active"] is not True:
            raise Conflict("Source grant is inactive or belongs to another investigation")
        if grant_version is not None and (type(grant_version) is not int or grant_version != row["version"]):
            raise Conflict("Source grant version differs from the selected receipt")
        if expected_sha256 is not None and data["artifact_sha256"] != expected_sha256:
            raise Conflict("Source digest differs from the selected receipt")
        return self.lab.read_episode_evidence(self.session, investigation, grant, grant_version=row["version"],
                                              generation=self.generation, expected_sha256=data["artifact_sha256"],
                                              expected_size_bytes=data["size_bytes"])

    def reopen(self, handle: dict):
        self._check_handle(handle)
        return self._return_investigation(handle["investigation_id"])

    def reopen_selected(self, investigation_id: str):
        """Read a Codex investigation by its native identity without reconstructing an origin item."""
        if not isinstance(investigation_id, str) or not re.fullmatch(r"cx-investigation-[0-9a-f]{64}", investigation_id):
            raise ValueError("Expected a Codex investigation ID from the session directory")
        return self._return_investigation(investigation_id)

    def workbench_link(self, investigation_id: str, *, execution_id: str | None = None,
                       workbench_origin: str | None = None, checkpoint_evidence: bool = False) -> str:
        """Link to the current investigation or one of its verified executions."""
        origin = "" if workbench_origin is None else _workbench_origin(workbench_origin)
        if execution_id is not None:
            _name(execution_id)
            if checkpoint_evidence:
                raise ValueError("Select either an execution or checkpoint evidence")
        self.reopen_selected(investigation_id)
        link = (f"{origin}/rust-conversation/#episode=1&generation={self.generation}"
                f"&session={self.session}&investigation={investigation_id}")
        if checkpoint_evidence:
            return f"{link}&view=checkpoints"
        if execution_id is None:
            return link
        progress = self.lab.episode_execution_progress(self.session, investigation_id, execution_id)
        if progress["generation"] != self.generation:
            raise Conflict("Execution belongs to a different lab generation")
        return f"{link}&execution={execution_id}"

    def _return_investigation(self, investigation_id):
        view = self.lab.episode_return(self.session, investigation_id)
        if view.get("generation") != self.generation:
            raise ValueError("Episode returned from another authority generation")
        question = view["episode"]["investigation"]["data"]["question"]
        self.lab.receipt(investigation_id, expected_request_hash=request_hash(self._question_by_id(investigation_id, question)))
        source = view.get("source_record")
        if source is not None:
            body = source["document_json"].encode("utf-8")
            reference = source["record"]["data"]["document"]
            if len(body) != reference["size_bytes"] or hashlib.sha256(body).hexdigest() != reference["sha256"]:
                raise ValueError("Returned scientific document failed verification")
        return view


_SCORING_CASES = ("primary", "companion")
_PROTOCOL_COMMANDS = ("register-score-protocol", "lookup-score-protocol")
_CHILD_CHECK_COMMANDS = ("prepare-child-followthrough", "verify-child-followthrough", "retain-child-followthrough")
_CASE_READ_COMMANDS = ("read-scoring-request", "read-score-original", "read-retrieval-comparison", *_CHILD_CHECK_COMMANDS)
_SCORE_COMMANDS = {
    "register-score-protocol": "Commit the curator's scoring plan for both cases",
    "lookup-score-protocol": "Verify the original scoring plan receipt",
    "read-scoring-request": "Write one verified blind scoring request to stdout",
    "commit-blind-scores": "Commit the two original scorer reports together",
    "lookup-blind-scores": "Verify the retained joint score receipt",
    "read-score-original": "Write one verified original private score report to stdout",
    "read-retrieval-comparison": "Read the two original parent outputs after both blind reports are committed",
    "read-scored-comparison": "Attribute both committed judgments to the models",
    "prepare-child-followthrough": "Read the adopted child’s next prompt with its complete supervised result",
    "verify-child-followthrough": "Check a returned child response against the case, result and model",
    "retain-child-followthrough": "Save the verified reply and a check reference in the child’s investigation",
}


def _add_scoring_commands(commands):
    for name, description in _SCORE_COMMANDS.items():
        sub = commands.add_parser(name, help=description)
        sub.add_argument("--plan", type=Path, required=True, help="Curator's private scoring plan")
        sub.add_argument("--plan-sha256", required=True)
        sub.add_argument("--reservation", type=Path, help="Public two-case commitment to check against the plan")
        if name in _PROTOCOL_COMMANDS:
            continue
        for case in _SCORING_CASES:
            sub.add_argument(f"--{case}-directory", type=Path, required=True)
            sub.add_argument(f"--{case}-manifest-sha256", required=True)
            sub.add_argument(f"--{case}-head", required=True, help="Original head under which this cohort ran")
            if name not in _CASE_READ_COMMANDS:
                sub.add_argument(f"--{case}-report", type=Path, required=name == "commit-blind-scores")
                sub.add_argument(f"--{case}-report-sha256", required=name == "commit-blind-scores")
        if name in _CHILD_CHECK_COMMANDS:
            sub.add_argument("--result-grant", required=True)
            sub.add_argument("--result-version", required=True, type=int)
            sub.add_argument("--result-sha256", required=True)
            sub.add_argument("--result-size", required=True, type=int)
            if name in ("verify-child-followthrough", "retain-child-followthrough"):
                sub.add_argument("--response", required=True, type=Path)
                sub.add_argument("--response-sha256", required=True)
        if name in _CASE_READ_COMMANDS:
            sub.add_argument("--case", choices=_SCORING_CASES, required=True)


def _run_scoring_command(args, episode, handle):
    from .backends.catechism_adapter_learn import read_original
    from . import catechism_scoring_protocol as protocol

    plan = {"plan": read_original(args.plan, 64 * 1024), "expected_plan_sha256": args.plan_sha256}
    reservation = read_original(args.reservation, 4096) if args.reservation is not None else None
    if args.action in _PROTOCOL_COMMANDS:
        step = protocol.register_protocol if args.action == "register-score-protocol" else protocol.lookup_protocol
        return step(episode, handle, **plan, reservation=reservation)

    if reservation is not None:
        protocol.parse_plan(**plan, reservation=reservation)

    from . import catechism_scoring as scoring

    cohorts = {case: {"directory": getattr(args, f"{case}_directory"),
                      "expected_manifest_sha256": getattr(args, f"{case}_manifest_sha256"),
                      "expected_head": getattr(args, f"{case}_head")} for case in _SCORING_CASES}
    if args.action in _CHILD_CHECK_COMMANDS:
        from .catechism_followthrough import child_followthrough
        result = dict(grant_id=args.result_grant, version=args.result_version,
                      sha256=args.result_sha256, size_bytes=args.result_size)
        response = {}
        if args.action in ("verify-child-followthrough", "retain-child-followthrough"):
            from .backends.catechism_proposal import MAX_RECEIPT_BYTES
            response = dict(response=read_original(args.response, MAX_RECEIPT_BYTES), expected_response_sha256=args.response_sha256)
        if args.action == "retain-child-followthrough":
            from .catechism_child_record import retain
            return retain(episode, handle, **plan, cohorts=cohorts, case=args.case, result_grant=result, **response)
        return child_followthrough(episode, handle, **plan, cohorts=cohorts, case=args.case, result_grant=result, **response)
    if args.action in _CASE_READ_COMMANDS:
        read_case = {"read-scoring-request": scoring.read_request, "read-score-original": scoring.read_original_report,
                     "read-retrieval-comparison": scoring.read_retrieval_comparison}[args.action]
        return read_case(episode, handle, **plan, cohorts=cohorts, case=args.case)
    report_paths = {case: getattr(args, f"{case}_report") for case in _SCORING_CASES}
    report_pins = {case: getattr(args, f"{case}_report_sha256") for case in _SCORING_CASES}
    reports = None
    pins = None
    supplied = [value is not None for value in (*report_paths.values(), *report_pins.values())]
    if any(supplied):
        if not all(supplied):
            raise ValueError("Supply both original reports and both SHA-256 digests together")
        reports = {case: read_original(path, 256 * 1024) for case, path in report_paths.items()}
        pins = report_pins
    step = {"commit-blind-scores": scoring.commit_scores, "lookup-blind-scores": scoring.lookup_scores,
            "read-scored-comparison": scoring.read_comparison}[args.action]
    result = step(episode, handle, **plan, cohorts=cohorts, reports=reports, report_sha256s=pins)
    return scoring.comparison_json(result) if args.action == "read-scored-comparison" else result


def _unique_fields(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("Duplicate JSON field in the supplied capture page")
    return values


def main(argv=None):
    from .draining_service import _read_token

    parser = argparse.ArgumentParser(description="Attach, open or reopen a Codex research episode")
    parser.add_argument("--url", required=True, help="Authenticated loopback lab or SSH tunnel")
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--host-id", required=True, help="Stable Codex desktop host ID")
    commands = parser.add_subparsers(dest="action", required=True)
    _add_scoring_commands(commands)
    proposal = commands.add_parser("retain-calibration-plan", help="Record the selected generated investigation in Exploration")
    proposal.add_argument("--directory", required=True, type=Path, help="Directory containing the three selected JSON inputs")
    proposal.add_argument("--budget-id", required=True)
    proposal.add_argument("--plan-sha256", required=True, help="Previously selected coordinator plan digest")
    operation = commands.add_parser("cloud-calibration", help="Read the selected stage or perform one explicitly chosen calibration action")
    operation.add_argument("--investigation-id", required=True)
    operation.add_argument("--attempt-id", required=True)
    operation.add_argument("step", choices=("list-preparation", "submit-command", "claim-command", "consume-command",
        "preparation", "source-observation", "admission", "challenge", "start", "journal-read", "observation", "collection"))
    mounted = commands.add_parser("read-mounted-calibration", help="Inspect the two mounted Qwen workers and their collected result")
    mounted.add_argument("--investigation-id", required=True)
    mounted.add_argument("--tokenizer", type=Path, help="Pinned public tokenizer.json for scientific verification")
    export = commands.add_parser("export-mounted-calibration", help="Read both verified generated outputs for the same authority")
    export.add_argument("--investigation-id", required=True)
    export.add_argument("--tokenizer", required=True, type=Path)
    retain = commands.add_parser("retain-mounted-calibration", help="Retain both outputs as owner-only evidence on the original ledger")
    retain.add_argument("--originals", required=True, type=Path)
    retain.add_argument("--tokenizer", required=True, type=Path)
    stored = commands.add_parser("read-retained-mounted-calibration", help="Reverify the evidence using the source handle on stdin")
    stored.add_argument("--attempt-id", required=True)
    proposal_read = commands.add_parser("read-calibration-plan", help="Read the original plan and inputs for the handle on stdin")
    proposal_read.add_argument("--plan-sha256", required=True)
    commands.add_parser("attach-chat")
    commands.add_parser("lookup-attachment", help="Read the original chat attachment receipt")
    directory = commands.add_parser("list-investigations", help="Find investigations in the originating chat")
    directory.add_argument("--limit", type=int, default=20)
    directory.add_argument("--after", help="Continue from a previous page's next_cursor")
    directory.add_argument("--expected-head", help="Required when continuing to a later page")
    messages = commands.add_parser("list-messages", help="Read messages by their recorded destination in this chat")
    target = messages.add_mutually_exclusive_group(required=True)
    target.add_argument("--investigation-id", help="Read messages routed to this investigation")
    target.add_argument("--general", dest="message_view", action="store_const", const="general",
                        help="Read messages recorded with general conversation as their destination")
    target.add_argument("--without-recorded-routing", dest="message_view", action="store_const", const="legacy",
                        help="Read messages whose destination was never recorded")
    messages.add_argument("--limit", type=int, default=100)
    position = messages.add_mutually_exclusive_group()
    position.add_argument("--after", type=int, default=0, help="Continue forward from next_cursor")
    position.add_argument("--latest", action="store_true", help="Open the latest page of matching messages")
    position.add_argument("--before", type=int, help="Read the preceding page from previous_cursor")
    messages.add_argument("--snapshot", help="Use the previous page's snapshot when continuing")
    topic = commands.add_parser("read-message-topic", help="Read an account label and its source in this chat")
    topic.add_argument("--message-id", required=True)
    topic.add_argument("--command-id", help="Read the exact revision identified by its recording command")
    proposal = commands.add_parser("read-director-proposal", help="Inspect a collected and resolved topic suggestion in this episode")
    proposal.add_argument("--investigation-id", required=True)
    proposal.add_argument("--batch-id", required=True)
    proposal.add_argument("--call-index", type=int, required=True, help="Zero-based index of the owned tool call")
    link = commands.add_parser("workbench-link", help="Print a workbench link for a verified investigation")
    link.add_argument("--investigation-id", required=True)
    view = link.add_mutually_exclusive_group()
    view.add_argument("--execution-id", help="Open this execution within the selected investigation")
    view.add_argument("--checkpoint-evidence", action="store_true",
                      help="Open the checkpoint reader with access to this investigation only")
    link.add_argument("--workbench-origin", help="Trusted bare workbench origin for a clickable absolute link")
    for name in ("record-check-roles", "read-check-roles"):
        sub = commands.add_parser(name, help="Record or read the reported participants in an admitted ORDER comparison")
        sub.add_argument("--investigation-id", help="Select an investigation from this chat, or pass its saved handle on stdin")
        sub.add_argument("--check-sha256", required=True, help="Hash of the exact admitted comparison")
        if name == "record-check-roles":
            for role in ("proposer", "authorizer", "executor"):
                sub.add_argument("--" + role, help="Known actor or identifying episode reference; omit if unknown")
    start = commands.add_parser("investigate", help="Read the selected question from stdin")
    start.add_argument("--item", required=True, help="Immutable ID of the selected chat item")
    lookup = commands.add_parser("lookup-question", help="Look up the exact original question from stdin")
    lookup.add_argument("--item", required=True)
    reopen = commands.add_parser("reopen", help="Read the episode from a saved handle or a directory selection")
    records = commands.add_parser("list-records", help="Find accessible scientific records in the originating episode")
    records.add_argument("--offset", type=int, default=0)
    records.add_argument("--expected-head", help="Required when continuing to a later page")
    detail = commands.add_parser("read-record", help="Open a listed record and its exact cited evidence references")
    detail.add_argument("--record-id", required=True)
    detail.add_argument("--expected-head", required=True, help="Head returned by list-records")
    commands.add_parser("capture-status", help="Read the current source cursor and its page")
    page_reader = commands.add_parser("read-capture-page", help="Read one retained page of source references")
    page_reader.add_argument("--cursor", required=True)
    for name in ("capture-page", "lookup-capture-page"):
        command = commands.add_parser(name, help="Commit or look up an explicitly selected source page")
        command.add_argument("--page", type=Path, required=True)
    for name in ("grant-codex-item", "lookup-codex-item"):
        command = commands.add_parser(name, help="Grant or look up one locally selected visible chat item")
        command.add_argument("--item", required=True)
        command.add_argument("--role", required=True, choices=("user", "assistant"))
        command.add_argument("--text-file", type=Path, required=True)
    evidence = commands.add_parser("read-evidence", help="Write the complete granted bytes to stdout")
    evidence.add_argument("--grant-id", required=True)
    evidence.add_argument("--grant-version", type=int, help="Require the version from an earlier receipt")
    evidence.add_argument("--sha256", help="Require the digest from an earlier receipt")
    saved_child = commands.add_parser("read-child-followthrough", help="Reopen this child's saved check and reply")
    saved_child.add_argument("--investigation-id", required=True, help="Child investigation in the originating session")
    checkpoint = commands.add_parser("read-olmo-qualification", help="Read this episode’s retained checkpoint qualification")
    for reader in (reopen, records, detail, evidence, checkpoint):
        reader.add_argument("--investigation-id", help="Read this directory investigation instead of a handle on stdin")
    qualification = commands.add_parser("admit-olmo-qualification", help="Grant the selected checkpoint qualification packet to this episode for local operator readback")
    qualification.add_argument("--file", type=Path, required=True)
    qualification.add_argument("--sha256", required=True, help="Evidence SHA-256 from the authenticated export-pair receipt")
    contexts = commands.add_parser("list-contexts", help="Find retained requests in one investigation")
    contexts.add_argument("--investigation-id", required=True)
    contexts.add_argument("--limit", type=int, default=32)
    contexts.add_argument("--before-sequence", type=int, help="Previous page's next_before_sequence")
    contexts.add_argument("--expected-head", help="Previous page's head when continuing")
    inspect = commands.add_parser("inspect-context", help="Read this episode's exact request and source manifest")
    inspect.add_argument("--context-id", required=True)
    inspect.add_argument("--investigation-id", help="Select the investigation without a handle on stdin")
    source = commands.add_parser("grant-git-source", help="Grant one pinned Git source to this investigation")
    source.add_argument("--repository", required=True, type=Path)
    source.add_argument("--inventory", required=True, type=Path)
    source.add_argument("--inventory-sha256", required=True)
    source.add_argument("--path", required=True, help="Exact path in the selected inventory")
    source.add_argument("--include-commit-dates", action="store_true",
                        help="Include the recorded author and committer dates of both the source and cutoff revisions")
    recover_source = commands.add_parser("lookup-git-source", help="Read the original source grant receipt")
    recover_source.add_argument("--packet-sha256", required=True)
    coverage = commands.add_parser("git-source-coverage", help="Find current episode grants in a selected Git source index")
    coverage.add_argument("--investigation-id", required=True, help="Investigation selected from the originating chat")
    coverage.add_argument("--index", type=Path, required=True, help="Verified metadata index of legacy and dated source packets")
    coverage.add_argument("--index-sha256", required=True, help="SHA-256 of that exact index file")
    child_sources = commands.add_parser("prepare-child-decision", help="Grant the four checked local development records to this episode")
    for role in ("selection", "candidate", "protocol", "readback"):
        child_sources.add_argument("--" + role, required=True, type=Path, metavar="FILE")
        child_sources.add_argument("--" + role + "-sha256", required=True, metavar="SHA256")
    decision = commands.add_parser("decide-child", help="Record an explicit owner decision about this candidate")
    decision.add_argument("--grants", required=True, type=Path, help="JSON output of prepare-child-decision")
    decision.add_argument("--choice", required=True, choices=("adopt", "decline"))
    decision.add_argument("--reason", required=True, help="Owner's reason for this choice")
    decision.add_argument("--revision-record", help="Native training interpretation ID. ORDER teaching frames supply it automatically.")
    decision_lookup = commands.add_parser("lookup-child-decision", help="Read the current decision and its supporting records")
    decision_lookup.add_argument("--candidate-sha256", required=True)
    proposals = commands.add_parser("local-proposals", help="Run three local CPU continuations on prepared development contexts")
    for name in ("assignment", "parent", "adapter", "output"):
        proposals.add_argument("--" + name, required=True, type=Path)
    for name in ("candidate-sha256", "assignment-sha256", "expected-head"):
        proposals.add_argument("--" + name, required=True)
    proposals.add_argument("--max-new-tokens", type=int, required=True)
    proposals.add_argument("--origin-plan-sha256", help="Require the framing and decoder selected by this first-visit ORDER plan")
    proposals.add_argument("--timeout-seconds", type=int, default=120, help="Time limit per fresh numerical worker")
    proposals.add_argument("--memory-mib", type=int, default=4096, help="Memory limit per fresh numerical worker")
    proposals.add_argument("--stop-token", type=int, action="append", default=[])
    pair_actions = {
        "commit-local-pair": "Commit the original unaided development pair",
        "lookup-local-pair": "Reopen the original unaided development pair",
        "prepare-blind-handoff": "Prepare a curator receipt for the committed pair",
        "lookup-blind-handoff": "Verify the retained curator receipt",
        "read-blind-packet": "Write the verified scorer packet bytes to stdout",
    }
    for name, help_text in pair_actions.items():
        pair = commands.add_parser(name, help=help_text)
        pair.add_argument("--directory", type=Path, required=True)
        pair.add_argument("--manifest-sha256", required=True)
        pair.add_argument("--expected-head", required=True, help="Original head under which the cohort ran")
    for name, help_text in (("prepare-context", "Retain the selected question and sources"),
                            ("lookup-context", "Read the existing context receipt after checking source access")):
        context = commands.add_parser(name, help=help_text)
        context.add_argument("--route", required=True, choices=("anthropic_direct", "openrouter_inferencenet"))
        context.add_argument("--grant-id", action="append", default=[], help="Include one active grant, in argument order")
        context.add_argument("--exclude-grant-id", action="append", default=[],
                             help="Record an active grant in the local inventory and omit it from the model request")
        context.add_argument("--max-output-tokens", type=int, default=512)
        context.add_argument("--offer-message-topic", action="store_true",
                             help="Offer the director one optional source-linked topic tool in its normal first reply")
        context.add_argument("--max-source-bytes", type=int, default=1_048_576)
    try:
        args = parser.parse_args(argv)
        thread = os.environ.get("CODEX_THREAD_ID")
        if not thread:
            raise ValueError("Start this command from its originating Codex chat")
        lab = RustLabClient(args.url, token=_read_token(args.token_file))
        bridge = CodexEpisodeClient(lab, generation=args.generation, host=args.host_id, thread=thread)
        if args.action == "attach-chat":
            result = bridge.attach_chat()
        elif args.action == "lookup-attachment":
            result = bridge.lookup_attachment()
        elif args.action == "retain-calibration-plan":
            from . import catechism_calibration_contract as calibration
            from .backends.catechism_adapter_learn import read_original
            roles = ("specification", "instrument", "request")
            inputs = {role: read_original(args.directory / (role + ".json"), 64 * 1024) for role in roles}
            result = calibration.retain_proposal(bridge, budget_id=args.budget_id, **inputs,
                                                 input_hashes=tuple(hashlib.sha256(raw).hexdigest() for raw in inputs.values()),
                                                 expected_plan_sha256=args.plan_sha256)
        elif args.action == "read-mounted-calibration":
            from .backends.catechism_adapter_learn import read_original
            from .catechism_mounted_readback import reopen_selected
            tokenizer = read_original(args.tokenizer, 16 << 20) if args.tokenizer is not None else None
            result = reopen_selected(bridge, args.investigation_id, tokenizer=tokenizer)
        elif args.action in ("export-mounted-calibration", "retain-mounted-calibration", "read-retained-mounted-calibration"):
            from . import catechism_mounted_evidence as evidence
            from .backends.catechism_adapter_learn import read_original
            if args.action == "read-retained-mounted-calibration":
                result, _, _ = evidence.reopen(bridge, json.load(sys.stdin), attempt_id=args.attempt_id)
            else:
                tokenizer = read_original(args.tokenizer, 16 << 20)
                if args.action == "export-mounted-calibration":
                    result = evidence.export_originals(bridge, args.investigation_id, tokenizer=tokenizer)
                else:
                    packet = json.loads(read_original(args.originals, 16 << 20))
                    result = evidence.retain(bridge, json.load(sys.stdin), packet=packet, tokenizer=tokenizer)
        elif args.action == "cloud-calibration":
            bridge.lookup_attachment()
            investigation = lab.entity("investigation:" + args.investigation_id)
            if investigation["data"]["session_id"] != bridge.session:
                raise ValueError("The calibration belongs to another session")
            target = (args.investigation_id, args.attempt_id)
            if args.step == "list-preparation":
                result = lab.calibration_preparation(*target)
            elif args.step.endswith("-command"):
                result = lab.calibration_command(*target, args.step.removesuffix("-command"))
            else:
                body = {} if args.step in ("journal-read", "collection") else json.load(sys.stdin, object_pairs_hook=_unique_fields)
                result = lab.calibration_action(*target, args.step, body)
        elif args.action == "read-calibration-plan":
            from . import catechism_calibration_contract as calibration
            result = calibration.reopen_proposal(bridge, json.load(sys.stdin), plan_sha256=args.plan_sha256)
            result["inputs"] = {role: json.loads(raw) for role, raw in result["inputs"].items()}
        elif args.action == "list-investigations":
            result = bridge.list_investigations(limit=args.limit, after=args.after, expected_head=args.expected_head)
        elif args.action == "list-messages":
            result = bridge.list_messages(args.message_view or "investigation", investigation_id=args.investigation_id,
                                          limit=args.limit, after=args.after, latest=args.latest,
                                          before=args.before, snapshot=args.snapshot)
        elif args.action == "read-message-topic":
            result = bridge.read_message_topic(args.message_id, command_id=args.command_id)
        elif args.action == "read-director-proposal":
            result = bridge.read_director_proposal(args.investigation_id, args.batch_id, args.call_index)
        elif args.action == "workbench-link":
            print(bridge.workbench_link(args.investigation_id, execution_id=args.execution_id,
                                        workbench_origin=args.workbench_origin, checkpoint_evidence=args.checkpoint_evidence))
            return
        elif args.action == "investigate":
            result = bridge.investigate(args.item, sys.stdin.read())
        elif args.action == "lookup-question":
            result = bridge.lookup_question(args.item, sys.stdin.read())
        elif args.action == "admit-olmo-qualification":
            from . import catechism_checkpoint_qualification as qualification
            from .backends.catechism_adapter_learn import read_original

            result = qualification.admit(bridge, json.load(sys.stdin),
                                         read_original(args.file, qualification.MAX_BYTES), selected_sha256=args.sha256)
        elif args.action == "read-olmo-qualification":
            from .catechism_checkpoint_qualification import lookup
            result = lookup(bridge, args.investigation_id if args.investigation_id is not None else json.load(sys.stdin))
        elif args.action == "grant-git-source":
            result = bridge.grant_git_source(json.load(sys.stdin), repository=args.repository,
                                             inventory=args.inventory.read_bytes(), inventory_sha256=args.inventory_sha256,
                                             path=args.path, include_commit_dates=args.include_commit_dates)
        elif args.action == "lookup-git-source":
            result = bridge.lookup_git_source(json.load(sys.stdin), args.packet_sha256)
        elif args.action == "git-source-coverage":
            from .backends.catechism_adapter_learn import read_original

            result = git_source_coverage(bridge, args.investigation_id,
                                         read_original(args.index, 1024 * 1024), args.index_sha256)
        elif args.action in ("grant-codex-item", "lookup-codex-item", "capture-page", "lookup-capture-page"):
            from .backends.catechism_adapter_learn import read_original

            handle = json.load(sys.stdin)
            if args.action in ("capture-page", "lookup-capture-page"):
                step = bridge.capture_page if args.action == "capture-page" else bridge.lookup_capture_page
                result = step(handle, json.loads(read_original(args.page, 256 * 1024), object_pairs_hook=_unique_fields))
            else:
                step = bridge.grant_selected_item if args.action == "grant-codex-item" else bridge.lookup_selected_item
                result = step(handle, item_id=args.item, role=args.role,
                              text=read_original(args.text_file, 65536).decode("utf-8"))
        elif args.action in ("record-check-roles", "read-check-roles"):
            from .catechism_check_attribution import ROLES, comparison_roles

            roles = {role: getattr(args, role) for role in ROLES} if args.action == "record-check-roles" else None
            selected = args.investigation_id if args.investigation_id is not None else json.load(sys.stdin)
            result = comparison_roles(bridge, selected, args.check_sha256, actors=roles)
        elif args.action in ("list-records", "read-record"):
            from .catechism_record_return import list_records, read_record

            handle = args.investigation_id if args.investigation_id is not None else json.load(sys.stdin)
            if args.action == "list-records":
                result = list_records(bridge, handle, offset=args.offset, expected_head=args.expected_head)
            else:
                result = read_record(bridge, handle, args.record_id, args.expected_head)
        elif args.action == "capture-status":
            result = bridge.capture_status(json.load(sys.stdin))
        elif args.action == "read-capture-page":
            result = bridge.read_capture_page(json.load(sys.stdin), args.cursor)
        elif args.action == "read-child-followthrough":
            from .catechism_child_record import read_retained
            result = read_retained(bridge.lab, generation=bridge.generation, session_id=bridge.session,
                                   investigation_id=args.investigation_id)
        elif args.action == "read-evidence":
            if args.investigation_id is None:
                raw = bridge.read_evidence(json.load(sys.stdin), args.grant_id,
                                           grant_version=args.grant_version, expected_sha256=args.sha256)
            else:
                raw = bridge.read_selected_evidence(args.investigation_id, args.grant_id,
                                                    grant_version=args.grant_version, expected_sha256=args.sha256)
            sys.stdout.buffer.write(raw)
            return
        elif args.action == "list-contexts":
            result = bridge.list_contexts(args.investigation_id, limit=args.limit, before_sequence=args.before_sequence,
                                          expected_head=args.expected_head)
        elif args.action == "inspect-context":
            if args.investigation_id is None:
                result = bridge.inspect_context(json.load(sys.stdin), args.context_id)
            else:
                result = bridge.inspect_selected_context(args.investigation_id, args.context_id)
        elif args.action == "prepare-child-decision":
            from .backends.catechism_adapter_learn import read_original
            from .catechism_adoption import prepare

            handle = json.load(sys.stdin)
            # The selection, receipt, development protocol and readback are metadata.
            # The parent and adapter directories stay exclusively with the numerical backend.
            limits = {"selection": 262144, "candidate": 2 * 1024**2,
                      "protocol": 2 * 1024**2, "readback": 2 * 1024**2}
            originals = {k: read_original(getattr(args, k), maximum) for k, maximum in limits.items()}
            pins = {k: getattr(args, k + "_sha256") for k in limits}
            result = prepare(bridge, handle, originals=originals, expected_sha256=pins)
        elif args.action == "decide-child":
            from .backends.catechism_adapter_learn import read_original
            from .catechism_adoption import decide
            result = decide(bridge, json.load(sys.stdin), choice=args.choice, revision_record_id=args.revision_record,
                            grants=json.loads(read_original(args.grants, 16384)), reason=args.reason)
        elif args.action == "lookup-child-decision":
            from .catechism_adoption import lookup
            result = lookup(bridge, json.load(sys.stdin), candidate_sha256=args.candidate_sha256)
        elif args.action == "local-proposals":
            from .backends.catechism_adapter_learn import read_original
            from .catechism_comparison import run_cohort
            from .contracts import digest
            cohort = run_cohort(bridge, json.load(sys.stdin), assignment=json.loads(read_original(args.assignment, 262144)),
                                expected_assignment_sha256=args.assignment_sha256, expected_head=args.expected_head,
                                candidate_sha256=args.candidate_sha256, parent=args.parent, adapter=args.adapter,
                                output=args.output, max_new_tokens=args.max_new_tokens, stop_token_ids=args.stop_token,
                                origin_plan_sha256=args.origin_plan_sha256,
                                timeout_seconds=args.timeout_seconds, memory_mib=args.memory_mib)
            result = {"manifest_sha256": digest(cohort), "output": str(args.output), "proposals_retained": len(cohort["proposals"])}
        elif args.action in pair_actions:
            from .catechism_blind_handoff import lookup_handoff, prepare_handoff, read_packet
            from .catechism_commitment import commit_pair, lookup_pair
            step = {
                "commit-local-pair": commit_pair, "lookup-local-pair": lookup_pair,
                "prepare-blind-handoff": prepare_handoff, "lookup-blind-handoff": lookup_handoff,
                "read-blind-packet": read_packet,
            }[args.action]
            result = step(bridge, json.load(sys.stdin), directory=args.directory,
                          expected_manifest_sha256=args.manifest_sha256, expected_head=args.expected_head)
            if args.action == "read-blind-packet":
                sys.stdout.buffer.write(result)
                return
        elif args.action in _SCORE_COMMANDS:
            result = _run_scoring_command(args, bridge, json.load(sys.stdin))
            if isinstance(result, bytes):
                sys.stdout.buffer.write(result)
                return
        elif args.action in ("prepare-context", "lookup-context"):
            step = bridge.prepare_context if args.action == "prepare-context" else bridge.lookup_context
            result = step(json.load(sys.stdin), grant_ids=args.grant_id, excluded_grant_ids=args.exclude_grant_id,
                          route=args.route,
                          max_output_tokens=args.max_output_tokens, max_source_bytes=args.max_source_bytes,
                          offer_message_topic=args.offer_message_topic)
        else:
            result = (bridge.reopen(json.load(sys.stdin)) if args.investigation_id is None
                      else bridge.reopen_selected(args.investigation_id))
        print(json.dumps(result, ensure_ascii=False))
    except UncertainOutcome as exc:
        parser.exit(2, f"Outcome uncertain. Retain command {exc.command_id} and request hash "
                       f"{exc.request_hash} for receipt lookup.\n")
    except (ValueError, OSError, RustLabError) as exc:
        parser.exit(1, f"{type(exc).__name__}: {exc}\n")


if __name__ == "__main__":
    main()
