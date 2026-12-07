"""Deliver one independently collected Qwen report to its authenticated episode owner.

Use `admit` with the collection digest from the trusted checker and the worker
release digest from the original handoff. A fresh operator can `read` the exact
bytes with just the authority generation, session, investigation, execution and
attempt. The evidence grant preserves the original execution source permissions.
It records custody of a report, including a scientifically aborted readout.
The worker's execution ledger and financial reconciliation have separate owners.
"""
import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
import sys

from .artifacts import ArtifactStore
from .backends.native_representative_collection import reopen_collected_evidence
from .catechism_adoption import _envelope
from .catechism_origin import _id
from .contracts import canonical_json, require, require_digest
from .draining_service import _read_token
from .native_checkpoint_catalog import ARMS
from .rust_client_v1 import ARTIFACT_LIMIT, NotFound, RustLabClient, canonical_bytes


GRANT_PREFIX = "qwen-collection-"


@dataclass(frozen=True)
class Recipient:
    generation: str
    session_id: str
    investigation_id: str
    execution_id: str
    attempt_id: str

    @property
    def command_id(self):
        # A single assignment per attempt, including across retries and operator changes.
        return _id("qwen-report", self.generation, self.session_id, self.investigation_id,
                   self.execution_id, self.attempt_id)

    def execution(self, lab):
        scoped = lab.episode_return(self.session_id, self.investigation_id)
        require(scoped["generation"] == self.generation, "Different recipient generation")
        attempt = lab.entity("attempt:" + self.attempt_id)["data"]
        execution = lab.entity("execution:" + self.execution_id)["data"]
        require(attempt["execution_id"] == self.execution_id and attempt["attempt_id"] == self.attempt_id
                and attempt["worker_id"] and execution["execution_id"] == self.execution_id
                and execution["investigation_id"] == self.investigation_id and execution["resource_class"] == "gpu"
                and execution.get("admin_registry") is None, "Different scientific GPU attempt or owner")
        return execution

    def command(self, lab, execution, collection_sha256, report_sha256):
        require_digest(collection_sha256)
        grant_id = GRANT_PREFIX + collection_sha256
        versions = {"scientific_grant:" + grant_id: 0}
        sources = []
        pins = set()
        for binding in execution["grant_bindings"]:
            source = binding["grant_id"]
            key = "scientific_grant:" + source
            row = lab.entity(key)
            grant = row["data"]
            require(grant["grant_id"] == source and grant["investigation_id"] == self.investigation_id
                    and grant["active"] is True and grant["artifact_sha256"] == binding["artifact_sha256"]
                    and row["version"] == binding["version"], "Execution source grant changed")
            versions[key] = binding["version"]
            sources.append(source)
            pins.add(binding["artifact_sha256"])
        require(execution["specification_sha256"] == execution["request_sha256"] != execution["instrument_sha256"]
                and {execution["specification_sha256"], execution["instrument_sha256"]} <= pins,
                "Missing admitted worker specification or release")
        return _envelope(self.command_id, "science.grant", versions, dict(
            grant_id=grant_id, investigation_id=self.investigation_id, active=True, artifact_sha256=report_sha256,
            provider_disclosure=False, source_grant_ids=sorted(sources)))


def _receipt(lab, command):
    request_hash = hashlib.sha256(canonical_bytes(command)).hexdigest()
    return lab.receipt(command["command_id"], expected_request_hash=request_hash)


def _report(raw, recipient, execution):
    report = json.loads(raw)
    binding = report.get("attempt_binding") if type(report) is dict else None
    require(type(binding) is dict and canonical_json(report) == raw
            and binding.get("schema") == "alpha-native-representative-attempt/1"
            and binding.get("operation") in ("development", "update")
            and report.get("schema") == f"alpha-native-representative-{binding['operation']}/2"
            and (binding.get("execution_id"), binding.get("attempt_id")) == (recipient.execution_id, recipient.attempt_id)
            and report.get("arm") == binding.get("arm") and binding.get("arm") in ARMS
            and report.get("selection_sha256") == binding.get("selection_sha256")
            and type(report.get("completed")) is bool, "Report differs from the selected native attempt")
    require_digest(binding.get("selection_sha256"))
    require(binding.get("specification_sha256") == execution["specification_sha256"],
            "Collected report belongs to another admitted specification")
    return report


def admit(lab, recipient, destination, *, collection_sha256, release_sha256, max_output_bytes):
    require(type(max_output_bytes) is int and 0 < max_output_bytes <= ARTIFACT_LIMIT,
            "Report allowance exceeds the episode evidence limit")
    execution = recipient.execution(lab)
    require_digest(release_sha256)
    require(execution["instrument_sha256"] == release_sha256, "Different admitted worker release")
    collection, raw = reopen_collected_evidence(destination, collection_sha256=collection_sha256,
                                               execution_id=recipient.execution_id, attempt_id=recipient.attempt_id,
                                               max_output_bytes=max_output_bytes)
    report = _report(raw, recipient, execution)
    require(report["attempt_binding"] == collection["attempt_binding"] and report["completed"] is collection["completed"],
            "Report differs from its checked collection")
    pin = hashlib.sha256(raw).hexdigest()
    command = recipient.command(lab, execution, collection_sha256, pin)
    try:
        receipt = _receipt(lab, command)
    except NotFound:
        lab.retain_artifact(raw, expected_sha256=pin)
        receipt = lab.execute_scientific_grant(command)
    grant_id = command["payload"]["grant_id"]
    require(receipt["outcome"] == {"entity_key": "scientific_grant:" + grant_id, "version": 1},
            "Different owner evidence grant receipt")
    require(read(lab, recipient, max_output_bytes=max_output_bytes) == raw, "Owner readback differs")
    return dict(grant_id=grant_id, grant_version=1, collection_sha256=collection_sha256,
                sha256=pin, size_bytes=len(raw), completed=report["completed"], receipt=receipt)


def read(lab, recipient, *, max_output_bytes=ARTIFACT_LIMIT):
    """Discover the grant from its deterministic creation receipt. Reads never publish."""
    require(type(max_output_bytes) is int and 0 < max_output_bytes <= ARTIFACT_LIMIT, "Invalid report allowance")
    execution = recipient.execution(lab)
    receipt = lab.receipt(recipient.command_id)
    key = receipt["outcome"].get("entity_key", "")
    prefix = "scientific_grant:" + GRANT_PREFIX
    require(key.startswith(prefix) and receipt["outcome"] == {"entity_key": key, "version": 1},
            "Expected a native collection grant receipt")
    collection_pin = key[len(prefix):]
    require_digest(collection_pin)
    grant_id = GRANT_PREFIX + collection_pin
    row = lab.entity(key)
    grant = row["data"]
    require(row["version"] == 1 and grant["grant_id"] == grant_id and grant["active"] is True
            and grant.get("provider_disclosure") is False and grant["investigation_id"] == recipient.investigation_id
            and 0 < grant["size_bytes"] <= max_output_bytes, "Original owner evidence grant is unavailable")
    command = recipient.command(lab, execution, collection_pin, grant["artifact_sha256"])
    require(_receipt(lab, command) == receipt, "Different owner evidence admission")
    raw = lab.read_episode_evidence(recipient.session_id, recipient.investigation_id, grant_id,
                                    grant_version=1, generation=recipient.generation,
                                    expected_sha256=grant["artifact_sha256"], expected_size_bytes=grant["size_bytes"])
    _report(raw, recipient, execution)
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    for field in ("generation", "session-id", "investigation-id", "execution-id", "attempt-id"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--max-output-bytes", type=int, default=ARTIFACT_LIMIT)
    commands = parser.add_subparsers(dest="action", required=True)
    grant = commands.add_parser("admit")
    grant.add_argument("--destination", type=Path, required=True, help="Private verified collection store")
    grant.add_argument("--collection-sha256", required=True)
    grant.add_argument("--release-sha256", required=True)
    commands.add_parser("read", help="Write the complete granted bytes to stdout")
    args = parser.parse_args(argv)
    lab = RustLabClient(args.url, token=_read_token(args.token_file))
    recipient = Recipient(args.generation, args.session_id, args.investigation_id, args.execution_id, args.attempt_id)
    if args.action == "read":
        sys.stdout.buffer.write(read(lab, recipient, max_output_bytes=args.max_output_bytes))
    else:
        result = admit(lab, recipient, ArtifactStore(args.destination), collection_sha256=args.collection_sha256,
                       release_sha256=args.release_sha256, max_output_bytes=args.max_output_bytes)
        sys.stdout.buffer.write(canonical_json(result))


if __name__ == "__main__":
    main()
