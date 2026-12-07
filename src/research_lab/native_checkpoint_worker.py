"""Fixed, offline Linux worker for a pinned three-checkpoint content observation."""
import hashlib
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile

from .contracts import canonical_json, digest, require, require_digest
from .native_checkpoint_catalog import ARMS, _verify_granted_models, models_from_bindings


MOUNT = "/mnt/native-checkpoints"
ENTRY = "/opt/research-lab/native-checkpoint.pyz"
LIMITS = {"cpu_milli": 1000, "memory_mib": 256, "gpu_count": 0, "lifetime_seconds": 900,
          "network": "blocked", "application_retries": 0, "max_result_bytes": 8192}
IDENTITIES = ("authority_generation", "execution_id", "attempt_id", "worker_id", "consumption_command_id")


def specification(spec):
    require(set(spec) == {"schema", "inventory_sha256", "listing_sha256", "bindings", "grant", "resources"}
            and spec["schema"] == "native-checkpoint-sandbox-spec/1"
            and canonical_json(spec["resources"]) == canonical_json(LIMITS), "Native specification differs")
    for field in ("inventory_sha256", "listing_sha256"):
        require_digest(spec[field])
    require(all(set(row) == {"binding", "binding_sha256"} for row in spec["bindings"].values()),
            "Only the three granted bindings belong in the worker")
    models = models_from_bindings(spec["bindings"])
    grant = {"schema": "native-checkpoint-content-read/1", "inventory_sha256": spec["inventory_sha256"],
             "mount_path": MOUNT, "volume_id": models[0].volume_id,
             "bindings": {m.arm: m.binding_sha256 for m in models}}
    require(spec["grant"] == grant, "Checkpoint inventory and grant disagree")
    return models


def ticket_inputs(ticket, spec, bundle_sha256):
    require(set(ticket) == set(IDENTITIES) | {"schema", "worker_sha256", "specification_sha256", "deployment_sha256"}
            and ticket["schema"] == "native-checkpoint-attempt/1"
            and all(isinstance(ticket[k], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", ticket[k])
                    for k in IDENTITIES), "Bound operation identifiers required")
    require_digest(bundle_sha256)
    require_digest(ticket["deployment_sha256"])
    require(ticket["worker_sha256"] == bundle_sha256 and ticket["specification_sha256"] == digest(spec),
            "Native worker release or specification changed")


def bootstrap_inputs(raw, expected_ticket_sha256, spec, worker_sha256):
    require_digest(expected_ticket_sha256)
    require(0 < len(raw) <= 2048, "Bootstrap size")
    packet = json.loads(raw)
    require(raw == canonical_json(packet) and set(packet) == {"ticket", "sandbox_id", "task_id"}
            and re.fullmatch(r"sb-[A-Za-z0-9_-]{1,120}", packet["sandbox_id"])
            and re.fullmatch(r"ta-[A-Za-z0-9_-]{1,120}", packet["task_id"]), "Bootstrap original differs")
    ticket_inputs(packet["ticket"], spec, worker_sha256)
    require(digest(packet["ticket"]) == expected_ticket_sha256, "Wrong attempt")
    return packet


def verify_result(raw, packet, spec):
    require(0 < len(raw) <= LIMITS["max_result_bytes"], "Result size")
    result = json.loads(raw)
    require(raw == canonical_json(result) and set(result) == {"schema", "bootstrap_sha256", "observation"}
            and result["schema"] == "native-checkpoint-sandbox-result/1"
            and result["bootstrap_sha256"] == digest(packet), "Result belongs to a different bootstrap")
    observation = result["observation"]
    models = specification(spec)
    expected = {"schema": "alpha-native-checkpoint-content-observation-v1", "inventory_sha256": spec["inventory_sha256"],
                "grant_sha256": digest(spec["grant"]), "volume_id": spec["grant"]["volume_id"], "mount_path": MOUNT,
                "verified_bytes": sum(m.size_bytes for m in models), "content_verified": True, "load_verified": False}
    rows = observation.get("observations")
    require(isinstance(rows, list) and len(rows) == len(ARMS) and
            canonical_json(observation) == canonical_json(expected | {"observations": rows}), "Result inventory differs")
    for model, row in zip(models, rows, strict=True):
        elapsed = row.get("read_and_hash_ns")
        require(type(elapsed) is int and 0 <= elapsed <= LIMITS["lifetime_seconds"] * 1_000_000_000,
                "Native timer outside worker lifetime")
        expected_row = {"arm": model.arm, "binding_sha256": model.binding_sha256, "relative_path": model.relative_path,
                        "verified_bytes": model.size_bytes, "content_sha256": model.sha256, "content_verified": True,
                        "load_verified": False, "read_and_hash_ns": elapsed}
        require(canonical_json(row) == canonical_json(expected_row), "Native result does not match the granted checkpoint")
    return result


def main():
    # This is a single-process entry. EOF terminates one bootstrap; stdout is a
    # bounded candidate original for the service to collect and verify.
    try:
        require(sys.version_info[:2] == (3, 12) and sys.flags.isolated and sys.flags.no_site
                and sys.flags.dont_write_bytecode and len(sys.argv) == 2, "Worker entry conditions")
        bundle = Path(sys.argv[0])
        require(bundle.stat().st_size <= 256 * 1024, "Worker release size")
        worker_sha256 = hashlib.sha256(bundle.read_bytes()).hexdigest()
        with ZipFile(bundle) as archive:
            spec = json.loads(archive.read("native-operation.json"))
        models = specification(spec)
        packet = bootstrap_inputs(sys.stdin.buffer.read(2049), sys.argv[1], spec, worker_sha256)
        grant = spec["grant"]
        result = _verify_granted_models(models, inventory_sha256=spec["inventory_sha256"], mount_root=Path(MOUNT),
                                        mounted_volume_id=grant["volume_id"], grant=grant)
        raw = canonical_json({"schema": "native-checkpoint-sandbox-result/1",
                              "bootstrap_sha256": digest(packet), "observation": result})
        verify_result(raw, packet, spec)
        sys.stdout.buffer.write(raw)
    except (OSError, KeyError, ValueError, TypeError):
        sys.stderr.write("Native checkpoint observation unavailable; reconcile the original attempt.\n")
        return 1
    return 0
