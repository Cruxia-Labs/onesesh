"""Prepare immutable native worker inputs and Modal protobufs offline. No RPC or credentials."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from .contracts import canonical_json, digest, require, require_digest
from .history import capture_document
from .modal_rpc import _id, _sdk
from .native_checkpoint_catalog import ARMS, models_from_bindings
from .native_checkpoint_worker import ENTRY, LIMITS, MOUNT, bootstrap_inputs, specification, ticket_inputs
from .rust_modal_sandbox_rpc_v1 import prepare_read


SOURCES = ("__init__", "backend_checkpoint_bytes", "contracts", "history", "large_model_reference",
           "native_checkpoint_catalog", "native_checkpoint_worker")


def prepare_specification(catalog, catalog_sha256, listing, listing_sha256):
    source = json.loads(capture_document(catalog, catalog_sha256).content)
    seen = json.loads(capture_document(listing, listing_sha256).content)
    require(source["schema"] == "discovery-final-checkpoint-inventory-v1"
            and seen["schema"] == "alpha-native-checkpoint-listing-v1" and seen["inventory_sha256"] == catalog_sha256,
            "Unexpected inventory or listing")
    models = models_from_bindings(source["arms"])
    expected = [{"arm": m.arm, "binding_sha256": m.binding_sha256, "volume_id": m.volume_id,
                 "listed_bytes": m.size_bytes, "expected_content_sha256": m.sha256,
                 "content_verified": False, "load_verified": False} for m in models]
    require(canonical_json(seen["observations"]) == canonical_json(expected), "Listed volume differs from catalog")
    bindings = {arm: {key: source["arms"][arm][key] for key in ("binding", "binding_sha256")} for arm in ARMS}
    grant = {"schema": "native-checkpoint-content-read/1", "inventory_sha256": catalog_sha256,
             "mount_path": MOUNT, "volume_id": models[0].volume_id, "bindings": {m.arm: m.binding_sha256 for m in models}}
    spec = {"schema": "native-checkpoint-sandbox-spec/1", "inventory_sha256": catalog_sha256, "listing_sha256": listing_sha256,
            "bindings": bindings, "grant": grant, "resources": dict(LIMITS)}
    specification(spec)
    return spec


def worker_bundle(spec):
    specification(spec)
    entries = {"__main__.py": b"from research_lab.native_checkpoint_worker import main\nraise SystemExit(main())\n",
               "native-operation.json": canonical_json(spec)}
    for module in SOURCES:
        name = module + ".py"
        entries["research_lab/" + name] = Path(__file__).with_name(name).read_bytes()
    out = BytesIO()
    with ZipFile(out, "w", ZIP_STORED) as archive:
        for name, raw in sorted(entries.items()):
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100444 << 16
            archive.writestr(info, raw)
    return out.getvalue()


def reference(raw):
    return {"sha256": sha256(raw).hexdigest(), "size_bytes": len(raw)}


def create_original(spec, ticket, selection):
    """Render only. The caller must independently verify installed selection and the Rust admission."""
    specification(spec)
    require(set(selection) == {"schema", "app_id", "image_id", "image_manifest_sha256", "workspace_id",
                               "worker_sha256", "specification_sha256", "volume_id"}
            and selection["schema"] == "native-checkpoint-sandbox-deployment/1"
            and selection["specification_sha256"] == digest(spec) and selection["volume_id"] == spec["grant"]["volume_id"],
            "Deployment does not bind the specification and volume")
    _id(selection["app_id"], "ap")
    _id(selection["image_id"], "im")
    _id(selection["workspace_id"], "wk")
    require_digest(selection["image_manifest_sha256"])
    worker_sha256 = sha256(worker_bundle(spec)).hexdigest()
    require(selection["worker_sha256"] == worker_sha256, "Image enrollment names a different worker")
    ticket_inputs(ticket, spec, worker_sha256)
    require(ticket["deployment_sha256"] == digest(selection), "Attempt names another installed deployment")
    api = _sdk()
    limits = spec["resources"]
    definition = api.Sandbox(image_id=selection["image_id"],
        entrypoint_args=["/usr/local/bin/python3.12", "-I", "-S", "-B", ENTRY, digest(ticket)],
        timeout_secs=limits["lifetime_seconds"], include_oidc_identity_token=False,
        resources=api.Resources(milli_cpu=limits["cpu_milli"], milli_cpu_max=limits["cpu_milli"],
                                memory_mb=limits["memory_mib"], memory_mb_max=limits["memory_mib"]),
        volume_mounts=[api.VolumeMount(volume_id=selection["volume_id"], mount_path=MOUNT, read_only=True,
                                     allow_background_commits=False)],
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.BLOCKED))
    return api.SandboxCreateRequest(app_id=selection["app_id"], definition=definition).SerializeToString(deterministic=True)


def bootstrap_original(spec, ticket, selection, *, create, task):
    """Join authenticated Rust phase rows, then render the EOF bootstrap for one sandbox.

    Phase rows and the selected deployment must come from the coordinator; JSON shape
    validation by itself provides no authentication. Bytes are for its one-use sender.
    """
    original = create_original(spec, ticket, selection)
    for row, phase, state in ((create, "create", "created"), (task, "task", "task_observed")):
        require(row["attempt_id"] == ticket["attempt_id"] and row["phase"] == phase and row["state"] == state
                and row["consumption_command_id"] == ticket["consumption_command_id"]
                and type(row["consumption_sequence"]) is int and row["consumption_sequence"] > 0
                and row["on_time"] is True, "Original on-time consumption and worker observation required")
        for key in ("raw_response", "source_original"):
            obj = row[key]
            require(isinstance(obj, dict) and set(obj) == {"sha256", "size_bytes"}
                    and type(obj["size_bytes"]) is int and obj["size_bytes"] > 0, "Provider original required")
            require_digest(obj["sha256"])
    sb = _id(create["sandbox_id"], "sb")
    ta = _id(task["task_id"], "ta")
    require(task["sandbox_id"] == sb and task["consumption_sequence"] == create["consumption_sequence"]
            and create["prepared"] == reference(original)
            and task["prepared"] == reference(prepare_read("task", sb)), "Create and task do not name this attempt")
    payload = canonical_json({"ticket": ticket, "sandbox_id": sb, "task_id": ta})
    bootstrap_inputs(payload, digest(ticket), spec, selection["worker_sha256"])
    api = _sdk()
    wire = api.SandboxStdinWriteRequest(sandbox_id=sb, input=payload, index=1, eof=True).SerializeToString(deterministic=True)
    return payload, wire


def stdout_request(sandbox_id):
    """The fixed first read starts at the beginning of this sandbox's stdout."""
    api = _sdk()
    return api.SandboxGetLogsRequest(sandbox_id=_id(sandbox_id, "sb"), file_descriptor=api.FILE_DESCRIPTOR_STDOUT,
                                     timeout=5).SerializeToString(deterministic=True)


def collected_candidate(spec, packet, *, stdin_original, bootstrap, terminal, wait_original, log_request, log_batches):
    """Check provider originals from an authenticated collector; no input authorizes a new send."""
    result, _ = _collect_originals(spec, packet, stdin_original, bootstrap, terminal, wait_original, log_request, log_batches)
    return result


def collection_evidence(spec, packet, *, stdin_original, bootstrap, terminal, wait_original, log_request, log_batches):
    """Produce a transferable candidate, with the exact retained originals needed for reopening."""
    result, frames = _collect_originals(spec, packet, stdin_original, bootstrap, terminal, wait_original, log_request, log_batches)
    return {
        "schema": "native-checkpoint-collection-candidate/1",
        "ticket": packet["ticket"],
        "sandbox_id": packet["sandbox_id"],
        "task_id": packet["task_id"],
        "bootstrap_receipt": reference(canonical_json(bootstrap)),
        "terminal_receipt": reference(canonical_json(terminal)),
        "stdin_original": reference(stdin_original),
        "wait_original": reference(wait_original),
        "stdout_request": reference(log_request),
        "stdout_frames": frames,
        "result_original": reference(canonical_json(result)),
        "result": result,
        "accepted_in_coordinator": False,
    }


def validate_terminal(packet, *, stdin_original, bootstrap, terminal, wait_original):
    """Verify the exact bootstrap and successful exit before reading worker output."""
    api = _sdk()
    sb = packet["sandbox_id"]
    owner = packet["ticket"]
    wire = api.SandboxStdinWriteRequest(sandbox_id=sb, input=canonical_json(packet), index=1, eof=True)
    require(wire.SerializeToString(deterministic=True) == stdin_original, "Bootstrap differs from this sandbox")
    for row, phase, state, prepared, returned in (
        (bootstrap, "bootstrap", "bootstrapped", stdin_original, b""),
        (terminal, "status", "terminal", prepare_read("status", sb), wait_original),
    ):
        require(row["phase"] == phase and row["state"] == state and row["on_time"] is True
                and row["attempt_id"] == owner["attempt_id"] and row["sandbox_id"] == sb
                and row["prepared"] == reference(prepared) and row["raw_response"] == reference(returned),
                "Original accepted bootstrap and terminal receipt required")
    require(terminal["consumption_command_id"] == owner["consumption_command_id"]
            and type(bootstrap["consumption_sequence"]) is int and type(terminal["consumption_sequence"]) is int
            and 0 < terminal["consumption_sequence"] < bootstrap["consumption_sequence"]
            and bootstrap["consumption_command_id"] != owner["consumption_command_id"],
            "Separate original create and bootstrap consumptions required")
    require(0 < len(wait_original) <= 8192, "Terminal response size")
    wait = api.SandboxWaitResponse.FromString(wait_original)
    require(wait.result.status == api.GenericResult.GENERIC_STATUS_SUCCESS and wait.result.exitcode == 0,
            "No successful worker exit")


def _collect_originals(spec, packet, stdin_original, bootstrap, terminal, wait_original, log_request, log_batches):
    from .native_checkpoint_worker import verify_result
    validate_terminal(packet, stdin_original=stdin_original, bootstrap=bootstrap, terminal=terminal,
                      wait_original=wait_original)
    require(log_request == stdout_request(packet["sandbox_id"]), "Result read differs from this sandbox")
    api = _sdk()
    result = bytearray()
    frames = []
    eof = False
    total_size = 0
    for i, raw in enumerate(log_batches):
        total_size += len(raw)
        require(not eof and i < 64 and len(raw) > 0 and total_size <= 32 * 1024, "Unexpected or excessive log frames")
        frames.append(reference(raw))
        batch = api.TaskLogsBatch.FromString(raw)
        require(not batch.task_id or batch.task_id == packet["task_id"], "Logs name a different task")
        for item in batch.items:
            require(item.file_descriptor in (api.FILE_DESCRIPTOR_UNSPECIFIED, api.FILE_DESCRIPTOR_STDOUT),
                    "Unexpected descriptor in stdout")
            result.extend(item.data.encode("utf-8"))
            require(len(result) <= LIMITS["max_result_bytes"], "Worker output exceeds limit")
        eof = batch.eof
    require(eof, "Incomplete original stdout stream")
    return verify_result(bytes(result), packet, spec), frames
