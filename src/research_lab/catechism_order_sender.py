"""Send a supervised ORDER claim once through the enrolled Modal sandbox and stdin RPCs."""
import asyncio
from base64 import b64decode, b64encode
import inspect
import json
import os
from pathlib import Path
import re
import socket
import time

from . import catechism_calibration_wire as calibration
from . import catechism_order_modal_guest as guest
from . import catechism_result_stream as output
from . import catechism_volume_operator as operator
from . import rust_modal_sandbox_rpc_v1 as rpc
from .catechism_origin import _id, _name
from .catechism_volume_calibration import MOUNT, ROLES
from .contracts import canonical_json, digest, require, require_digest
from .modal_rpc import _sdk
from .rust_modal_sidecar_v1 import _close_client, peer_credentials

REQUEST_LIMIT = 2 * 1024**2
FRAME_LIMIT = 4 * 1024**2
STDIN_LIMIT = 2 * 1024**2  # modal.io_streams.MAX_BUFFER_SIZE, pinned SDK 1.4.2
RELATION_FIELDS = ("generation", "session_id", "investigation_id", "item_id", "phase", "scope_id",
                   "scope_sha256", "execution_id", "attempt_id", "worker_id", "plan_sha256", "request_sha256")
seconds, memory, maximum = ROLES["calibrate"]
FIXED = dict(schema="catechism-order-modal-selection/1", workspace_id=operator.WORKSPACE,
             workspace_name=operator.PROFILE, app_id=calibration.APP, image_id=calibration.IMAGE,
             image_manifest_sha256="8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d",
             mount_path=MOUNT, launcher_sha256="379248a4fc05b3d607535ca54b096a93d9550739c3ac9c4c8fb444446c4f55e5",
             launcher_bytes=6351, bundle_sha256="919816a0c9b92eea44985396fde768b394a984a9e6036e60947d1730dc200ae9",
             bundle_bytes=1339935, milli_cpu=1000, memory_mib=memory, sandbox_timeout_seconds=seconds,
             maximum_nano_usd=maximum)


def selected(progress, *, volume_id, request):
    require(progress["status"] == "dispatching" and progress["worker_claimed"] is True
            and progress["start_consumption_id"] is None and progress["reservation_nano_usd"] == maximum,
            "An outstanding CPU claim with the fixed worst-case reservation is required")
    s = dict(FIXED, **{k: progress[k] for k in RELATION_FIELDS}, volume_id=volume_id, request_bytes=len(request))
    _selection(s)
    _registered(s, request)
    return s


def _selection(s):
    require(type(s) is dict and set(s) == {*RELATION_FIELDS, *FIXED, "volume_id", "request_bytes"}
            and all(type(s[k]) is type(v) and s[k] == v for k, v in FIXED.items()), "Changed mounted worker selection")
    for key in ("generation", "session_id", "investigation_id", "item_id"):
        _name(s[key])
    for key in ("plan_sha256", "scope_sha256", "request_sha256"):
        require_digest(s[key])
    require(s["phase"] in ("initial", "revision")
            and all(s[role + "_id"] == _id("order-" + role, s["item_id"])
                    for role in ("scope", "execution", "attempt", "worker"))
            and type(s["volume_id"]) is str and re.fullmatch(r"vo-[A-Za-z0-9]{22}", s["volume_id"])
            and type(s["request_bytes"]) is int and 0 < s["request_bytes"] <= REQUEST_LIMIT,
            "Unexpected execution, attempt, volume or registered request")


def _registered(s, raw):
    require(type(raw) is bytes and len(raw) == s["request_bytes"] and rpc.sha(raw) == s["request_sha256"],
            "Changed registered ORDER input")
    doc = json.loads(raw)
    require(type(doc) is dict and doc.get("schema") == "catechism-order-numerical-request/1"
            and canonical_json(doc) == raw, "Expected the registered canonical numerical request")
    limits = doc["limits"]
    require(type(limits["memory_mib"]) is int and 128 <= limits["memory_mib"] <= s["memory_mib"]
            and type(limits["timeout_seconds"]) is int and 0 < limits["timeout_seconds"] <= s["sandbox_timeout_seconds"],
            "Numerical request exceeds the enrolled sandbox")


def _program():
    # Send just the qualified encoder and guest entry point. No live Python environment is serialized.
    declarations = ("from base64 import b64encode\nimport re\n"
                    f"MAGIC = {output.MAGIC!r}\nCHUNK_BYTES = {output.CHUNK_BYTES}\nMAX_RESULT = {output.MAX_RESULT}\n")
    return "\n".join([inspect.getsource(guest), declarations, inspect.getsource(output._prefix),
                      inspect.getsource(output.encode),
                      "run_worker(json.loads(sys.argv[1]), sys.argv[2], encode, sys.stdin.buffer, sys.stdout.buffer)"])


def create_bytes(s):
    _selection(s)
    api = _sdk()
    route = api.Sandbox(image_id=s["image_id"], name="catechism-order-" + digest(s)[:32], runtime="gvisor",
        entrypoint_args=["/usr/bin/setpriv", "--no-new-privs", "/opt/venv/bin/python", "-I", "-S", "-B",
                         "-c", _program(), canonical_json(s).decode(), digest(s)],
        timeout_secs=s["sandbox_timeout_seconds"], include_oidc_identity_token=False,
        resources=api.Resources(milli_cpu=s["milli_cpu"], milli_cpu_max=s["milli_cpu"],
                                memory_mb=s["memory_mib"], memory_mb_max=s["memory_mib"]),
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.BLOCKED),
        volume_mounts=[api.VolumeMount(volume_id=s["volume_id"], mount_path=MOUNT, read_only=True,
                                      allow_background_commits=False)])
    return api.SandboxCreateRequest(app_id=s["app_id"], definition=route).SerializeToString(deterministic=True)


def check_permit(permit, *, creating=False):
    """Validate the private Rust handoff. Live peer, enrollment and expiry checks belong to receive_once."""
    require(type(permit) is dict and set(permit) == {"schema", "selection", "selection_sha256", "create_request_sha256",
            "create_request_bytes", "command", "consume_receipt", "request_b64"}
            and permit["schema"] == "catechism-order-sender-handoff/1", "Invalid ORDER handoff")
    s = permit["selection"]
    wire = create_bytes(s)
    require(digest(s) == permit["selection_sha256"] and type(permit["create_request_bytes"]) is int
            and len(wire) == permit["create_request_bytes"] and rpc.sha(wire) == permit["create_request_sha256"],
            "Handoff differs from the prepared native request")
    require(type(permit["request_b64"]) is str and len(permit["request_b64"]) <= 4 * ((REQUEST_LIMIT + 2) // 3),
            "Registered input is too large")
    raw = b64decode(permit["request_b64"], validate=True)
    require(b64encode(raw).decode() == permit["request_b64"], "Noncanonical input encoding")
    _registered(s, raw)
    cmd, receipt = permit["command"], permit["consume_receipt"]
    start = _id("order-start", s["item_id"], digest(s), rpc.sha(wire), str(len(wire)))
    payload = dict(attempt_id=s["attempt_id"], worker_id=s["worker_id"])
    outcome = receipt["outcome"]
    clean_outcome = {k: v for k, v in outcome.items() if k != "operating_policy_use"}
    require(set(receipt) == {"command_id", "request_hash", "sequence", "head", "outcome"}
            and ("operating_policy_use" not in outcome or type(outcome["operating_policy_use"]) is dict),
            "Unexpected consumption receipt fields")
    require(set(cmd) == {"schema_version", "command_id", "type", "expected_head", "preconditions", "payload"}
            and type(cmd["schema_version"]) is int and cmd["schema_version"] == 2
            and cmd["type"] == "attempt.consume_start" and cmd["expected_head"] is None
            and type(cmd["preconditions"]) is dict and cmd["preconditions"].get("attempt:" + s["attempt_id"]) == 2
            and cmd["command_id"] == start and cmd["payload"] == payload
            and receipt["command_id"] == start and receipt["request_hash"] == digest(cmd)
            and type(receipt["sequence"]) is int and receipt["sequence"] > 0
            and clean_outcome == dict(payload, status="start_consumed", dispatch_authorized=False,
                                           external_outcome="unresolved"), "Invalid Rust start receipt")
    require_digest(receipt["head"])
    return wire


def _packets(s, sandbox, launcher, bundle, request):
    require(rpc.identifier(sandbox, "sb"), "Expected the sandbox assigned to the create")
    for name, raw in (("launcher", launcher), ("bundle", bundle), ("request", request)):
        require(type(raw) is bytes and len(raw) == s[name + "_bytes"] and rpc.sha(raw) == s[name + "_sha256"],
                "Changed " + name + " in numerical worker input")
    api = _sdk()
    data = launcher + bundle + request
    for index, offset in enumerate(range(0, len(data), STDIN_LIMIT), 1):
        chunk = data[offset:offset + STDIN_LIMIT]
        yield api.SandboxStdinWriteRequest(sandbox_id=sandbox, input=chunk, index=index,
                                           eof=offset + len(chunk) == len(data)).SerializeToString(deterministic=True)


async def _input_ack(client, api, raw, deadline, record):
    name = "SandboxStdinWrite"
    rpc._check_client(client, api)
    wrapper = client.stub.SandboxStdinWrite
    method = wrapper.wrapped_method
    require(wrapper.client is client and wrapper.server_url == rpc.ENDPOINT and method.name == wrapper.name == rpc.PREFIX + name
            and method.request_type is api.SandboxStdinWriteRequest and method.reply_type is api.SandboxStdinWriteResponse,
            "Unexpected sandbox stdin route")
    request = api.SandboxStdinWriteRequest.FromString(raw)
    record.update(method=name, request=rpc.raw_object(raw), response=None, stream_complete=False)
    method.channel = await client._get_channel(wrapper.server_url)
    left = (deadline - time.monotonic_ns()) / 1e9
    require(0 < left <= rpc.MAX_LEASE_NS / 1e9, "Expired input exchange")
    async with method.open(timeout=left, metadata=None) as stream:
        await stream.send_message(request, end=True)
        await stream.recv_initial_metadata()
        with stream._wrapper:
            require(await stream._stream.recv_data(5) == bytes(5), "Expected empty native input acknowledgement")
            record["response"] = rpc.raw_object(b"")
            require(not await stream._stream.recv_data(5), "Unexpected second input acknowledgement")
        await stream.recv_trailing_metadata()
    record["stream_complete"] = True


def check_input(permit, created, original, launcher, bundle):
    check_permit(permit)
    pin = digest(permit)
    sb = created["sandbox_id"]
    require(created["schema"] == "catechism-order-modal-create-original/1" and created["state"] == "created"
            and created["permit_sha256"] == pin and created["selection_sha256"] == permit["selection_sha256"]
            and created["create_request_sha256"] == permit["create_request_sha256"]
            and created["consumption_receipt"] == permit["consume_receipt"]
            and created["create"]["stream_complete"] is True and created["workspace_id"] == operator.WORKSPACE
            and created["create"]["method"] == "SandboxCreate"
            and created["create"]["request"] == rpc.raw_object(create_bytes(permit["selection"])),
            "Original creation acknowledgement is unavailable")
    reply = created["create"]["response"]
    raw = rpc.unbase64(reply["raw_base64"], rpc.MAX_RESPONSE)
    require(reply == rpc.raw_object(raw) and _sdk().SandboxCreateResponse.FromString(raw).sandbox_id == sb,
            "Original create acknowledged a different sandbox")
    require(set(original) == {"schema","permit_sha256","create_original_sha256","sandbox_id","state","packets",
                             "observed_unix_seconds"}
            and original["schema"] == "catechism-order-modal-input-original/1"
            and original["permit_sha256"] == pin and original["create_original_sha256"] == digest(created)
            and original["sandbox_id"] == sb and original["state"] == "input_acknowledged",
            "Owned input delivery has no complete acknowledgement")
    request = b64decode(permit["request_b64"], validate=True)
    packets = list(_packets(permit["selection"], sb, launcher, bundle, request))
    require(len(packets) == len(original["packets"]), "Missing or extra input packets")
    for raw, record in zip(packets, original["packets"], strict=True):
        require(record == dict(method="SandboxStdinWrite", request=rpc.raw_object(raw), response=rpc.raw_object(b""),
                               stream_complete=True), "Original input packet or acknowledgement differs")
    return request


async def send_once(permit, factory, journal_root, launcher, bundle, *, expires_unix_seconds):
    """Internal trusted receiver operation. The filesystem claim survives process death and concurrent callers."""
    wire = check_permit(permit, creating=True)
    s = permit["selection"]
    raw = b64decode(permit["request_b64"], validate=True)
    for name, value in (("bundle",bundle), ("launcher",launcher)):
        require(len(value) == s[name + "_bytes"] and rpc.sha(value) == s[name + "_sha256"], "Different installed " + name)
    require(type(expires_unix_seconds) is int and time.time() < expires_unix_seconds, "Sender window expired")
    journal = operator.private_directory(operator.private_directory(journal_root) / s["attempt_id"])
    pin = digest(permit)
    operator.publish(journal / "send-intent.json", canonical_json(dict(permit_sha256=pin, attempt_id=s["attempt_id"])))
    operator.publish(journal / "handoff.json", canonical_json(permit))
    created = dict(schema="catechism-order-modal-create-original/1", permit_sha256=pin,
                   selection_sha256=permit["selection_sha256"], create_request_sha256=permit["create_request_sha256"],
                   consumption_receipt=permit["consume_receipt"], workspace_id=operator.WORKSPACE, account={}, create={},
                   sandbox_id=None, state="unknown", observed_unix_seconds=None)
    client = None
    given = None
    try:
        deadline = time.monotonic_ns() + rpc.MAX_LEASE_NS
        try:
            async with asyncio.timeout_at(deadline/1e9):
                client, api = await factory.open()
                await operator.account(factory, client, api, deadline, created["account"])
                require(time.time() < expires_unix_seconds, "Sender window expired before creation")
                operator.publish(journal / "create-intent.json", canonical_json(dict(permit_sha256=pin, wire_sha256=rpc.sha(wire))))
                reply = await operator.single_reply(client, api, "SandboxCreate", wire, deadline, created["create"],
                    lambda body: operator.publish(journal / "create-response.pb", body))
                require(rpc.identifier(reply.sandbox_id, "sb"), "Provider omitted the sandbox ID")
                created.update(sandbox_id=reply.sandbox_id, state="created")
        except Exception:
            pass  # Original bytes and trailers determine recovery. No create may be repeated.
        finally:
            created["observed_unix_seconds"] = int(time.time())
            operator.publish(journal / "create-original.json", canonical_json(created))
        if created["state"] == "created":
            sb = created["sandbox_id"]
            given = dict(schema="catechism-order-modal-input-original/1", permit_sha256=pin,
                         create_original_sha256=digest(created), sandbox_id=sb, state="unknown", packets=[],
                         observed_unix_seconds=None)
            try:
                for index, packet in enumerate(_packets(s, sb, launcher, bundle, raw), 1):
                    require(time.time() < expires_unix_seconds, "Sender window expired before input")
                    operator.publish(journal / f"input-{index}-intent.json", canonical_json(dict(
                        permit_sha256=pin, sandbox_id=sb, packet_sha256=rpc.sha(packet))))
                    record = {}
                    given["packets"].append(record)
                    await _input_ack(client, api, packet, time.monotonic_ns() + rpc.MAX_LEASE_NS, record)
                    operator.publish(journal / f"input-{index}-ack.json", canonical_json(record))
                given["state"] = "input_acknowledged"
            except Exception:
                pass
            finally:
                given["observed_unix_seconds"] = int(time.time())
                operator.publish(journal / "input-original.json", canonical_json(given))
    finally:
        if client is not None and not await _close_client(client):
            operator.publish(journal / "close-unverified.json", canonical_json(dict(permit_sha256=pin)))
    return created, given


def _read_frame(connection, coordinator):
    require(connection.family == socket.AF_UNIX and hasattr(socket, "SO_PEERCRED"),
            "ORDER requires the enrolled Linux Unix socket")
    actual = peer_credentials(connection)
    require(actual == coordinator, "Unexpected coordinator process on ORDER sender socket")
    with connection.makefile("rb") as incoming:
        prefix = incoming.read(4)
        require(len(prefix) == 4, "Incomplete handoff length")
        length = int.from_bytes(prefix, "big")
        require(0 < length <= FRAME_LIMIT, "Unexpected handoff length")
        data = incoming.read(length)
        require(len(data) == length, "Incomplete handoff")
    frame = json.loads(data)
    require(canonical_json(frame) == data, "Noncanonical handoff")
    return frame


async def receive_once(connection, *, coordinator, selection_sha256, expires_unix_seconds,
                       factory, journal_root, launcher, bundle):
    """Trusted service entry point. Enrollment and peer tuple come from the installed service only."""
    require_digest(selection_sha256)
    require(len(coordinator) == 3 and all(type(i) is int and i > 0 for i in coordinator),
            "Invalid expected Linux peer identity")
    connection.settimeout(rpc.MAX_LEASE_NS / 1e9)
    frame = await asyncio.to_thread(_read_frame, connection, coordinator)
    require(frame["selection_sha256"] == selection_sha256, "Coordinator offered an unenrolled numerical selection")
    return await send_once(frame, factory, journal_root, launcher, bundle, expires_unix_seconds=expires_unix_seconds)
