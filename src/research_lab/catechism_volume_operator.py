"""Mac provider adapter for the two admitted Qwen CPU workers. A create consumes one local intent."""
import asyncio
import json
import os
from pathlib import Path
import stat
import sys
import time

from . import catechism_calibration_observer as observer
from . import catechism_volume_calibration as wire
from . import rust_modal_sandbox_rpc_v1 as rpc
from .catechism_result_stream import decode_modal_stdout
from .catechism_volume_stage import PAIR_FIELDS, _role_ids
from .contracts import canonical_json, digest, require
from .native_checkpoint_sandbox import stdout_request
from .operator_config import load_operator_config
from .rust_modal_sidecar_v1 import _close_client


_OPERATOR = load_operator_config()
WORKSPACE = _OPERATOR.workspace_id
PROFILE = _OPERATOR.workspace_name
CLIENT = "c5f2fc2b726840e39e94ebc74073d7e42c2e0a0014e510d4a2480825735bf798"
DECISION = "4ea1d1bc588cfa8b69a1db2c4fae724af862ff506177259f5ac39fce0fef87b4"
GENERATION = "rust-paused-authority-2881"
INVESTIGATION = "cx-investigation-e37f6f9a78f775dc73f5f0911b46cff5aa72b3a04c488fffe08840963c76c252"
LOCAL_SERIES = ("work/research-lab-alpha/private/catechism-qwen25-7b-sizing-a09a35458c702b33eeacc393d103063234e8bc28/"
                "prospective-admission-01/qwen-preload-approved-01")
PERMIT_FIELDS = {"schema", "pair", "role", "generation", "investigation_id", "execution_id", "attempt_id",
                 "ticket_sha256", "selection", "selection_sha256", "create_request_sha256", "create_request_bytes",
                 "app_id", "workspace_id", "workspace_name", "verification_receipt", "consumption_receipt",
                 "issued_unix_seconds", "expires_unix_seconds", "maximum_attempts", "automatic_retries"}


def check_permit(permit, manifest, cold, *, creating):
    require(type(permit) is dict and set(permit) == PERMIT_FIELDS and
            permit["schema"] == "catechism-qwen-mounted-create-permit/1", "Unexpected create permit")
    role, pair, s = permit["role"], permit["pair"], permit["selection"]
    require(role in wire.ROLES and type(pair) is dict and set(pair) == PAIR_FIELDS
            and pair["schema"] == "catechism-qwen-mounted-pair/1" and pair["decision_sha256"] == DECISION
            and rpc.digest(pair["seed_original_sha256"]) and pair["generation"] == permit["generation"] == GENERATION
            and pair["investigation_id"] == permit["investigation_id"] == INVESTIGATION, "Different investigation or scope")
    require(type(s) is dict and s["role"] == role and s["volume_id"] == pair["volume_id"]
            and digest(s) == permit["selection_sha256"] and _role_ids(pair, role) == (permit["execution_id"], permit["attempt_id"])
            and permit["app_id"] == wire.original.APP and permit["workspace_id"] == WORKSPACE
            and permit["workspace_name"] == PROFILE, "Different volume, role or route")
    require(type(permit["automatic_retries"]) is int and permit["automatic_retries"] == 0
            and type(permit["maximum_attempts"]) is int and permit["maximum_attempts"] == 1, "Unexpected attempt allowance")
    t = permit["ticket_sha256"]
    c = permit["consumption_receipt"]
    require(rpc.digest(t) and set(c) == {"command_id", "sequence", "head", "request_hash"}
            and c["command_id"] == "calibration-" + t + "-start" and rpc.digest(c["head"]) and rpc.digest(c["request_hash"])
            and type(c["sequence"]) is int and c["sequence"] > 1586, "Missing original Ohio consumption")
    first, last = permit["issued_unix_seconds"], permit["expires_unix_seconds"]
    require(type(first) is int and type(last) is int and 0 < first < last
            and (not creating or first <= time.time() < last), "Create window is closed")
    verification = permit["verification_receipt"]
    if role == "calibrate":
        report = wire.validate_verification(cold, pair["volume_id"], s["science"], manifest)
        reader_attempt = _role_ids(pair, "verify")[1]
        require(type(verification) is dict and set(verification) == {"command_id","sequence","head","report_sha256"}
                and verification["command_id"] == "cx-calibration-" + rpc.sha(reader_attempt.encode())
                and type(verification["sequence"]) is int and 1586 < verification["sequence"] < c["sequence"]
                and rpc.digest(verification["head"]) and verification["report_sha256"] == s["verification_sha256"] == report,
                "Prior verified cold result required")
    else:
        require(verification is None and cold is None, "Cold verifier has no previous result")
    prepared = wire.create_bytes(s, manifest)
    require(type(permit["create_request_bytes"]) is int and len(prepared) == permit["create_request_bytes"]
            and rpc.sha(prepared) == permit["create_request_sha256"], "Wire differs from the admitted request")
    return prepared


def publish(path, body):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(body)
        output.flush()
        os.fsync(fd)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.getuid(), "Unexpected private journal")
    return path


async def single_reply(client, api, method_name, raw, deadline, original, received=None):
    """Retain the actual protobuf message and positive RPC trailers. Make one request on the authenticated SDK channel."""
    require(method_name in ("TokenInfoGet", "SandboxCreate"), "Unexpected RPC")
    rpc._check_client(client, api)
    wrapper = getattr(client.stub, method_name)
    method = wrapper.wrapped_method
    cls = getattr(api, method_name + "Request")
    require(wrapper.client is client and wrapper.server_url == rpc.ENDPOINT and wrapper.name == rpc.PREFIX + method_name
            and method.name == wrapper.name and method.request_type is cls and method.reply_type is getattr(api, method_name+"Response"),
            "Unexpected provider route")
    request = cls.FromString(raw)
    require(request.SerializeToString(deterministic=True) == raw, "Changed native request")
    original.update(method=method_name, request=rpc.raw_object(raw), response=None, stream_complete=False)
    method.channel = await client._get_channel(wrapper.server_url)
    left = (deadline - time.monotonic_ns()) / 1e9
    require(0 < left <= rpc.MAX_LEASE_NS / 1e9, "Provider operation deadline passed")
    async with method.open(timeout=left, metadata=None) as stream:
        await stream.send_message(request, end=True)
        await stream.recv_initial_metadata()
        with stream._wrapper:
            header = await stream._stream.recv_data(5)
            require(len(header) == 5 and header[0] == 0, "Incomplete provider response")
            size = int.from_bytes(header[1:], "big")
            require(0 < size <= rpc.MAX_RESPONSE, "Unexpected reply size")
            response = bytes(await stream._stream.recv_data(size))
            require(len(response) == size, "Truncated provider response")
            original["response"] = rpc.raw_object(response)
            if received is not None:
                received(response)
            require(not await stream._stream.recv_data(5), "Unexpected second provider reply")
        await stream.recv_trailing_metadata()
    original["stream_complete"] = True
    return method.reply_type.FromString(response)


async def account(factory, client, api, deadline, original):
    result = await single_reply(client, api, "TokenInfoGet", b"", deadline, original)
    identity = result.WhichOneof("identity")
    owner = (result.user_identity.user_id if identity == "user_identity" else
             result.service_user_identity.service_user_id if identity == "service_user_identity" else None)
    require(rpc.identifier(owner) and result.token_id == factory.token_id and rpc.client_reference(result.token_id) == CLIENT
            and result.workspace_name == PROFILE and result.workspace_id == WORKSPACE
            and (not result.HasField("expires_at") or result.expires_at.seconds == 0 or result.expires_at.seconds > time.time()),
            "Provider workspace or token identity differs")


async def create(permit, manifest, cold, factory, journal, operator_sha):
    request = check_permit(permit, manifest, cold, creating=True)
    pin = digest(permit)
    # O_EXCL also covers concurrent invocations and a process loss before any response.
    publish(journal / "operator-intent.json", canonical_json({"permit_sha256":pin, "attempt_id":permit["attempt_id"]}))
    result = dict(schema="catechism-qwen-mounted-create-original/1", origin="named_mac_operator", operator_sha256=operator_sha,
                  permit_sha256=pin, workspace_id=WORKSPACE, account={}, create={}, sandbox_id=None, state="unknown",
                  observed_unix_seconds=None)
    deadline = time.monotonic_ns() + rpc.MAX_LEASE_NS
    client = None
    try:
        async with asyncio.timeout(rpc.MAX_LEASE_NS / 1e9):
            client, api = await factory.open()
            await account(factory, client, api, deadline, result["account"])
            require(time.time() < permit["expires_unix_seconds"], "Permit expired before send")
            publish(journal / "create-intent.json", canonical_json({"permit_sha256":pin, "request_sha256":rpc.sha(request)}))
            reply = await single_reply(client, api, "SandboxCreate", request, deadline, result["create"],
                                       lambda raw: publish(journal / "create-response.pb", raw))
            require(rpc.identifier(reply.sandbox_id, "sb"), "Missing provider sandbox ID")
            result.update(state="created", sandbox_id=reply.sandbox_id)
    except Exception:
        result["state"] = "unknown"
    finally:
        if client is not None:
            closed = await _close_client(client)
            if not closed:
                publish(journal / "transport-close-unverified.json", canonical_json({"permit_sha256":pin}))
        result["observed_unix_seconds"] = int(time.time())
        publish(journal / "create-original.json", canonical_json(result))
    return result


async def observe(permit, created, factory, operator_sha, expected_task=None):
    """Read the sandbox from this attempt's acknowledged create. Reads can never create a sandbox."""
    permit_pin = digest(permit)
    sandbox = created["sandbox_id"]
    require(created["permit_sha256"] == permit_pin and created["schema"] == "catechism-qwen-mounted-create-original/1"
            and created["state"] == "created" and created["create"]["stream_complete"] is True and rpc.identifier(sandbox, "sb"),
            "Original acknowledged sandbox required")
    result = dict(schema="catechism-qwen-mounted-observation/1", origin="named_mac_operator", operator_sha256=operator_sha,
                  permit_sha256=permit_pin, create_original_sha256=digest(created), sandbox_id=sandbox, task_id=None,
                  observed_unix_seconds=None, state="unknown", account={}, task={}, wait={}, stdout={})
    deadline = time.monotonic_ns() + rpc.MAX_LEASE_NS

    def current():
        require(time.monotonic_ns() < deadline, "Read interval expired")

    client = None
    try:
        async with asyncio.timeout(rpc.MAX_LEASE_NS / 1e9):
            client, api = await factory.open()
            create_reply = created["create"]["response"]
            raw = rpc.unbase64(create_reply["raw_base64"], rpc.MAX_RESPONSE)
            require(rpc.raw_object(raw) == create_reply and api.SandboxCreateResponse.FromString(raw).sandbox_id == sandbox,
                    "Original create reply names a different sandbox")
            await account(factory, client, api, deadline, result["account"])
            task = await observer._read(client, api, "task", rpc.prepare_read("task", sandbox, api=api),
                                        deadline, result["task"], current)
            if task.task_id:
                require(rpc.identifier(task.task_id, "ta") and expected_task in (None, task.task_id), "Different task")
                result["task_id"] = task.task_id
                result["state"] = "task_observed"
            else:
                require(expected_task is None, "Previously bound task unavailable")
                result["state"] = "pending"
            if expected_task is not None:
                wait = await observer._read(client, api, "wait", rpc.prepare_read("status", sandbox, api=api),
                                            deadline, result["wait"], current)
                status = wait.result.status
                require(status in api.GenericResult.GenericStatus.values(), "Unrecognized native status")
                if status == api.GenericResult.GENERIC_STATUS_UNSPECIFIED:
                    result["state"] = "pending"
                elif status != api.GenericResult.GENERIC_STATUS_SUCCESS or wait.result.exitcode != 0:
                    result["state"] = "terminal_unsuccessful"
                else:
                    require(task.task_result.status in (0, api.GenericResult.GENERIC_STATUS_SUCCESS)
                            and task.task_result.exitcode == 0, "Task and sandbox terminal states disagree")
                    request = stdout_request(sandbox)
                    await observer._read(client, api, "stdout", request, deadline, result["stdout"], current, task_id=expected_task)
                    binding = permit["selection_sha256"] if permit["role"] == "verify" else wire.SCIENCE
                    decode_modal_stdout(sandbox_id=sandbox, task_id=expected_task, log_request=request,
                                        log_batches=(rpc.unbase64(p["raw_base64"], observer.MAX_WIRE)
                                                     for p in result["stdout"]["frames"]), binding=binding)
                    result["state"] = "stdout_observed"
    except Exception:
        result["state"] = "unknown"
    finally:
        if client is not None:
            await _close_client(client)
        result["observed_unix_seconds"] = int(time.time())
    return result


def main(argv=None):
    import argparse
    from .catechism_calibration_operator import ProfileFactory
    from .catechism_calibration_stage import _pinned_manifest

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "task", "terminal"))
    parser.add_argument("--permit", type=Path, required=True)
    parser.add_argument("--permit-sha256", required=True)
    parser.add_argument("--operator-sha256", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--cold-report", type=Path)
    args = parser.parse_args(argv)
    operator_sha = rpc.sha(Path(__file__).read_bytes())
    require(sys.platform == "darwin" and args.operator_sha256 == operator_sha, "Different operator or machine")
    raw = _pinned_manifest(args.permit, args.permit_sha256, 65536)
    permit = json.loads(raw)
    require(canonical_json(permit) == raw, "Noncanonical permit")
    manifest = _pinned_manifest(args.manifest, wire.original.PUBLIC_MANIFEST, 65536)
    cold = (_pinned_manifest(args.cold_report, permit["selection"]["verification_sha256"], 4096)
            if args.cold_report is not None else None)
    check_permit(permit, manifest, cold, creating=args.action == "create")
    # The approved Mac operator has one fixed journal across processes for both roles.
    root = private_directory(Path(__file__).resolve().parents[3] / LOCAL_SERIES / "mounted-operator-journal")
    journal = private_directory(root / permit["attempt_id"])
    factory = ProfileFactory(Path.home() / ".modal.toml", PROFILE, CLIENT)
    os.environ.clear()
    os.environ.update(PATH=os.defpath, LANG="C", PYTHONDONTWRITEBYTECODE="1")
    if args.action == "create":
        result = asyncio.run(create(permit, manifest, cold, factory, journal, operator_sha))
        path = journal / "create-original.json"
    else:
        created = json.loads((journal / "create-original.json").read_bytes())
        expected_task = None
        if args.action == "terminal":
            earlier = json.loads((journal / "task-original.json").read_bytes())
            require(earlier["state"] == "task_observed" and earlier["permit_sha256"] == digest(permit)
                    and earlier["create_original_sha256"] == digest(created) and rpc.identifier(earlier["task_id"], "ta"),
                    "Original task observation required")
            expected_task = earlier["task_id"]
        result = asyncio.run(observe(permit, created, factory, operator_sha, expected_task))
        path = journal / ("read-" + str(time.time_ns()) + ".json")
        publish(path, canonical_json(result))
        if result["state"] == "task_observed" and not (journal / "task-original.json").exists():
            publish(journal / "task-original.json", canonical_json(result))
    print(json.dumps(dict(state=result["state"], path=str(path), sha256=digest(result))))
    return 1 if result["state"] == "unknown" else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt) as error:
        print("Mounted operation stopped (" + type(error).__name__ + "). Inspect the private journal.", file=sys.stderr)
        sys.exit(1)
