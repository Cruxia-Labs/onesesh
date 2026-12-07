"""Observe an acknowledged ORDER sandbox once and check its complete numerical output.

The wire transcript is private. These reads create no lab evidence grants, charges,
queue return or provider jobs. Native collection must independently admit the originals.
"""
import asyncio
import time

from . import catechism_calibration_observer as observer
from . import catechism_order_execution as execution
from . import catechism_order_operation as operation
from . import catechism_volume_operator as transport
from . import rust_modal_sandbox_rpc_v1 as rpc
from .catechism_result_stream import decode_modal_stdout
from .catechism_origin import _id
from .contracts import require, digest
from .native_checkpoint_sandbox import stdout_request
from .rust_client_v1 import RustLabError
from .rust_modal_sidecar_v1 import _close_client


def _stdout(sandbox, task, transcript, selection_sha256):
    require(transcript.get("method") == "SandboxGetLogs" and transcript.get("stream_complete") is True
            and transcript.get("eof") is True, "Incomplete Modal stdout observation")
    return decode_modal_stdout(sandbox_id=sandbox, task_id=task,
                log_request=observer._original(transcript["request"], rpc.MAX_PREPARED),
                log_batches=(observer._original(p, observer.MAX_WIRE) for p in transcript["frames"]),
                binding=selection_sha256)


async def _read_provider(sandbox, selection_sha256, factory, expected_task, observation):
    """A bounded authenticated read; retain incomplete RPC originals for reconciliation."""
    client = None
    deadline = time.monotonic_ns() + rpc.MAX_LEASE_NS
    def current():
        require(time.monotonic_ns() < deadline, "ORDER observation deadline expired")
    try:
        async with asyncio.timeout(rpc.MAX_LEASE_NS / 1e9):
            client, api = await factory.open()
            await transport.account(factory, client, api, deadline, observation["account"])
            task = await observer._read(client, api, "task", rpc.prepare_read("task", sandbox, api=api),
                                        deadline, observation["task"], current)
            if not task.task_id:
                require(expected_task is None, "Previously observed ORDER task is unavailable")
                observation["state"] = "pending"
                return None
            require(rpc.identifier(task.task_id, "ta") and expected_task in (None, task.task_id),
                    "A different task is now attached to the ORDER sandbox")
            observation["task_id"] = task.task_id
            wait = await observer._read(client, api, "wait", rpc.prepare_read("status", sandbox, api=api),
                                        deadline, observation["wait"], current)
            result = wait.result
            require(result.status in api.GenericResult.GenericStatus.values(), "Unknown Modal terminal status")
            if result.status == api.GenericResult.GENERIC_STATUS_UNSPECIFIED:
                observation["state"] = "pending"
                return None
            require(task.task_result.status in (0, result.status) and
                    (not task.task_result.status or task.task_result.exitcode == result.exitcode),
                    "Task and sandbox terminal records disagree")
            if result.status != api.GenericResult.GENERIC_STATUS_SUCCESS or result.exitcode != 0:
                observation["state"] = "terminal_unsuccessful"
                return None
            require(task.task_result.exitcode == 0, "Task and sandbox exit codes disagree")
            request = stdout_request(sandbox)
            await observer._read(client, api, "stdout", request, deadline, observation["stdout"],
                                 current, task_id=task.task_id)
            return _stdout(sandbox, task.task_id, observation["stdout"], selection_sha256)
    except Exception as exc:
        observation["failure_type"] = type(exc).__name__
        observation["state"] = "uncertain"
        return None
    finally:
        if client is not None:
            observation["client_closed"] = await _close_client(client)
        observation["observed_unix_seconds"] = int(time.time())


def _unary(record, method, request, reply_type):
    require(record["method"] == method and record["stream_complete"] is True
            and record["request"] == rpc.raw_object(request), "Different or incomplete Modal RPC transcript")
    return reply_type.FromString(observer._original(record["response"], rpc.MAX_RESPONSE))


def _account_record(record, api):
    account = _unary(record, "TokenInfoGet", b"", api.TokenInfoGetResponse)
    require(account.workspace_id == transport.WORKSPACE and account.workspace_name == transport.PROFILE
            and rpc.client_reference(account.token_id) == transport.CLIENT, "Sender account identity differs")


def _owned_create(episode, handle, plan_pin, phase, permit, created):
    from . import catechism_order_sender as sender
    wire = sender.check_permit(permit, creating=False)
    selection = permit["selection"]
    owned = execution.progress(episode, handle, expected_plan_sha256=plan_pin, phase=phase)
    original_id = _id("order-start", owned["item_id"], permit["selection_sha256"], rpc.sha(wire), str(len(wire)))
    command = permit["command"]
    require(owned["start_consumption_id"] == command["command_id"] == original_id
            and command["type"] == "attempt.consume_start"
            and command["payload"] == dict(attempt_id=owned["attempt_id"], worker_id=owned["worker_id"])
            and all(owned[key] == selection[key] for key in sender.RELATION_FIELDS)
            and owned["reservation_nano_usd"] == selection["maximum_nano_usd"],
            "The enrolled request and native start must belong to this exact ORDER attempt")
    start = episode.lab.receipt(original_id, expected_request_hash=digest(command))
    require(start == permit["consume_receipt"] == created["consumption_receipt"]
            and start["outcome"]["status"] == "start_consumed"
            and start["outcome"]["attempt_id"] == owned["attempt_id"]
            and start["outcome"]["worker_id"] == owned["worker_id"],
            "Original ORDER worker-start receipt differs")
    sandbox = created["sandbox_id"]
    original = created["create"]
    require(created["schema"] == "catechism-order-modal-create-original/1"
            and created["state"] == "created" and created["permit_sha256"] == digest(permit)
            and created["selection_sha256"] == permit["selection_sha256"]
            and created["create_request_sha256"] == rpc.sha(wire) and created["workspace_id"] == transport.WORKSPACE
            and original["method"] == "SandboxCreate" and original["stream_complete"] is True
            and original["request"] == rpc.raw_object(wire) and rpc.identifier(sandbox, "sb"),
            "Missing complete original CREATE acknowledgement for this ORDER request")
    ack = observer._original(original["response"], rpc.MAX_RESPONSE)
    api = rpc._sdk()
    require(api.SandboxCreateResponse.FromString(ack).sandbox_id == sandbox,
            "Original provider acknowledgement belongs to a different sandbox")
    _account_record(created["account"], api)
    return owned


def _checked_stage(episode, handle, *, plan, expected_plan_sha256, phase, permit, created,
                   input_original, launcher, bundle, owned, raw, check):
    from . import catechism_order_sender as sender
    delivered = sender.check_input(permit, created, input_original, launcher, bundle)
    require(rpc.sha(delivered) == owned["request_sha256"], "Delivered numerical request differs")
    return operation.verify_turn(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256,
                phase=phase, check=check, expected_request_sha256=owned["request_sha256"], result=raw)


def reopen_candidate(episode, handle, *, plan, expected_plan_sha256, phase, permit, created,
                     input_original, launcher, bundle, observation, expected_observation_sha256, check=None):
    """Check the exact saved observation after restart. This reads files and the lab only."""
    require(digest(observation) == expected_observation_sha256, "Different retained ORDER observation")
    owned = _owned_create(episode, handle, expected_plan_sha256, phase, permit, created)
    sandbox, task_id = created["sandbox_id"], observation["task_id"]
    require(rpc.identifier(task_id, "ta") and observation["schema"] == "catechism-order-modal-observation/1"
            and observation["state"] == "candidate_checked" and observation["native_collection_verified"] is False
            and observation["sandbox_id"] == sandbox and observation["create_original_sha256"] == digest(created)
            and observation["input_original_sha256"] == digest(input_original)
            and observation["selection_sha256"] == permit["selection_sha256"]
            and observation["start_command_id"] == owned["start_consumption_id"]
            and all(observation[k] == owned[k] for k in ("attempt_id","execution_id","item_id","consume_id","request_sha256")),
            "Retained report belongs to a different ORDER worker")
    api = rpc._sdk()
    _account_record(observation["account"], api)
    task = _unary(observation["task"], "SandboxGetTaskId", rpc.prepare_read("task", sandbox, api=api),
                  api.SandboxGetTaskIdResponse)
    wait = _unary(observation["wait"], "SandboxWait", rpc.prepare_read("status", sandbox, api=api),
                  api.SandboxWaitResponse)
    require(task.task_id == task_id and wait.result.status == api.GenericResult.GENERIC_STATUS_SUCCESS
            and wait.result.exitcode == 0 and task.task_result.exitcode == 0
            and task.task_result.status in (0, api.GenericResult.GENERIC_STATUS_SUCCESS),
            "Retained provider status is not a successful terminal result for this task")
    raw = _stdout(sandbox, task_id, observation["stdout"], permit["selection_sha256"])
    require(len(raw) == observation["result_bytes"] and rpc.sha(raw) == observation["result_sha256"],
            "Retained ORDER stdout differs")
    stage = _checked_stage(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256,
                           phase=phase, permit=permit, created=created, input_original=input_original,
                           launcher=launcher, bundle=bundle, owned=owned, raw=raw, check=check)
    require(len(stage) == observation["stage_bytes"] and rpc.sha(stage) == observation["stage_sha256"],
            "Checked ORDER stage differs")
    return stage


async def observe(episode, handle, *, plan, expected_plan_sha256, phase, permit, created, factory,
                  input_original, launcher, bundle, expected_task=None, check=None):
    """Read the original sandbox and validate its scientific output without mutating the lab."""
    require(expected_task is None or rpc.identifier(expected_task, "ta"), "Invalid previous task ID")
    owned = _owned_create(episode, handle, expected_plan_sha256, phase, permit, created)
    sandbox = created["sandbox_id"]
    receipt = dict(schema="catechism-order-modal-observation/1", state="uncertain",
                   execution_id=owned["execution_id"], attempt_id=owned["attempt_id"], item_id=owned["item_id"],
                   start_command_id=owned["start_consumption_id"], consume_id=owned["consume_id"],
                   selection_sha256=permit["selection_sha256"], request_sha256=owned["request_sha256"],
                   create_original_sha256=digest(created), sandbox_id=sandbox, task_id=None,
                   account={}, task={}, wait={}, stdout={}, native_collection_verified=False)
    raw = await _read_provider(sandbox, permit["selection_sha256"], factory, expected_task, receipt)
    if raw is None:
        return receipt, None
    receipt["result_sha256"] = rpc.sha(raw)
    receipt["result_bytes"] = len(raw)
    try:
        stage = _checked_stage(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256,
                               phase=phase, permit=permit, created=created, input_original=input_original,
                               launcher=launcher, bundle=bundle, owned=owned, raw=raw, check=check)
    except (ValueError, KeyError, TypeError, OSError, RustLabError) as exc:
        receipt.update(state="scientific_check_unavailable", failure_type=type(exc).__name__)
        return receipt, None
    receipt.update(state="candidate_checked", input_original_sha256=digest(input_original),
                   stage_sha256=rpc.sha(stage), stage_bytes=len(stage))
    return receipt, stage
