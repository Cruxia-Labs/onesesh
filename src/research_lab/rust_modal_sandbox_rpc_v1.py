"""Fixed Modal Sandbox protobuf acquisition, never dispatch/accounting authority.

Import does not load Modal or credentials. A fresh explicit client per exchange
retains TokenInfoGet and the selected operation on that same client. Full protobuf
originals are PRIVATE; they are serialization originals, not HTTP/2 wire captures.
Only the installed producer/peer boundary can promote them in Rust. Calling this
Python API twice is not durable exactly-once authority; Rust owns phase tickets.
"""
from __future__ import annotations

import asyncio
import base64
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sys
import time

from . import rust_modal_sidecar_v1 as old_sidecar
from .modal_rpc import PROTO_SHA256, SDK_VERSION, _sdk

ENDPOINT = "https://api.modal.com"
PREFIX = "/modal.client.ModalClient/"
CONFIG_PROFILE = "rust_modal_sandbox_rpc_config_v1"
FRAME_PROFILE = "rust_modal_sandbox_ipc_v1"
RESULT_PROFILE = "rust_modal_sandbox_result_ipc_v1"
ORIGINAL_PROFILE = "rust_modal_sandbox_original_v1"
MAX_FRAME = 3 * 1024 * 1024
MAX_PREPARED = 1024 * 1024
MAX_RESPONSE = 256 * 1024
MAX_CONFIG = 64 * 1024
MAX_LEASE_NS = 30_000_000_000
METHODS = ("TokenInfoGet", "SandboxCreate", "SandboxStdinWrite", "SandboxWait", "SandboxGetTaskId")
SOURCE_FILES = ("rust_modal_sandbox_rpc_v1.py", "rust_modal_sandbox_sidecar_v1.py",
                "rust_modal_sidecar_v1.py", "modal_rpc.py")
REASONS = frozenset({"identity_observed", "created", "bootstrapped", "pending", "terminal",
    "task_observed", "expired", "duplicate_consumption", "capacity", "request_refused",
    "workspace_mismatch", "response_refused", "rpc_unknown", "client_unavailable",
    "cleanup_unknown", "source_mismatch"})
_CALL = ContextVar("sandbox_original_rpc_call", default=None)


class SandboxRefusal(ValueError):
    """Fixed code only. Never include request, SDK exception or credential text."""


def need(ok, code="request_refused"):
    if not ok:
        raise SandboxRefusal(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def identifier(value, prefix=None):
    return (type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) is not None
            and (prefix is None or (value.startswith(prefix + "-")
                                    and len(value) > len(prefix) + 1)))


def _unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out)
        out[key] = value
    return out


def _integer(raw):
    need(len(raw) <= 20)
    value = int(raw)
    need(-(2**63) <= value < 2**63)
    return value


def _number(_):
    raise SandboxRefusal("request_refused")


def decode(raw, maximum=MAX_FRAME):
    need(type(raw) is bytes and 0 < len(raw) <= maximum)
    value = None
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                           parse_int=_integer, parse_float=_number, parse_constant=_number)
        stack = [(value, 0)]
        count = 0
        while stack:
            item, depth = stack.pop()
            count += 1
            need(count <= 32768 and depth <= 32)
            if type(item) is dict:
                stack.extend((v, depth + 1) for v in item.values())
            elif type(item) is list:
                stack.extend((v, depth + 1) for v in item)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        value = None
    need(type(value) is dict)
    return value


def record(value):
    raw = None
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        pass
    need(raw is not None and 0 < len(raw) <= MAX_FRAME)
    return raw


def unbase64(value, maximum, *, empty=False):
    raw = None
    try:
        if type(value) is str and len(value) <= 4 * ((maximum + 2) // 3):
            decoded = base64.b64decode(value, validate=True)
            if len(decoded) <= maximum and (empty or decoded) and base64.b64encode(decoded).decode("ascii") == value:
                raw = decoded
    except (ValueError, TypeError, UnicodeError):
        pass
    need(raw is not None)
    return raw


def source_hashes():
    root = Path(__file__).parent
    return {name: sha((root / name).read_bytes()) for name in SOURCE_FILES}


def client_reference(token_id):
    need(type(token_id) is str and re.fullmatch(r"[\x21-\x7e]{1,512}", token_id) is not None)
    return sha(record({"schema_version": 1, "profile": "rust_modal_selected_client_v1",
        "endpoint": ENDPOINT, "client_type": "CLIENT_TYPE_CLIENT", "token_id": token_id}))


@dataclass(frozen=True, slots=True)
class Config:
    expected_workspace_name: str
    expected_workspace_id: str | None
    expected_client_reference_sha256: str
    app_id: str
    image_id: str
    definition_sha256: str
    resource_profile_sha256: str
    network_policy_sha256: str
    cpu_request_milli: int
    cpu_limit_milli: int
    memory_request_mib: int
    memory_limit_mib: int
    lifetime_seconds: int
    entrypoint_args: tuple[str, ...]
    allowed_cidrs: tuple[str, ...]
    adapter_release_sha256: str
    worker_release_sha256: str
    image_manifest_sha256: str
    source_sha256: dict

    def validate(self):
        need(identifier(self.expected_workspace_name)
             and (self.expected_workspace_id is None or identifier(self.expected_workspace_id)))
        need(identifier(self.app_id, "ap") and identifier(self.image_id, "im"))
        need(all(digest(v) for v in (self.expected_client_reference_sha256, self.definition_sha256,
            self.resource_profile_sha256, self.network_policy_sha256, self.adapter_release_sha256,
            self.worker_release_sha256, self.image_manifest_sha256)))
        need(type(self.cpu_request_milli) is int and 0 < self.cpu_request_milli <= 64000
             and type(self.cpu_limit_milli) is int and self.cpu_request_milli == self.cpu_limit_milli
             and type(self.memory_request_mib) is int and 0 < self.memory_request_mib <= 262144
             and type(self.memory_limit_mib) is int and self.memory_request_mib == self.memory_limit_mib
             and type(self.lifetime_seconds) is int and 1 <= self.lifetime_seconds <= 3600)
        need(type(self.entrypoint_args) in {tuple, list} and 1 <= len(self.entrypoint_args) <= 24
             and all(type(v) is str and 0 < len(v) <= 8192 and "\0" not in v for v in self.entrypoint_args)
             and sum(len(v) for v in self.entrypoint_args) <= 32768)
        need(type(self.allowed_cidrs) in {tuple, list} and 1 <= len(self.allowed_cidrs) <= 8
             and all(type(v) is str for v in self.allowed_cidrs)
             and list(self.allowed_cidrs) == sorted(set(self.allowed_cidrs)))
        for cidr in self.allowed_cidrs:
            valid = False
            try:
                net = ipaddress.ip_network(cidr, strict=True)
                valid = str(net) == cidr and net.prefixlen == net.max_prefixlen
            except (ValueError, TypeError):
                pass
            need(valid)
        need(type(self.source_sha256) is dict and set(self.source_sha256) == set(SOURCE_FILES)
             and all(digest(v) for v in self.source_sha256.values()))
        need(sha(record(network_profile(self))) == self.network_policy_sha256
             and sha(record(resource_profile(self))) == self.resource_profile_sha256)
        return self


def network_profile(config):
    return {"schema_version": 1, "profile": "rust_modal_sandbox_network_policy_v1",
            "allowed_cidrs": list(config.allowed_cidrs)}


def resource_profile(config):
    return {"schema_version": 1, "profile": "rust_modal_sandbox_resource_profile_v1",
        **{k: getattr(config, k) for k in ("cpu_request_milli", "cpu_limit_milli", "memory_request_mib",
             "memory_limit_mib", "lifetime_seconds", "network_policy_sha256")}}


def config(raw):
    value = decode(raw, MAX_CONFIG)
    need(set(value) == set(Config.__dataclass_fields__) | {"schema_version", "profile"})
    schema, profile = value.pop("schema_version"), value.pop("profile")
    need(type(schema) is int and schema == 1 and profile == CONFIG_PROFILE)
    return Config(**value).validate()


def config_document(value):
    value.validate()
    return {"schema_version": 1, "profile": CONFIG_PROFILE,
            **{k: getattr(value, k) for k in Config.__dataclass_fields__}}


def definition(config, api=None):
    config.validate()
    api = api or _sdk()
    return api.Sandbox(entrypoint_args=list(config.entrypoint_args), image_id=config.image_id,
        timeout_secs=config.lifetime_seconds,
        resources=api.Resources(milli_cpu=config.cpu_request_milli, milli_cpu_max=config.cpu_limit_milli,
            memory_mb=config.memory_request_mib, memory_mb_max=config.memory_limit_mib),
        network_access=api.NetworkAccess(network_access_type=api.NetworkAccess.NetworkAccessType.ALLOWLIST,
                                         allowed_cidrs=list(config.allowed_cidrs)))


def prepare_create(config, api=None):
    api = api or _sdk()
    d = definition(config, api)
    need(sha(d.SerializeToString(deterministic=True)) == config.definition_sha256)
    return api.SandboxCreateRequest(app_id=config.app_id, definition=d).SerializeToString(deterministic=True)


def _packet(raw, config, value=None):
    p = decode(raw, MAX_PREPARED)
    need(raw == record(p) and set(p) == {"schema_version", "profile", "launch", "sandbox"}
         and type(p["schema_version"]) is int and p["schema_version"] == 2
         and p["profile"] == "rust_remote_tiny_sandbox_bootstrap_v2")
    binding, launch = p["sandbox"], p["launch"]
    need(type(binding) is dict and set(binding) == {"sandbox_id", "task_id"}
         and identifier(binding["sandbox_id"], "sb") and identifier(binding["task_id"], "ta"))
    ids = ("authority_generation", "execution_id", "attempt_id", "worker_id")
    hashes = ("request_nonce", "request_sha256", "tiny_instrument_sha256", "adapter_release_sha256",
              "worker_release_sha256", "image_manifest_sha256", "capability")
    need(type(launch) is dict and set(launch) == set(ids + hashes) | {"schema_version", "profile"}
         and type(launch["schema_version"]) is int and launch["schema_version"] == 2
         and launch["profile"] == "rust_remote_tiny_launch_v2"
         and all(identifier(launch[k]) for k in ids) and all(digest(launch[k]) for k in hashes)
         and all(launch[k] == getattr(config, k) for k in
                 ("adapter_release_sha256", "worker_release_sha256", "image_manifest_sha256")))
    if value is not None:
        need(all(launch[k] == value[k] for k in ("authority_generation", "attempt_id", "worker_id")))
    return p


def prepare_bootstrap(config, packet, api=None):
    config.validate()
    p = _packet(packet, config)
    api = api or _sdk()
    return api.SandboxStdinWriteRequest(sandbox_id=p["sandbox"]["sandbox_id"], input=packet,
                                       index=1, eof=True).SerializeToString(deterministic=True)


def prepare_read(phase, sandbox_id, *, task_timeout_seconds=1, api=None):
    need(identifier(sandbox_id, "sb") and phase in {"status", "task"})
    api = api or _sdk()
    if phase == "status":
        r = api.SandboxWaitRequest(sandbox_id=sandbox_id, timeout=0)
    else:
        need(type(task_timeout_seconds) is int and 1 <= task_timeout_seconds <= 10)
        r = api.SandboxGetTaskIdRequest(sandbox_id=sandbox_id, timeout=task_timeout_seconds,
                                      wait_until_ready=False)
    return r.SerializeToString(deterministic=True)


def request(raw):
    v = decode(raw)
    fields = {"schema_version", "profile", "phase", "exchange_nonce", "authority_generation",
        "attempt_id", "worker_id", "consumption_command_id", "consumption_sequence",
        "deadline_monotonic_ns", "prepared_proto_base64", "prepared_proto_sha256"}
    need(set(v) == fields and type(v["schema_version"]) is int and v["schema_version"] == 1
         and v["profile"] == FRAME_PROFILE and v["phase"] in {"identity", "create", "bootstrap", "status", "task"}
         and digest(v["exchange_nonce"]) and identifier(v["authority_generation"])
         and type(v["deadline_monotonic_ns"]) is int and 0 < v["deadline_monotonic_ns"] < 2**63
         and type(v["consumption_sequence"]) is int)
    if v["phase"] == "identity":
        need(v["consumption_sequence"] == 0 and all(v[k] == "" for k in
             ("attempt_id", "worker_id", "consumption_command_id")))
    else:
        need(0 < v["consumption_sequence"] < 2**63 and all(identifier(v[k]) for k in
             ("attempt_id", "worker_id", "consumption_command_id")))
    prepared = unbase64(v["prepared_proto_base64"], MAX_PREPARED, empty=v["phase"] == "identity")
    need(digest(v["prepared_proto_sha256"]) and sha(prepared) == v["prepared_proto_sha256"])
    if v["phase"] == "identity":
        need(prepared == b"")
    return v, prepared


def prepared(config, value, raw, api):
    phase = value["phase"]
    if phase == "identity":
        need(raw == b"")
        return api.TokenInfoGetRequest()
    names = {"create": "SandboxCreateRequest", "bootstrap": "SandboxStdinWriteRequest",
             "status": "SandboxWaitRequest", "task": "SandboxGetTaskIdRequest"}
    r = getattr(api, names[phase])()
    valid = True
    try:
        r.ParseFromString(raw)
    except Exception:
        valid = False
    need(valid)
    if phase == "create":
        expected = prepare_create(config, api)
    elif phase == "bootstrap":
        p = _packet(r.input, config, value)
        need(r.sandbox_id == p["sandbox"]["sandbox_id"])
        expected = prepare_bootstrap(config, r.input, api)
    elif phase == "status":
        expected = prepare_read(phase, r.sandbox_id, api=api)
    else:
        need(math.isfinite(r.timeout) and r.timeout == int(r.timeout))
        expected = prepare_read(phase, r.sandbox_id, task_timeout_seconds=int(r.timeout), api=api)
    need(expected == raw)
    return r


def raw_object(raw):
    return {"raw_base64": base64.b64encode(raw).decode("ascii"), "sha256": sha(raw), "size_bytes": len(raw)}


def _check_client(client, api):
    need(client.server_url == ENDPOINT and client.client_type == api.CLIENT_TYPE_CLIENT
         and client._owner_pid == os.getpid() and not client._snapshotted and not client._closed
         and client._cancellation_context_event_loop is asyncio.get_running_loop(), "client_unavailable")


async def _guarded_unary(client, method, r, *, timeout=None, metadata=None):
    call = _CALL.get()
    need(call is not None and method.name == PREFIX + call[1] and call[1] in METHODS
         and metadata is None, "request_refused")
    async def guarded():
        left = (call[0] - time.monotonic_ns()) / 1e9
        need(left > 0, "expired")
        need(timeout is None or type(timeout) in {int, float} and math.isfinite(timeout) and timeout > 0)
        call[2]["rpc_entered"] = True
        return await method(r, timeout=left if timeout is None else min(timeout, left), metadata=None)
    return await client._call_safely(guarded(), method.name)


def _client_type(base):
    class SandboxClient(base):
        async def _call_unary(self, method, r, *, timeout=None, metadata=None):
            return await _guarded_unary(self, method, r, timeout=timeout, metadata=metadata)
    return SandboxClient


class ProductionFactory:
    """Installed process only. Wire JSON cannot supply this constructor/client."""
    def __init__(self, credentials):
        need(not any(k == "modal" or k.startswith("modal.") for k in sys.modules), "client_unavailable")
        need(set(os.environ) <= {"PATH", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}, "client_unavailable")
        need(type(credentials) is dict and set(credentials) == {"token_id", "token_secret"}
             and all(type(v) is str and re.fullmatch(r"[\x21-\x7e]{1,512}", v) for v in credentials.values()))
        os.environ.update(MODAL_CONFIG_PATH="/dev/null", MODAL_PROFILE="default", MODAL_LOGLEVEL="ERROR")
        self.api = _sdk()
        from modal.client import _Client
        self._type = _client_type(_Client)
        self._credentials = dict(credentials)

    @property
    def token_id(self):
        return self._credentials["token_id"]

    async def open(self):
        client = self._type(ENDPOINT, self.api.CLIENT_TYPE_CLIENT,
                            (self._credentials["token_id"], self._credentials["token_secret"]))
        try:
            await client._open()
            _check_client(client, self.api)
            return client, self.api
        except BaseException:
            await old_sidecar._close_client(client)
            raise


async def _one(client, api, name, r, deadline, destination):
    need(name in METHODS and type(r) is getattr(api, name + "Request"))
    destination.update(method=name, request=raw_object(r.SerializeToString(deterministic=True)),
                       response=None, rpc_entered=False, response_size=None)
    _check_client(client, api)
    method = getattr(client.stub, name)
    need(method.client is client and method.server_url == ENDPOINT
         and method.name == PREFIX + name)
    token = _CALL.set((deadline, name, destination))
    try:
        left = (deadline - time.monotonic_ns()) / 1e9
        need(left > 0, "expired")
        response = await method(r, retry=None, timeout=left)
        need(type(response) is getattr(api, name + "Response"), "response_refused")
        size = response.ByteSize()
        destination["response_size"] = size
        need(type(size) is int and 0 <= size <= MAX_RESPONSE, "response_refused")
        raw = response.SerializeToString()
        need(len(raw) == size, "response_refused")
        destination["response"] = raw_object(raw)
        need(time.monotonic_ns() < deadline, "expired")
        return response
    finally:
        _CALL.reset(token)


def _projection(phase, response, r, api):
    if phase == "create":
        need(identifier(response.sandbox_id, "sb"), "response_refused")
        return "created", response.sandbox_id, None, None, None
    if phase == "bootstrap":
        need(response.SerializeToString() == b"", "response_refused")
        return "bootstrapped", r.sandbox_id, None, None, None
    if phase == "task":
        task = response.task_id if response.HasField("task_id") and response.task_id else None
        need(task is None or identifier(task, "ta"), "response_refused")
        status = int(response.task_result.status) if response.HasField("task_result") else None
        need(status is None or 0 <= status <= 7, "response_refused")
        if status:
            return "terminal", r.sandbox_id, task, status, _exitcode(status, response.task_result)
        return "task_observed" if task else "pending", r.sandbox_id, task, status, None
    status = int(response.result.status)
    need(0 <= status <= 7, "response_refused")
    code = None if status == 0 else _exitcode(status, response.result)
    return "pending" if status == 0 else "terminal", r.sandbox_id, None, status, code


def _exitcode(status, result):
    # Match the pinned SDK's Sandbox return-code projection. This is observed
    # process status, never financial finality or proof that custody completed.
    return 124 if status == 4 else 137 if status == 3 else result.exitcode


def initial_result(value, frame, sources, selected_config=None, sidecar_config_sha256=None):
    original = {"schema_version": 1, "profile": ORIGINAL_PROFILE, "frame_sha256": sha(frame),
        "source_sha256": sources, "endpoint": ENDPOINT, "sdk_version": SDK_VERSION,
        "config_sha256": sha(record(config_document(selected_config))) if selected_config else None,
        "sidecar_config_sha256": sidecar_config_sha256,
        "descriptor_sha256": PROTO_SHA256, "client_reference_sha256": None,
        "workspace_id": None, "workspace_name": None,
        "process": {"pid": os.getpid(), "uid": os.geteuid(), "gid": os.getegid()},
        "started_monotonic_ns": time.monotonic_ns(), "deadline_monotonic_ns": value["deadline_monotonic_ns"],
        "completed_monotonic_ns": None, "token_info": None, "operation": None, "outcome": "unknown"}
    return {"schema_version": 1, "profile": RESULT_PROFILE, "exchange_nonce": value["exchange_nonce"],
        "phase": value["phase"], "prepared_proto_sha256": value["prepared_proto_sha256"],
        "state": "unknown", "reason": "rpc_unknown", "sandbox_id": None, "task_id": None,
        "provider_status": None, "exit_code": None, "private_original": original}


async def exchange(config, frame, factory, *, sidecar_config_sha256=None):
    """Internal trusted-IPC implementation. Injected factories are fixtures only."""
    config.validate()
    need(sidecar_config_sha256 is None or digest(sidecar_config_sha256))
    value, raw = request(frame)
    sources = source_hashes()
    result = initial_result(value, frame, sources, config, sidecar_config_sha256)
    original, client = result["private_original"], None
    account = {}
    deadline = value["deadline_monotonic_ns"]
    try:
        need(sources == config.source_sha256, "source_mismatch")
        need(0 < deadline - time.monotonic_ns() <= MAX_LEASE_NS, "expired")
        need(value["phase"] == "identity" or config.expected_workspace_id is not None,
             "workspace_mismatch")
        need(client_reference(factory.token_id) == config.expected_client_reference_sha256, "workspace_mismatch")
        original["client_reference_sha256"] = client_reference(factory.token_id)
        async with asyncio.timeout_at(deadline / 1e9):
            client, api = await factory.open()
            r = prepared(config, value, raw, api)
            token_info = await _one(client, api, "TokenInfoGet", api.TokenInfoGetRequest(), deadline, account)
            original["token_info"] = {k: account[k] for k in ("request", "response")}
            need(token_info.token_id == factory.token_id
                 and token_info.workspace_name == config.expected_workspace_name
                 and identifier(token_info.workspace_id)
                 and (config.expected_workspace_id is None or token_info.workspace_id == config.expected_workspace_id),
                 "workspace_mismatch")
            kind = token_info.WhichOneof("identity")
            need(kind in {"user_identity", "service_user_identity"}, "workspace_mismatch")
            owner = token_info.user_identity.user_id if kind == "user_identity" else token_info.service_user_identity.service_user_id
            need(identifier(owner) and (not token_info.HasField("expires_at") or token_info.expires_at.seconds == 0
                 or token_info.expires_at.seconds > time.time()), "workspace_mismatch")
            original.update(workspace_id=token_info.workspace_id, workspace_name=token_info.workspace_name)
            if value["phase"] == "identity":
                result.update(state="identity_observed", reason="identity_observed")
            else:
                op = {}
                original["operation"] = op
                name = {"create": "SandboxCreate", "bootstrap": "SandboxStdinWrite",
                        "status": "SandboxWait", "task": "SandboxGetTaskId"}[value["phase"]]
                response = await _one(client, api, name, r, deadline, op)
                state, sb, task, status, code = _projection(value["phase"], response, r, api)
                result.update(state=state, reason=state, sandbox_id=sb, task_id=task,
                              provider_status=status, exit_code=code)
    except SandboxRefusal as failure:
        result.update(state="unknown", reason=str(failure) if str(failure) in REASONS else "request_refused")
    except (Exception, asyncio.CancelledError):
        result.update(state="unknown", reason="rpc_unknown")
    finally:
        if "request" in account:
            original["token_info"] = {k: account.get(k) for k in ("request", "response")}
        if client is not None and not await old_sidecar._close_client(client):
            result.update(state="unknown", reason="cleanup_unknown")
        if time.monotonic_ns() >= deadline:
            result.update(state="unknown", reason="expired")
        original["completed_monotonic_ns"] = time.monotonic_ns()
        original["outcome"] = result["reason"]
    record(result)  # Entire private reply is bounded before any socket output.
    return result
