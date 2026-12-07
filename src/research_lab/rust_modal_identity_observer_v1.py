"""Fixed read-only Modal identity/target acquisition; never enrollment authority.

The CLI accepts private read-only configuration/credential descriptors and one
empty private write-only result descriptor. It creates a fresh explicit client;
there is no ambient credential discovery, endpoint selection, listing, deploy,
FunctionMap, fallback or RPC retry. Full returned protobuf originals stay in the
private result. Only ``safe_projection`` is suitable for separately admitted
display. A saved JSON receipt is not an issuer signature or a capability.
"""
from __future__ import annotations

import asyncio
import base64
from contextlib import redirect_stderr, redirect_stdout
from contextvars import ContextVar
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

from . import rust_modal_sidecar_v1 as sidecar

PROFILE = "rust_modal_identity_observation_v1"
CONFIG_PROFILE = "rust_modal_identity_observer_config_v1"
ENDPOINT = "https://api.modal.com"
SDK_VERSION = "1.4.2"
MAX_CONFIG = 16 * 1024
MAX_RESPONSE = 256 * 1024
MAX_CAPTURE = 1024 * 1024
MAX_RESULT = 2 * 1024 * 1024
SOURCE_FILES = ("rust_modal_identity_observer_v1.py", "rust_modal_sidecar_v1.py", "modal_rpc.py")
METHODS = ("TokenInfoGet", "AppGetByDeploymentName", "AppGetLayout", "FunctionGet")
PREFIX = "/modal.client.ModalClient/"
_DEADLINE = ContextVar("rust_modal_identity_original_deadline", default=None)


class ObservationRefusal(ValueError):
    """Only a fixed diagnostic; never include private exception text."""


def need(value, code="modal_identity_refused"):
    if not value:
        raise ObservationRefusal(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def record(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _id(value, prefix=None):
    return (type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) is not None
            and (prefix is None or value.startswith(prefix + "-")))


def source_hashes():
    root = Path(__file__).parent
    return {name: sha((root / name).read_bytes()) for name in SOURCE_FILES}


def client_reference(token_id):
    need(type(token_id) is str and re.fullmatch(r"[\x21-\x7e]{1,512}", token_id) is not None)
    return sha(record({"schema_version": 1, "profile": "rust_modal_selected_client_v1",
                       "endpoint": ENDPOINT, "client_type": "CLIENT_TYPE_CLIENT", "token_id": token_id}))


@dataclass(frozen=True, slots=True)
class Selection:
    app_name: str
    environment_name: str
    function_tag: str
    expected_workspace_name: str
    expected_workspace_id: str | None
    expected_client_reference_sha256: str
    expected_app_id: str | None
    expected_function_id: str | None
    expected_definition_id: str | None
    source_sha256: dict
    per_call_timeout_seconds: int
    overall_timeout_seconds: int

    def validate(self):
        need(all(type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", v) is not None
                 for v in (self.app_name, self.environment_name)), "selector_names")
        need(type(self.function_tag) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,119}",
             self.function_tag) is not None, "selector_function_tag")
        need(_id(self.expected_workspace_name)
             and (self.expected_workspace_id is None or _id(self.expected_workspace_id))
             and _digest(self.expected_client_reference_sha256),
             "selector_account")
        for value, prefix in ((self.expected_app_id, "ap"), (self.expected_function_id, "fu"),
                              (self.expected_definition_id, None)):
            need(value is None or _id(value, prefix), "selector_target_identity")
        need(type(self.source_sha256) is dict and set(self.source_sha256) == set(SOURCE_FILES)
             and all(_digest(v) for v in self.source_sha256.values()), "selector_source_release")
        need(type(self.per_call_timeout_seconds) is int and 1 <= self.per_call_timeout_seconds <= 10
             and type(self.overall_timeout_seconds) is int and 1 <= self.overall_timeout_seconds <= 45,
             "selector_time_bounds")
        return self


def selection(raw):
    try:
        need(type(raw) is bytes and 0 < len(raw) <= MAX_CONFIG, "selector_bounds")
        value = sidecar.decode(raw)
        fields = set(Selection.__dataclass_fields__) | {"schema_version", "profile"}
        need(set(value) == fields and type(value["schema_version"]) is int
             and value.pop("schema_version") == 1 and value.pop("profile") == CONFIG_PROFILE,
             "selector_fields")
        return Selection(**value).validate()
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ObservationRefusal("selector_refused") from None


def _object(raw):
    return {"sha256": sha(raw), "size_bytes": len(raw),
            "raw_base64": base64.b64encode(raw).decode("ascii")}


def _empty_projection():
    return {"workspace_id": None, "environment_name": None, "app_id": None,
            "function_id": None, "definition_id": None}


def _receipt(selected, deadline, sources):
    return {"schema_version": 1, "profile": PROFILE,
        "observation_nonce": os.urandom(32).hex(), "endpoint": ENDPOINT,
        "sdk_version": SDK_VERSION, "source_sha256": sources,
        "selected_client_reference_sha256": selected.expected_client_reference_sha256,
        "selection_sha256": sha(record({name: getattr(selected, name) for name in Selection.__dataclass_fields__})),
        "process": {"pid": os.getpid(), "uid": os.geteuid(), "gid": os.getegid()},
        "started_monotonic_ns": time.monotonic_ns(), "deadline_monotonic_ns": deadline,
        "completed_monotonic_ns": None, "state": "unknown", "diagnostic_code": "not_observed",
        "safe_projection": _empty_projection(), "private_originals": [],
        "provider_issuer_verified": False, "workspace_cap_verified": False,
        "deployment_enrolled": False, "dispatch_authorized": False,
        "compute_start_authorized": False, "cost_known": False, "settled": False}


def _check_client(client, api):
    need(client.server_url == ENDPOINT and client.client_type == api.CLIENT_TYPE_CLIENT
         and client._owner_pid == os.getpid() and client._snapshotted is False
         and client._closed is False
         and client._cancellation_context_event_loop is asyncio.get_running_loop(), "client_binding")


async def _one(client, api, name, request, response_type, selected, deadline, originals):
    need(name in METHODS and type(request) is getattr(api, name + "Request"), "read_method_refused")
    _check_client(client, api)
    method = getattr(client.stub, name)
    need(method.client is client and method.server_url == ENDPOINT and method.name == PREFIX + name,
         "read_method_binding")
    raw_request = request.SerializeToString(deterministic=True)
    need(len(raw_request) <= MAX_CONFIG, "read_request_bounds")
    remaining = (deadline - time.monotonic_ns()) / 1e9
    need(remaining > 0, "observation_deadline")
    call_deadline = min(deadline, time.monotonic_ns() + selected.per_call_timeout_seconds * 1_000_000_000)
    entry = {"ordinal": len(originals), "method": name, "request": _object(raw_request),
        "response": None, "response_size_bytes": None, "state": "unknown",
        "diagnostic_code": "in_flight", "started_monotonic_ns": time.monotonic_ns(),
        "completed_monotonic_ns": None}
    originals.append(entry)  # Preserve an unknown in-flight read on every failure.
    token = _DEADLINE.set(call_deadline)
    try:
        async with asyncio.timeout_at(call_deadline / 1e9):
            response = await method(request, retry=None,
                                    timeout=min(selected.per_call_timeout_seconds, remaining))
        need(type(response) is response_type, "response_type_mismatch")
        size = response.ByteSize()
        entry["response_size_bytes"] = size
        need(type(size) is int and 0 <= size <= MAX_RESPONSE, "response_size_exceeded")
        raw = response.SerializeToString()
        need(len(raw) == size, "response_size_changed")
        total = sum(x["request"]["size_bytes"] + (x["response"]["size_bytes"] if x["response"] else 0)
                    for x in originals)
        need(total + len(raw) <= MAX_CAPTURE, "capture_size_exceeded")
        entry["response"] = _object(raw)
        entry["state"] = "response_received"
        entry["diagnostic_code"] = "response_received"
        # Preserve late originals without promoting their derived projection.
        need(time.monotonic_ns() < deadline, "observation_deadline")
        return response
    except ObservationRefusal as failure:
        entry["diagnostic_code"] = str(failure)
        raise
    except (Exception, asyncio.CancelledError):
        entry["diagnostic_code"] = "read_rpc_unknown"
        raise ObservationRefusal("read_rpc_unknown") from None
    finally:
        _DEADLINE.reset(token)
        entry["completed_monotonic_ns"] = time.monotonic_ns()


async def _observe(client, api, selected, credentials_token_id, deadline, sources):
    """Internal fixed read sequence; fixture clients are not production proofs."""
    selected.validate()
    result = _receipt(selected, deadline, sources)
    originals, view = result["private_originals"], result["safe_projection"]
    try:
        need(client_reference(credentials_token_id) == selected.expected_client_reference_sha256,
             "selected_client_mismatch")
        token = await _one(client, api, "TokenInfoGet", api.TokenInfoGetRequest(),
                           api.TokenInfoGetResponse, selected, deadline, originals)
        # An explicit exact name permits the first authenticated ID acquisition.
        # A supplied ID adds a second constraint; neither constraint may switch
        # the selected client/account or authorize another lookup/fallback.
        need(token.token_id == credentials_token_id and token.workspace_name == selected.expected_workspace_name
             and _id(token.workspace_id) and (selected.expected_workspace_id is None
             or token.workspace_id == selected.expected_workspace_id), "selected_workspace_mismatch")
        identity_kind = token.WhichOneof("identity")
        need(identity_kind in {"user_identity", "service_user_identity"}, "account_identity_missing")
        identity_id = (token.user_identity.user_id if identity_kind == "user_identity"
                       else token.service_user_identity.service_user_id)
        need(_id(identity_id), "account_identity_missing")
        need(not token.HasField("expires_at") or token.expires_at.seconds == 0
             or token.expires_at.seconds > time.time(), "selected_credential_expired")
        view["workspace_id"] = token.workspace_id
        app = await _one(client, api, "AppGetByDeploymentName", api.AppGetByDeploymentNameRequest(
            name=selected.app_name, environment_name=selected.environment_name),
            api.AppGetByDeploymentNameResponse, selected, deadline, originals)
        need(app.environment_name == selected.environment_name, "selected_environment_mismatch")
        view["environment_name"] = app.environment_name
        if not app.app_id:
            result.update(state="target_absent", diagnostic_code="selected_app_absent")
            return result
        need(_id(app.app_id, "ap") and (selected.expected_app_id is None
             or app.app_id == selected.expected_app_id), "selected_app_mismatch")
        view["app_id"] = app.app_id
        layout = await _one(client, api, "AppGetLayout", api.AppGetLayoutRequest(app_id=app.app_id),
                            api.AppGetLayoutResponse, selected, deadline, originals)
        function_id = layout.app_layout.function_ids.get(selected.function_tag)
        if function_id is None:
            result.update(state="target_absent", diagnostic_code="selected_function_absent")
            return result
        need(_id(function_id, "fu") and selected.function_tag not in layout.app_layout.class_ids
             and (selected.expected_function_id is None or function_id == selected.expected_function_id),
             "selected_function_mismatch")
        function = await _one(client, api, "FunctionGet", api.FunctionGetRequest(app_name=selected.app_name,
            object_tag=selected.function_tag, environment_name=selected.environment_name),
            api.FunctionGetResponse, selected, deadline, originals)
        need(function.function_id == function_id and function.HasField("handle_metadata"),
             "selected_function_mismatch")
        metadata = function.handle_metadata
        need(_id(metadata.definition_id) and metadata.function_name == selected.function_tag
             and metadata.function_type == api.Function.FUNCTION_TYPE_FUNCTION
             and metadata.is_method is False and not metadata.use_function_id and not metadata.use_method_name
             and (selected.expected_definition_id is None
                  or metadata.definition_id == selected.expected_definition_id), "selected_definition_mismatch")
        view["function_id"], view["definition_id"] = function_id, metadata.definition_id
        result.update(state="observed", diagnostic_code="selected_identity_target_observed")
    except ObservationRefusal as failure:
        result.update(state="unknown", diagnostic_code=str(failure))
    except (Exception, asyncio.CancelledError):
        result.update(state="unknown", diagnostic_code="observation_unknown")
    finally:
        result["completed_monotonic_ns"] = time.monotonic_ns()
    return result


async def _guarded_read(client, method, request, *, timeout=None, metadata=None):
    deadline = _DEADLINE.get()
    need(method.name in {PREFIX + name for name in METHODS} and type(deadline) is int, "read_method_refused")
    need(metadata is None, "read_metadata_refused")

    async def guarded():
        remaining = (deadline - time.monotonic_ns()) / 1e9
        need(remaining > 0 and (timeout is None or (type(timeout) in {float, int} and timeout > 0)),
             "observation_deadline")
        return await method(request, timeout=remaining if timeout is None else min(timeout, remaining), metadata=None)

    return await client._call_safely(guarded(), method.name)


def _identity_client_type(base):
    class IdentityClient(base):
        async def _call_unary(self, method, request, *, timeout=None, metadata=None):
            return await _guarded_read(self, method, request, timeout=timeout, metadata=metadata)
    return IdentityClient


async def _production_client(credentials):
    # Specialized form of the sidecar's fixed factory. No readiness RPC is
    # necessary: TokenInfoGet is the first authenticated read and is retained.
    need(not any(k == "modal" or k.startswith("modal.") for k in sys.modules), "fresh_process_required")
    need(set(os.environ) <= {"PATH", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}, "ambient_environment_refused")
    os.environ["MODAL_CONFIG_PATH"] = "/dev/null"
    os.environ["MODAL_PROFILE"] = "default"
    os.environ["MODAL_LOGLEVEL"] = "ERROR"
    from .modal_rpc import _sdk
    api = _sdk()
    from modal.client import _Client
    client = _identity_client_type(_Client)(ENDPOINT, api.CLIENT_TYPE_CLIENT,
                                           (credentials["token_id"], credentials["token_secret"]))
    try:
        await client._open()
        _check_client(client, api)
        return client, api
    except BaseException:
        await sidecar._close_client(client)
        raise


async def _run(selected, credentials):
    selected.validate()
    sources = source_hashes()
    need(sources == selected.source_sha256, "observer_source_release_mismatch")
    deadline = time.monotonic_ns() + selected.overall_timeout_seconds * 1_000_000_000
    result = _receipt(selected, deadline, sources)
    client = None
    token = _DEADLINE.set(deadline)
    try:
        async with asyncio.timeout(selected.overall_timeout_seconds):
            client, api = await _production_client(credentials)
            result = await _observe(client, api, selected, credentials["token_id"], deadline, sources)
    except (Exception, asyncio.CancelledError):
        result.update(state="unknown", diagnostic_code="client_or_observation_unavailable")
    finally:
        _DEADLINE.reset(token)
        if client is not None and not await sidecar._close_client(client):
            result.update(state="unknown", diagnostic_code="client_cleanup_unknown")
        result["completed_monotonic_ns"] = time.monotonic_ns()
    return result


def _private_output(fd):
    need(type(fd) is int and fd >= 3, "private_result_descriptor")
    need(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY, "private_result_descriptor")
    before = os.fstat(fd)
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == 0
         and before.st_uid in {0, os.geteuid()} and stat.S_IMODE(before.st_mode) == 0o600,
         "private_result_descriptor")
    need(os.lseek(fd, 0, os.SEEK_CUR) == 0, "private_result_descriptor")
    return before


def _write_private(fd, raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_RESULT, "private_result_bounds")
    before = _private_output(fd)
    offset = 0
    while offset < len(raw):
        count = os.write(fd, raw[offset:])
        need(count > 0, "private_result_write")
        offset += count
    os.fsync(fd)
    after = os.fstat(fd)
    need(after.st_size == len(raw) and all(getattr(before, name) == getattr(after, name)
         for name in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink")),
         "private_result_changed")


def main():
    held = []
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
             and not sys.flags.optimize and len(sys.argv) == 4, "isolated_process_required")
        held = [int(v) for v in sys.argv[1:]]
        need(len(set(held)) == 3 and all(v >= 3 for v in held), "private_descriptors_required")
        cfg_raw = sidecar._descriptor(held.pop(0), MAX_CONFIG)
        credentials_raw = sidecar._descriptor(held.pop(0), 4096)
        selected = selection(cfg_raw)
        credentials = sidecar.decode(credentials_raw)
        need(set(credentials) == {"token_id", "token_secret"} and all(type(v) is str
             and re.fullmatch(r"[\x21-\x7e]{1,512}", v) is not None for v in credentials.values()),
             "private_credentials_refused")
        need(client_reference(credentials["token_id"]) == selected.expected_client_reference_sha256,
             "selected_client_mismatch")
        _private_output(held[0])  # Refuse missing custody before opening the client.
        with redirect_stdout(sidecar._Quiet()), redirect_stderr(sidecar._Quiet()):
            result = asyncio.run(_run(selected, credentials))
            _write_private(held[0], record(result))
        os.write(1, b"modal_identity_observation_written\n")
        return 0
    except BaseException:
        os.write(2, b"modal_identity_observer_unavailable\n")
        return 2
    finally:
        for fd in held:
            try:
                os.close(fd)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
