"""One-shot bridge for a price-capped, InferenceNet-only Kimi investigator session.

The Rust owner supplies the immutable request and consumed operating-policy binding.
Private acknowledgement and recovery files use the established provider protocol.
"""
from __future__ import annotations

from collections.abc import Mapping
from collections import deque
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import ssl
import sys

from . import rust_provider_bridge_v1 as bridge
from .contracts import canonical_json
from .kimi_capped_request_v1 import _NumberToken, _client_functions
from .providers import KIMI, MAX_TOOL_ARGUMENT_BYTES, MAX_TOOL_CALLS, TransportResponse, _response_json


PROFILE = "investigator_provider_kimi_session_max_price_v1"
ADAPTER = "rust_kimi_session_bridge_v1"
SOURCE_FILES = (*bridge.SOURCE_FILES, "kimi_capped_request_v1.py", ADAPTER + ".py")
need = bridge._need


def _named(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", value) is not None


def _tool_ids(message):
    allowed = {"role", "content", "reasoning", "reasoning_content", "reasoning_details", "annotations",
               "refusal", "tool_calls"}
    need(set(message) <= allowed and all(message.get(key) is None or type(message[key]) is str
         for key in ("content", "reasoning", "reasoning_content", "refusal")), "assistant_message")
    for name in ("reasoning_details", "annotations"):
        values = message.get(name)
        need(values is None or type(values) is list and all(type(v) is dict for v in values), "assistant_details")
    calls = message.get("tool_calls")
    need(type(calls) is list and 0 < len(calls) <= MAX_TOOL_CALLS and not message.get("refusal"),
         "assistant_tool_calls")
    ids = []
    for call in calls:
        bridge._fields(call, {"id", "type", "function"}, "history_tool_fields")
        fn = call["function"]
        bridge._fields(fn, {"name", "arguments"}, "history_function_fields")
        need(call["type"] == "function" and _named(call["id"]) and call["id"] not in ids
             and _named(fn["name"]) and type(fn["arguments"]) is str
             and len(fn["arguments"].encode()) <= MAX_TOOL_ARGUMENT_BYTES
             and type(_response_json(fn["arguments"])) is dict, "history_tool_identity")
        ids.append(call["id"])
    return deque(ids)


def _messages(messages):
    need(type(messages) is list and messages, "message_list")
    prior = None
    pending = deque()
    for msg in messages:
        need(type(msg) is dict, "message_object")
        role = msg.get("role")
        if role == "tool":
            bridge._fields(msg, {"role", "tool_call_id", "content"}, "tool_result_fields")
            call_id = msg["tool_call_id"]
            need(_named(call_id) and pending and pending[0] == call_id and type(msg["content"]) is str,
                 "unowned_tool_result")
            pending.popleft()
        else:
            need(not pending, "incomplete_tool_round")
            if role == "assistant":
                need(prior in ("user", "tool"), "assistant_position")
                pending = _tool_ids(msg)
            else:
                bridge._fields(msg, {"role", "content"}, "input_message_fields")
                need(type(msg["content"]) is str and (
                    role == "system" and prior is None or
                    role == "user" and prior in (None, "system", "assistant", "tool")), "input_message_role")
        prior = role
    need(not pending and prior in ("tool", "user"), "incomplete_request_tail")


def validate_request(raw):
    """Check the original bytes without normalizing them for transport."""
    doc = bridge._json(raw, bridge.MAX_REQUEST)
    fields = {"model", "messages", "stream", "max_tokens", "provider"}
    if isinstance(doc, dict) and "plugins" in doc:
        # Compare canonical encodings so a JSON number zero cannot stand in for false.
        need(canonical_json(doc["plugins"]) == b'[{"enabled":false,"id":"web"}]', "web_search_opt_out")
        fields.add("plugins")
    need(type(doc) is dict and set(doc) in (fields, fields | {"tools"})
         and doc["model"] == KIMI.model and doc["stream"] is False, "capped_session_request")
    bridge._integer(doc["max_tokens"], 1, 65536, "output_token_bound")
    prefs = doc["provider"]
    bridge._fields(prefs, {"only", "allow_fallbacks", "require_parameters", "data_collection", "max_price"},
                   "capped_provider_fields")
    need(prefs["only"] == ["InferenceNet"] and prefs["allow_fallbacks"] is False
         and prefs["require_parameters"] is True and prefs["data_collection"] == "deny", "provider_selection")
    tokens = json.loads(raw, parse_int=_NumberToken, parse_float=_NumberToken)["provider"]["max_price"]
    need(type(tokens) is dict and set(tokens) == {"prompt", "completion"}
         and all(type(value) is _NumberToken for value in tokens.values())
         and tokens == {"prompt":"0.5", "completion":"22"}, "exact_price_filter")
    if "tools" in doc:
        _client_functions(doc["tools"])
    _messages(doc["messages"])


def capture_live_release(account_reference):
    """Describe the compiled-in route and package closure. No key is read."""
    bridge._account(account_reference)
    release = bridge.capture_live_release({KIMI.name:account_reference})
    release.pop("release_sha256")
    release.update(schema_version=3, adapter=ADAPTER)
    root = Path(__file__).resolve(strict=True).parent
    for name in SOURCE_FILES[len(bridge.SOURCE_FILES):]:
        release["source_sha256"][name] = bridge._sha(bridge._read_path(root / name, bridge.MAX_SOURCE))
    return {**release, "release_sha256":bridge._sha(canonical_json(release))}


def _input(raw):
    value = bridge._json(raw, bridge.MAX_INPUT)
    bridge._fields(value, bridge._LIVE_INPUT, "session_packet_fields")
    need(type(value["schema_version"]) is int and value["schema_version"] == 2 and value["route"] == KIMI.name,
         "session_packet_profile")
    binding = bridge._binding(value["execution_binding"])
    need("operating_policy_sha256" in binding, "missing_operating_policy")
    bridge._identifier(value["investigator_id"])
    bridge._integer(value["investigator_request_version"], 1, (1 << 63) - 1, "investigator_version")
    bridge._integer(value["timeout_seconds"], 1, 7200, "timeout_bound")
    bridge._integer(value["start_deadline_monotonic_ns"], 1, (1 << 63) - 1, "deadline_bound")
    need(canonical_json(value["release"]) == canonical_json(capture_live_release(value["account_reference"])),
         "release_or_account_changed")
    wire = bridge._base64(value["request_base64"], bridge.MAX_REQUEST)
    need(bridge._sha(wire) == value["request_sha256"], "request_identity")
    validate_request(wire)
    return value, wire


def _https_once(endpoint, headers, body, timeout):
    """One TLS request; no proxy, redirect handler, transport retry, or optional HTTP metadata."""
    need(endpoint == KIMI.endpoint and set(headers) == {"Content-Type", "Accept", "Authorization"}
         and headers["Content-Type"] == headers["Accept"] == "application/json", "https_target")
    conn = HTTPSConnection("openrouter.ai", 443, timeout=timeout, context=ssl.create_default_context())
    try:
        conn.putrequest("POST", "/api/v1/chat/completions", skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", "openrouter.ai")
        conn.putheader("Content-Length", str(len(body)))
        for name, value in headers.items():
            conn.putheader(name, value)
        conn.endheaders(body)
        with conn.getresponse() as reply:
            expected_bytes = reply.length
            data = reply.read(bridge.MAX_PRIVATE + 1)
            need(len(data) <= bridge.MAX_PRIVATE, "response_body_bound")
            need(expected_bytes is None or len(data) == expected_bytes, "incomplete_response_body")
            # Keep repeats until safe metadata selection, after complete body custody.
            return TransportResponse(reply.status, reply.getheaders(), data)
    finally:
        conn.close()


def _metadata(reply):
    pairs = reply.headers.items() if isinstance(reply.headers, Mapping) else reply.headers
    selected = {}
    need(len(reply.headers) <= 256, "response_headers_bound")
    for name, value in pairs:
        need(type(name) is str, "response_header_name")
        lower = name.lower()
        if lower in bridge.LIVE_RESPONSE_HEADERS:
            need(lower not in selected, "ambiguous_response_header")
            selected[lower] = value
    return bridge._live_metadata(TransportResponse(reply.status, selected, reply.body))


def run_attempt(root):
    directory = bridge._open_directory(root)
    lock = None
    try:
        lock = bridge._lock(directory)
        need(set(os.listdir(directory)) == {"activity.lock", "input.json"}, "attempt_not_fresh")
        original = bridge._read(directory, "input.json", bridge.MAX_INPUT)
        packet, wire = _input(original)
        bridge._fresh(packet)
        attr = bridge._attribution(packet)
        claim = {**attr, "input_sha256":bridge._sha(original), "process_id":os.getpid()}
        bridge._publish(directory, "claim.json", canonical_json(claim), bridge.MAX_METADATA)
        credential = bridge._live_credential()
        try:
            bridge._fresh(packet)
            bridge._publish(directory, "transport-entered.json", canonical_json(attr), bridge.MAX_METADATA)
            bridge._fresh(packet)
            reply = _https_once(KIMI.endpoint, {"Authorization":"Bearer " + credential,
                               "Content-Type":"application/json", "Accept":"application/json"},
                               wire, packet["timeout_seconds"])
        finally:
            credential = None
        need(type(reply.body) is bytes and len(reply.body) <= bridge.MAX_PRIVATE, "response_body_bound")
        bridge._publish(directory, "response.body", reply.body, bridge.MAX_PRIVATE)
        metadata = canonical_json(_metadata(reply))
        bridge._publish(directory, "transport.json", metadata, bridge.MAX_METADATA)
        ack = {**attr, "body":bridge._reference(reply.body), "transport":bridge._reference(metadata)}
        bridge._publish(directory, "ack.json", canonical_json(ack), bridge.MAX_METADATA)
        return bridge._normalize(directory, packet, wire, None)
    finally:
        if lock is not None:
            os.close(lock)
        os.close(directory)


def normalize_attempt(root):
    directory = bridge._open_directory(root)
    lock = None
    try:
        packet, wire = _input(bridge._read(directory, "input.json", bridge.MAX_INPUT))
        preliminary, _ = bridge._ack(directory, packet, None)
        lock = bridge._lock(directory, inherited=True)
        current, _ = bridge._ack(directory, packet, None)
        need(current == preliminary, "ack_changed_during_lock")
        return bridge._normalize(directory, packet, wire, None)
    finally:
        if lock is not None:
            os.close(lock)
        os.close(directory)


def billing_reference(root):
    """Read the originating account/generation and token counts from acknowledged custody."""
    directory = bridge._open_directory(root)
    try:
        packet, _ = _input(bridge._read(directory, "input.json", bridge.MAX_INPUT))
        ack, response = bridge._ack(directory, packet, None)
        body = bridge._json(response.body, bridge.MAX_PRIVATE)
        need(response.status == 200 and type(body) is dict and not body.get("error") and body.get("provider") == "InferenceNet"
             and body.get("model") == KIMI.model and _named(body.get("id")), "unattributed_generation")
        use = body.get("usage")
        fields = ("prompt_tokens", "completion_tokens", "total_tokens")
        need(type(use) is dict and all(k not in use or type(use[k]) is int and use[k] >= 0 for k in fields),
             "unverified_usage")
        return dict(schema_version=1, status="acknowledged", account_reference=packet["account_reference"],
                    generation_id=body["id"], transport_request_id=response.headers.get("request-id") or response.headers.get("x-request-id"),
                    request_sha256=packet["request_sha256"], response_sha256=bridge._sha(response.body),
                    acknowledgement_sha256=bridge._sha(ack), usage={k:use[k] for k in fields if k in use},
                    charge_reported="cost" in use, settlement_performed=False)
    finally:
        os.close(directory)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        need(len(args) == 2, "usage")
        mode, value = args
        if mode == "describe":
            output = capture_live_release(value)
        elif mode == "billing":
            output = billing_reference(Path(value))
        else:
            need(mode in ("run", "normalize"), "usage")
            operation = run_attempt if mode == "run" else normalize_attempt
            output = dict(schema_version=1, status="result_written", outcome=operation(Path(value)))
        print(canonical_json(output).decode())
        return 0
    except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as error:
        code = str(error) if isinstance(error, bridge.BridgeRefusal) and bridge._CODE.fullmatch(str(error)) else "bridge_refused"
        print(canonical_json(dict(schema_version=1,status="refused",diagnostic_code=code)).decode())
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

