"""One-shot provider adapters. No imports, constructors or reads send requests.

These transport implementations are unqualified until live route conformance.
No retry/fallback is implemented. Caller owns durable dispatch authorization.
Raw response/continuation may contain private vendor material: never evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
from typing import Any, Callable, Mapping
from urllib import error, request

from .contracts import ContractError, canonical_json, require, digest


@dataclass(frozen=True)
class Route:
    name: str
    model: str
    endpoint: str
    key_environment: str
    continuation_format: str


FABLE = Route("anthropic_direct", "claude-fable-5-1",
              "https://api.anthropic.com/v1/messages", "ANTHROPIC_API_KEY", "anthropic_messages_v1")
KIMI = Route("openrouter_inferencenet", "moonshotai/kimi-k3",
             "https://openrouter.ai/api/v1/chat/completions", "OPENROUTER_API_KEY", "openai_chat_v1")
ROUTES = {r.name: r for r in (FABLE, KIMI)}


@dataclass(frozen=True)
class PreparedRequest:
    route: Route
    body: bytes

    @property
    def sha256(self) -> str:
        import hashlib
        return hashlib.sha256(self.body).hexdigest()


@dataclass(frozen=True)
class TransportResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class ProviderReply:
    outcome: str
    requested_model: str
    returned_model: str | None
    provider_request_id: str | None
    finish_reason: str | None
    text: str
    tool_calls: tuple[dict[str, Any], ...]
    usage: Mapping[str, Any]
    private_continuation: Mapping[str, Any]
    error_code: str | None = None


Transport = Callable[[str, Mapping[str, str], bytes | None, float], TransportResponse]

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_TOOL_ARGUMENT_BYTES = 1024 * 1024
MAX_TOOL_CALLS = 128
MAX_CONTENT_BLOCKS = 1024
MAX_JSON_DEPTH = 64
MAX_USAGE_FIELDS = 128


def _bounded_depth(value, initial_depth=0):
    # Same root-zero depth convention as the Rust private-material decoder.
    pending = [(value, initial_depth)]
    while pending:
        current, depth = pending.pop()
        require(depth <= MAX_JSON_DEPTH, "Provider JSON exceeds depth bound")
        children = current.values() if type(current) is dict else current if type(current) is list else ()
        pending.extend((child, depth + 1) for child in children)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate provider JSON key")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ContractError("Non-finite provider JSON value")


def _response_json(blob: bytes | str):
    # json.loads otherwise accepts duplicate keys, NaN/Infinity and UTF-16
    # bodies. The retained raw acknowledgement remains separate from parsing.
    text = blob.decode("utf-8") if type(blob) is bytes else blob
    require(type(text) is str, "Provider JSON must be UTF-8 text")
    value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    _bounded_depth(value)
    canonical_json(value)  # Also rejects finite-looking exponents that overflow.
    return value


def _provider_identifier(value, maximum):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1," + str(maximum) + r"}", value),
            "Invalid bounded provider identity")
    return value


def _arguments(value):
    require(type(value) is dict and len(canonical_json(value)) <= MAX_TOOL_ARGUMENT_BYTES,
            "Tool arguments must be a bounded finite object")
    # The normalized report embeds arguments at root.tool_calls[].arguments.
    _bounded_depth(value, 3)
    return value


def http_once(url: str, headers: Mapping[str, str], body: bytes | None, timeout: float) -> TransportResponse:
    req = request.Request(url, data=body, headers=dict(headers), method="GET" if body is None else "POST")
    # urllib follows redirects by default: prohibit credential forwarding and
    # every endpoint substitution, even an otherwise legitimate redirect.
    class NoRedirect(request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None
    opener = request.build_opener(NoRedirect)
    try:
        response = opener.open(req, timeout=timeout)
    except error.HTTPError as exc:
        response = exc
    with response:
        data = response.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ContractError("Provider response exceeds retained response bound; reconcile outcome")
        return TransportResponse(response.status, {k.lower(): v for k, v in response.headers.items()}, data)


class ProviderAdapter:
    def __init__(self, route: Route, *, transport: Transport = http_once):
        require(route in (FABLE, KIMI), "Route not in the approved adapter set")
        self.route = route
        self.transport = transport

    def continuation_capabilities(self) -> dict[str, Any]:
        return {"format": self.route.continuation_format, "same_route_only": True,
                "opaque_vendor_state": True, "cross_provider_hidden_transfer": False,
                "automatic_retries": 0, "live_qualified": False}

    def prepare(self, messages: list[dict[str, Any]], *, max_output_tokens: int,
                tools: list[dict[str, Any]] | None = None, system: str | None = None) -> PreparedRequest:
        require(type(max_output_tokens) is int and 0 < max_output_tokens <= 65536,
                "Explicit supported output bound required")
        require(bool(messages), "At least one message required")
        payload: dict[str, Any] = {"model": self.route.model, "max_tokens": max_output_tokens,
                                   "messages": messages, "stream": False}
        if self.route == KIMI:
            payload["provider"] = {"only": ["InferenceNet"], "allow_fallbacks": False,
                                   "require_parameters": True, "data_collection": "deny"}
            if system:
                payload["messages"] = [{"role": "system", "content": system}, *messages]
        elif system:
            payload["system"] = system
        if tools:
            payload["tools"] = tools
        body = canonical_json(payload)
        require(len(body) <= 4 * 1024 * 1024, "Request exceeds bounded adapter payload")
        return PreparedRequest(self.route, body)

    def _headers(self, credential: str | None = None) -> dict[str, str]:
        key = credential if credential is not None else os.environ.get(self.route.key_environment)
        require(bool(key), f"Missing credential channel {self.route.key_environment}")
        common = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.route == FABLE:
            return {**common, "x-api-key": key, "anthropic-version": "2023-06-01"}
        return {**common, "Authorization": "Bearer " + key}

    def check_availability(self, *, credential: str | None = None, timeout: float = 30) -> dict[str, Any]:
        """Explicit read-only API call, not live qualification or permission to send.

        Model presence alone does not prove this route supports tools/parameters.
        """
        url = ("https://api.anthropic.com/v1/models/" + self.route.model if self.route == FABLE
               else "https://openrouter.ai/api/v1/models/" + self.route.model + "/endpoints")
        response = self.transport(url, self._headers(credential), None, timeout)
        try:
            data = json.loads(response.body)
        except (ValueError, TypeError):
            return {"available": False, "reason": "unreadable_catalogue", "http_status": response.status}
        if response.status != 200:
            return {"available": False, "reason": "catalogue_rejected", "http_status": response.status}
        if self.route == FABLE:
            available = data.get("id") == self.route.model
        else:
            endpoints = data.get("data", {}).get("endpoints", [])
            available = any(e.get("provider_name") == "InferenceNet" and
                            {"tools", "max_tokens"}.issubset(e.get("supported_parameters", []))
                            for e in endpoints)
        return {"available": available, "model": self.route.model,
                "reason": "catalogue_match" if available else "exact_route_or_parameters_unavailable",
                "live_qualified": False}

    def validate_prepared(self, prepared: PreparedRequest, *, timeout: float = 300) -> None:
        """Pure request preflight; never obtains credentials or enters transport.

        Trusted launchers use this before acquiring their private credential
        capability. Sending repeats the same validation at its own boundary.
        """
        require(prepared.route == self.route, "Prepared request belongs to another route")
        require(isinstance(prepared.body, bytes) and len(prepared.body) <= 4 * 1024 * 1024,
                "Prepared payload exceeds byte bound")
        data = _response_json(prepared.body)
        require(type(data) is dict and set(data) <= {"model", "max_tokens", "messages", "stream", "provider", "tools", "system"},
                "Unsupported prepared request fields")
        require(type(data.get("max_tokens")) is int and 0 < data["max_tokens"] <= 65536,
                "Prepared output bound changed")
        require(data.get("stream") is False and type(data.get("messages")) is list and bool(data["messages"]),
                "Prepared message/stream contract changed")
        canonical_json(data)  # Reject non-finite values, including caller-forged JSON.
        require(type(timeout) in {int, float} and 0 < timeout <= 7200, "Bounded transport timeout required")
        require(data.get("model") == self.route.model, "Prepared model changed")
        if self.route == KIMI:
            require(canonical_json(data.get("provider")) == canonical_json(
                    {"only": ["InferenceNet"], "allow_fallbacks": False,
                     "require_parameters": True, "data_collection": "deny"}),
                    "Prepared provider restrictions changed")
        else:
            require("provider" not in data, "Direct route cannot contain routing instructions")

    def send_once(self, prepared: PreparedRequest, *, credential: str | None = None,
                  timeout: float = 300) -> TransportResponse:
        self.validate_prepared(prepared, timeout=timeout)
        # Caller must already have committed an attempt and reservation. All
        # exceptions from this point are uncertain until external reconciliation.
        return self.transport(self.route.endpoint, self._headers(credential), prepared.body, timeout)

    def normalize(self, response: TransportResponse) -> ProviderReply:
        request_id = None
        def failure(code: str, outcome: str = "uncertain") -> ProviderReply:
            return ProviderReply(outcome, self.route.model, None, request_id, None, "", (), {}, {}, code)
        try:
            require(type(response.status) is int and 100 <= response.status <= 599,
                    "Invalid provider response status")
            require(isinstance(response.headers, Mapping), "Invalid provider headers")
            candidate_id = response.headers.get("request-id") or response.headers.get("x-request-id")
            if candidate_id is not None:
                request_id = _provider_identifier(candidate_id, 200)
            require(type(response.body) is bytes and len(response.body) <= MAX_RESPONSE_BYTES,
                    "Invalid provider response byte bound")
            data = _response_json(response.body)
            require(type(data) is dict, "Malformed provider result")
        except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
            return failure("malformed_response")
        if response.status != 200 or data.get("error"):
            # A provider error is not evidence of zero execution or zero charge.
            return failure("provider_error_" + str(response.status))
        returned = data.get("model")
        if returned != self.route.model:
            return failure("returned_model_mismatch")
        if self.route == KIMI and data.get("provider") != "InferenceNet":
            return failure("returned_provider_unverified")
        calls: list[dict[str, Any]] = []
        text_parts: list[str] = []
        refusal = False
        try:
            if data.get("id") is not None:
                body_id = _provider_identifier(data["id"], 200)
                request_id = request_id or body_id
            usage = data.get("usage", {})
            require(type(usage) is dict and len(usage) <= MAX_USAGE_FIELDS,
                    "Provider usage must be a bounded object")
            _bounded_depth(usage, 1)
            if self.route == FABLE:
                # Old retained adapter fixtures omit the top-level role; when
                # supplied it must be assistant. OpenAI message.role is required.
                require(data.get("role", "assistant") == "assistant", "Unexpected response role")
                finish = data.get("stop_reason")
                require(finish is None or (type(finish) is str and finish in {
                    "end_turn", "tool_use", "stop_sequence", "refusal", "max_tokens",
                    "pause_turn", "model_context_window_exceeded"}), "Unsupported stop reason")
                content = data.get("content")
                require(type(content) is list and len(content) <= MAX_CONTENT_BLOCKS,
                        "Content must be a bounded block array")
                private = {"role": "assistant", "content": content}
                for block in content:
                    require(type(block) is dict, "Invalid content block")
                    kind = block.get("type")
                    if kind == "text":
                        require(set(block) <= {"type", "text", "citations"} and type(block.get("text")) is str,
                                "Unsupported text block")
                        require(block.get("citations") is None or type(block["citations"]) is list,
                                "Unsupported text citations")
                        text_parts.append(block["text"])
                    elif kind == "tool_use":
                        tool_fields = {"type", "id", "name", "input"}
                        require(
                            set(block) == tool_fields
                            or (set(block) == tool_fields | {"caller"} and block["caller"] == {"type": "direct"}),
                            "Unsupported tool block",
                        )
                        calls.append({"id": _provider_identifier(block["id"], 200),
                                      "name": _provider_identifier(block["name"], 256),
                                      "arguments": _arguments(block["input"])})
                    elif kind == "thinking":
                        require(set(block) <= {"type", "thinking", "signature"}
                                and type(block.get("thinking")) is str
                                and ("signature" not in block or type(block["signature"]) is str),
                                "Unsupported private thinking block")
                    elif kind == "redacted_thinking":
                        require(set(block) == {"type", "data"} and type(block.get("data")) is str,
                                "Unsupported private redacted block")
                    elif kind == "refusal":
                        require(set(block) == {"type", "refusal"} and type(block.get("refusal")) is str,
                                "Unsupported refusal block")
                        refusal = True
                    else:
                        raise ContractError("Unsupported content block")
                complete = finish in {"end_turn", "tool_use", "stop_sequence", "refusal"}
                refusal |= finish == "refusal"
                if complete and not refusal:
                    require(bool(calls) == (finish == "tool_use"), "Stop reason and tools disagree")
            else:
                choices = data["choices"]
                require(type(choices) is list and len(choices) == 1 and type(choices[0]) is dict,
                        "Expected one model response")
                require("index" not in choices[0] or (type(choices[0]["index"]) is int and choices[0]["index"] == 0),
                        "Unexpected response choice index")
                finish = choices[0].get("finish_reason")
                require(finish is None or (type(finish) is str and finish in {
                    "stop", "tool_calls", "content_filter", "length"}), "Unsupported finish reason")
                private = choices[0]["message"]
                require(type(private) is dict and private.get("role") == "assistant"
                        and set(private) <= {"role", "content", "tool_calls", "refusal", "reasoning",
                                             "reasoning_content", "reasoning_details", "annotations"},
                        "Unsupported assistant message")
                if private.get("content") is not None:
                    require(type(private["content"]) is str, "Unsupported visible content encoding")
                    text_parts.append(private["content"])
                for field in ("reasoning", "reasoning_content", "refusal"):
                    require(private.get(field) is None or type(private[field]) is str, "Unsupported private text")
                for field in ("reasoning_details", "annotations"):
                    require(private.get(field) is None or (type(private[field]) is list
                            and all(type(item) is dict for item in private[field])), "Unsupported private detail array")
                refusal = bool(private.get("refusal"))
                tools = private.get("tool_calls")
                require(tools is None or type(tools) is list, "Unsupported tool call array")
                for position, tool in enumerate(tools or []):
                    require(type(tool) is dict
                            and set(tool) in ({"id", "type", "function"}, {"id", "type", "function", "index"})
                            and tool["type"] == "function" and type(tool["function"]) is dict
                            and set(tool["function"]) == {"name", "arguments"}, "Unsupported function call")
                    require("index" not in tool or (type(tool["index"]) is int and tool["index"] == position),
                            "Unexpected function call index")
                    arguments = tool["function"]["arguments"]
                    require(type(arguments) is str and len(arguments.encode("utf-8")) <= MAX_TOOL_ARGUMENT_BYTES,
                            "Unsupported function argument size")
                    calls.append({"id": _provider_identifier(tool["id"], 200),
                                  "name": _provider_identifier(tool["function"]["name"], 256),
                                  "arguments": _arguments(_response_json(arguments))})
                complete = finish in {"stop", "tool_calls", "content_filter"}
                refusal |= finish == "content_filter"
                if complete and not refusal:
                    require(bool(calls) == (finish == "tool_calls"), "Finish reason and tools disagree")
            require(not refusal or not calls, "Refusal cannot authorize tools")
            require(len(calls) <= MAX_TOOL_CALLS and len({c["id"] for c in calls}) == len(calls),
                    "Duplicate or excessive provider tool IDs")
            text = "".join(text_parts)
            _bounded_depth(private)
            require(len(canonical_json(private)) <= MAX_RESPONSE_BYTES, "Private continuation exceeds byte bound")
        except (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError, OverflowError):
            return failure("unsupported_or_malformed_message")
        outcome = "refused" if refusal else ("completed" if complete and (text.strip() or calls) else "incomplete")
        return ProviderReply(outcome, self.route.model, returned, request_id,
                             finish, text, tuple(calls), usage, private)

    def verify_receipt(self, prepared: PreparedRequest, response: TransportResponse) -> dict[str, Any]:
        require(prepared.route == self.route, "Receipt route mismatch")
        reply = self.normalize(response)
        return {"request_sha256": prepared.sha256, "response_sha256": __import__("hashlib").sha256(response.body).hexdigest(),
                "route": self.route.name, "outcome": reply.outcome,
                "requested_model": reply.requested_model, "returned_model": reply.returned_model,
                "provider_request_id": reply.provider_request_id, "usage": reply.usage,
                "error_code": reply.error_code, "cost_status": "unsettled",
                "continuation_format": self.route.continuation_format}


def provider_report_material(prepared: PreparedRequest, response: TransportResponse) -> tuple[bytes, bytes | None]:
    """Pure private normalized material, not transport proof or billing authority.

    The caller retains the exact raw acknowledgement independently, including
    malformed responses. Only an actual consumed adapter invocation may supply
    this material to the runtime's provider-completion boundary. Neither this
    report nor its hashes establish that invocation, result delivery or cost.
    """
    require(type(response.body) is bytes and type(response.status) is int and 100 <= response.status <= 599,
            "Report requires an exact transport envelope")
    reply = ProviderAdapter(prepared.route).normalize(response)
    continuation = canonical_json(reply.private_continuation) if reply.private_continuation else None
    sha256 = __import__("hashlib").sha256
    report = {"schema_version": 1, "request_sha256": prepared.sha256,
              "response_sha256": sha256(response.body).hexdigest(), "response_status": response.status,
              "route": prepared.route.name, "requested_model": reply.requested_model,
              "returned_model": reply.returned_model, "provider_request_id": reply.provider_request_id,
              "finish_reason": reply.finish_reason, "outcome": reply.outcome, "text": reply.text,
              "tool_calls": list(reply.tool_calls), "usage": reply.usage, "error_code": reply.error_code,
              "continuation_sha256": sha256(continuation).hexdigest() if continuation is not None else None}
    encoded = canonical_json(report)
    if len(encoded) > MAX_RESPONSE_BYTES or (continuation is not None and len(continuation) > MAX_RESPONSE_BYTES):
        report.update(outcome="uncertain", text="", tool_calls=[], usage={},
                      error_code="normalized_report_exceeds_bound", continuation_sha256=None)
        return canonical_json(report), None
    return encoded, continuation
