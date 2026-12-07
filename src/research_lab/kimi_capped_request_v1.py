"""One-shot first-turn Kimi request codec with OpenRouter unit-price filters.

Explicit selection applies to the complete prepared body. Durable authorization,
an account spending limit, settlement and subsequent turns are separate.
"""
from __future__ import annotations

import json
import re

from .contracts import canonical_json, require
from .providers import KIMI, PreparedRequest, ProviderAdapter, Transport, _response_json, http_once

PROFILE = "kimi_first_turn_max_price_v1"


class _NumberToken(str):
    """An actual JSON number, retaining the exact spelling before float rounding."""


def _client_functions(tools):
    require(type(tools) is list and 1 <= len(tools) <= 128, "Expected bounded client functions")
    names = set()
    for tool in tools:
        require(type(tool) is dict and set(tool) == {"type", "function"} and tool["type"] == "function",
                "Only client functions are supported")
        function = tool["function"]
        require(type(function) is dict and {"name", "parameters"} <= set(function)
                <= {"name", "parameters", "description"} and type(function["name"]) is str
                and re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", function["name"])
                and function["name"] not in names and type(function["parameters"]) is dict
                and ("description" not in function or type(function["description"]) is str),
                "Invalid client function")
        names.add(function["name"])


class KimiCappedAdapter(ProviderAdapter):
    """The legacy one-shot sender, explicitly selecting this request codec."""

    def __init__(self, *, transport: Transport = http_once):
        super().__init__(KIMI, transport=transport)

    def prepare(self, messages, *, max_output_tokens, tools=None, system=None) -> PreparedRequest:
        require(type(messages) is list and (system is None or type(system) is str),
                "Expected text-message input and optional system text")
        if tools is not None:
            _client_functions(tools)
        original = super().prepare(messages, max_output_tokens=max_output_tokens, tools=tools, system=system)
        body = json.loads(original.body)
        # USD per million tokens, the highest prompt and completion rates across
        # the four admitted InferenceNet variants in the 2026-11-04 observation.
        body["provider"]["max_price"] = {"prompt": 0.5, "completion": 22}
        prepared = PreparedRequest(KIMI, canonical_json(body))
        self.validate_prepared(prepared)
        return prepared

    def validate_prepared(self, prepared: PreparedRequest, *, timeout: float = 300) -> None:
        require(prepared.route == KIMI and type(prepared.body) is bytes
                and 0 < len(prepared.body) <= 4 * 1024 * 1024, "Expected bounded Kimi request bytes")
        body = _response_json(prepared.body)
        fields = {"model", "max_tokens", "messages", "stream", "provider"}
        require(type(body) is dict and set(body) in (fields, fields | {"tools"})
                and type(body["provider"]) is dict and "max_price" in body["provider"],
                "Missing capped route or unexpected request fields")
        # Compare the cap tokens themselves. A JSON decoder using floats can
        # otherwise round a slightly higher caller-provided decimal to 0.5.
        tokens = json.loads(prepared.body, parse_float=_NumberToken, parse_int=_NumberToken)
        caps = tokens["provider"]["max_price"]
        require(type(caps) is dict and set(caps) == {"prompt", "completion"}
                and all(type(value) is _NumberToken for value in caps.values())
                and caps["prompt"] == "0.5" and caps["completion"] == "22",
                "Exact Kimi prompt and completion price caps required")
        del body["provider"]["max_price"]
        super().validate_prepared(PreparedRequest(KIMI, canonical_json(body)), timeout=timeout)
        messages = body["messages"]
        require(all(type(message) is dict and set(message) == {"role", "content"}
                    and type(message["content"]) is str for message in messages)
                and [message["role"] for message in messages] in (["user"], ["system", "user"]),
                "Expected first-turn text messages")
        if "tools" in body:
            _client_functions(body["tools"])
