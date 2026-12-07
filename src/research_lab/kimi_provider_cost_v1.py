"""Offline, single-turn Kimi quote for already prepared text and client-function requests.

The catalog describes advertised per-token USD rates and model capacities. The first
scenario assumes billed output stays within request.max_tokens. The second uses each
route's advertised full completion capacity. Neither is an enforced account charge cap.
The capped first-turn codec must be selected explicitly to quote its final bytes.
This module cannot send, reserve, settle or select a credential.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from fractions import Fraction

from .contracts import ContractError, USD, require, require_digest
from .kimi_capped_request_v1 import KimiCappedAdapter, PROFILE as CAPPED_PROFILE
from .legacy_provider_evidence_v1 import MAX_NANO_USD
from . import rust_kimi_session_bridge_v1 as session_sender
from .providers import KIMI, PreparedRequest, ProviderAdapter, _response_json


# Close the recognized endpoint schema as well as pricing. A new per-tier
# surcharge or context band alongside "pricing" must trigger a review.
_ENDPOINT_FIELDS = frozenset("""
    name model_id model_name context_length pricing provider_name tag service_tier quantization
    max_completion_tokens max_prompt_tokens supported_parameters supports_tool_choice status
    uptime_last_30m uptime_last_5m uptime_last_1d supports_implicit_caching native_tools
    supports_voice_cloning supports_multiple_audio_references supports_image_reference
    supports_diarization latency_last_30m throughput_last_30m
""".split())


@dataclass(frozen=True)
class EndpointQuote:
    tag: str
    input_token_capacity: int
    output_token_capacity: int
    prompt_usd_per_token: str
    cache_read_usd_per_token: str | None
    completion_usd_per_token: str
    requested_scenario_nano_usd: int
    catalog_capacity_scenario_nano_usd: int


@dataclass(frozen=True)
class CatalogQuote:
    catalog_sha256: str
    request_sha256: str
    requested_output_tokens: int
    endpoints: tuple[EndpointQuote, ...]

    @property
    def requested_scenario_nano_usd(self) -> int:
        return max(row.requested_scenario_nano_usd for row in self.endpoints)

    @property
    def catalog_capacity_scenario_nano_usd(self) -> int:
        return max(row.catalog_capacity_scenario_nano_usd for row in self.endpoints)


def _token_capacity(value: object) -> int:
    require(type(value) is int and 0 < value <= (1 << 31) - 1,
            "Invalid advertised token capacity")
    return value


def _rate(value: object) -> Fraction:
    require(type(value) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,18})?', value),
            "Unsupported per-token USD decimal")
    return Fraction(value)


def _nano_usd(amount: Fraction) -> int:
    numerator = amount.numerator * USD
    rounded_up = (numerator + amount.denominator - 1) // amount.denominator
    require(rounded_up <= MAX_NANO_USD, "Quote exceeds accounting range")
    return rounded_up


def _request(prepared: PreparedRequest, profile: str | None) -> tuple[int, set[str]]:
    require(type(prepared) is PreparedRequest, "Exact prepared request required")
    if profile == session_sender.PROFILE:
        require(prepared.route == KIMI, "Expected the Kimi session route")
        session_sender.validate_request(prepared.body)
        doc = json.loads(prepared.body)
        parameters = {"max_tokens"}
        if "tools" in doc:
            parameters.add("tools")
        return doc["max_tokens"], parameters
    require(profile in (None, CAPPED_PROFILE), "Unsupported Kimi request profile")
    adapter = KimiCappedAdapter() if profile == CAPPED_PROFILE else ProviderAdapter(KIMI)
    adapter.validate_prepared(prepared)
    doc = json.loads(prepared.body)
    required = {"model", "messages", "provider", "stream", "max_tokens"}
    require(set(doc) in (required, required | {"tools"}), "Unsupported first-turn request fields")
    roles = []
    for msg in doc["messages"]:
        require(type(msg) is dict and set(msg) == {"role", "content"}
                and type(msg["content"]) is str, "Expected a first-turn text message")
        roles.append(msg["role"])
    require(roles in (["user"], ["system", "user"]), "Expected first-turn system/user messages")
    parameters = {"max_tokens"}
    if "tools" in doc:
        require(type(doc["tools"]) is list and 0 < len(doc["tools"]) <= 128,
                "Expected bounded client functions")
        for tool in doc["tools"]:
            require(type(tool) is dict and set(tool) == {"type", "function"} and tool["type"] == "function",
                    "Only client-defined functions can be quoted")
            function = tool["function"]
            require(type(function) is dict and {"name", "parameters"} <= set(function)
                    <= {"name", "parameters", "description"} and type(function["name"]) is str
                    and type(function["parameters"]) is dict, "Unsupported client function")
        parameters.add("tools")
    return doc["max_tokens"], parameters


def _endpoint(row: dict, output_tokens: int, parameters: set[str]) -> EndpointQuote:
    require(set(row) <= _ENDPOINT_FIELDS and row.get("native_tools", {}) == {},
            "Unverified endpoint fields or native tools")
    require(row.get("model_id") == KIMI.model and type(row.get("supported_parameters")) is list
            and all(type(p) is str for p in row["supported_parameters"])
            and parameters.issubset(row["supported_parameters"]), "Unverified route parameters or model")
    context = _token_capacity(row.get("context_length"))
    require("max_prompt_tokens" in row, "Missing advertised prompt capacity field")
    prompt = row["max_prompt_tokens"]
    input_limit = context if prompt is None else _token_capacity(prompt)
    completion_limit = _token_capacity(row.get("max_completion_tokens"))
    require(input_limit <= context and output_tokens <= completion_limit <= context,
            "Request or route exceeds advertised token capacity")
    pricing = row.get("pricing")
    require(type(pricing) is dict and {"prompt", "completion"} <= set(pricing)
            <= {"prompt", "completion", "input_cache_read", "discount"}, "Unknown or missing tariff component")
    discount = pricing.get("discount", 0)
    require(type(discount) is int and discount == 0, "Unsupported provider discount")
    input_rate = _rate(pricing["prompt"])
    if "input_cache_read" in pricing:
        input_rate = max(input_rate, _rate(pricing["input_cache_read"]))
    completion_rate = _rate(pricing["completion"])
    # Use the entire prompt capacity independently of completion capacity. There is
    # no tokenizer measurement or context subtraction in this estimate.
    input_charge = input_limit * input_rate
    return EndpointQuote(row["tag"], input_limit, completion_limit, pricing["prompt"],
                         pricing.get("input_cache_read"), pricing["completion"],
                         _nano_usd(input_charge + completion_rate * output_tokens),
                         _nano_usd(input_charge + completion_rate * completion_limit))


def quote(prepared: PreparedRequest, catalog: bytes, *, expected_catalog_sha256: str,
          request_profile: str | None = None) -> CatalogQuote:
    """Quote every name-selected endpoint in the exact retained catalog, including priority variants."""
    require_digest(expected_catalog_sha256)
    require(type(catalog) is bytes and 0 < len(catalog) <= 1024 * 1024
            and hashlib.sha256(catalog).hexdigest() == expected_catalog_sha256, "Catalog differs from selected bytes")
    try:
        output_tokens, parameters = _request(prepared, request_profile)
        document = _response_json(catalog)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ContractError("Unsupported prepared request or catalog encoding") from error
    require(type(document) is dict and set(document) == {"data"} and type(document["data"]) is dict,
            "Unsupported model catalog fields")
    data = document["data"]
    rows = data.get("endpoints")
    require(set(data) <= {"id", "name", "created", "description", "architecture", "endpoints"}
            and data.get("id") == KIMI.model and type(rows) is list and 0 < len(rows) <= 512,
            "Wrong model catalog or endpoint count")
    quotes = {}
    for row in rows:
        require(type(row) is dict and type(row.get("provider_name")) is str and row["provider_name"]
                and type(row.get("tag")) is str and row["tag"], "Endpoint route identity missing")
        name, tag = row["provider_name"], row["tag"]
        family = tag.split("/", 1)[0].casefold()
        if name.casefold() != "inferencenet" and family != "inference-net":
            continue
        require(name == "InferenceNet" and re.fullmatch(r'inference-net(?:/[a-z0-9_-]+)*', tag)
                and len(tag) <= 128 and tag not in quotes, "Ambiguous InferenceNet endpoint identity")
        # Availability/status is transient. Never omit a costly variant based on it.
        quotes[tag] = _endpoint(row, output_tokens, parameters)
    require(quotes, "No advertised InferenceNet endpoints")
    return CatalogQuote(expected_catalog_sha256, prepared.sha256, output_tokens,
                        tuple(quotes[tag] for tag in sorted(quotes)))


def main(argv=None):
    """Price one frozen session request without opening a coordinator or sender."""
    import argparse
    import os
    import stat

    parser = argparse.ArgumentParser(description=main.__doc__)
    for name in ("request", "catalog"):
        parser.add_argument("--" + name, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    args = parser.parse_args(argv)

    def read_input(path, maximum, digest):
        require_digest(digest)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Expected a regular input file")
            data = stream.read(maximum + 1)
        require(0 < len(data) <= maximum and hashlib.sha256(data).hexdigest() == digest,
                "Input exceeds its limit or differs from the supplied digest")
        return data

    try:
        wire = read_input(args.request, session_sender.bridge.MAX_REQUEST, args.request_sha256)
        catalog = read_input(args.catalog, 1024 * 1024, args.catalog_sha256)
        estimate = quote(PreparedRequest(KIMI, wire), catalog, expected_catalog_sha256=args.catalog_sha256,
                         request_profile=session_sender.PROFILE)
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Quote unavailable ({type(exc).__name__}). Check input files, hashes and route fields.\n")
    print(json.dumps(dict(request_sha256=estimate.request_sha256, catalog_sha256=estimate.catalog_sha256,
                          request_bytes=len(wire), requested_output_tokens=estimate.requested_output_tokens,
                          endpoint_count=len(estimate.endpoints),
                          requested_scenario_nano_usd=estimate.requested_scenario_nano_usd,
                          catalog_capacity_scenario_nano_usd=estimate.catalog_capacity_scenario_nano_usd,
                          spending_authorized=False), sort_keys=True))


if __name__ == "__main__":
    main()
