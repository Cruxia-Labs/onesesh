"""Pure retained-byte custody/metadata checks; never issuer or billing proof.

The caller owns the exact inventory pin and supplies registered private bytes.
No filesystem, Runtime, database, adapter, environment or transport is available.
Private request/message/header/proof values never enter the output or diagnostics.
Matching hashes establishes recorded-byte consistency, not upstream authenticity.
"""
from __future__ import annotations

import base64
import binascii
from decimal import Decimal
import hashlib
import json
import re

PROFILE = "legacy_provider_evidence_metadata_v1"
RETAINED_INVENTORY_SHA256 = "5da5362de00fa19d17d3de98c7b84fc71915cc6b9f682f934ced9238451e896e"
MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 200_000
MAX_NANO_USD = 9_000_000_000_000_000_000
ROUTES = {"anthropic_direct": ("claude-fable-5-1", "anthropic_messages_v1"),
          "openrouter_inferencenet": ("moonshotai/kimi-k3", "openai_chat_v1")}
USAGE_FIELDS = frozenset("input_tokens output_tokens prompt_tokens completion_tokens total_tokens "
                        "cache_creation_input_tokens cache_read_input_tokens reasoning_tokens cached_tokens".split())
PROOF_FIELDS = frozenset("request_sha256 response_sha256 route outcome requested_model returned_model "
                        "provider_request_id usage error_code cost_status continuation_format".split())


class ProviderEvidenceError(ValueError):
    """Fixed diagnostics only; never original values or parser exception text."""


class _Unsupported(Exception):
    pass


class _Number(str):
    """Original JSON numeric lexeme, distinct from an arbitrary JSON string."""


def _need(condition, code):
    if not condition:
        raise ProviderEvidenceError(code)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _hash(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _integer(value, minimum=0, maximum=2**63 - 1):
    return (type(value) is _Number and re.fullmatch(r"0|[1-9][0-9]*", value) is not None
            and minimum <= int(value) <= maximum)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def _number(token):
    _need(len(token) <= 128, "json_number_bound")
    exponent = re.split("[eE]", token)
    _need(len(exponent) == 1 or (len(exponent[1].lstrip("+-")) <= 4
          and abs(int(exponent[1])) <= 1000), "json_number_bound")
    return _Number(token)


def _constant(_):
    raise ProviderEvidenceError("nonfinite_json_number")


def _json(raw):
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "json_byte_bound")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_int=_number, parse_float=_number, parse_constant=_constant)
        pending = [(value, 0)]
        nodes = 0
        while pending:
            item, depth = pending.pop()
            nodes += 1
            _need(depth <= MAX_DEPTH and nodes <= MAX_NODES, "json_structure_bound")
            children = item.values() if type(item) is dict else item if type(item) is list else ()
            pending.extend((child, depth + 1) for child in children)
        return value
    except ProviderEvidenceError:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        pass
    # Raise after the handler, so private parser exceptions are not retained as
    # context objects containing a source document/string.
    raise ProviderEvidenceError("invalid_private_json")


def _identity(value):
    _need(type(value) is dict and _hash(value.get("identity_sha256")), "inventory_identity")
    return value["identity_sha256"]


def _equivalent(left, right):
    if type(left) is _Number or type(right) is _Number:
        return type(left) is type(right) is _Number and Decimal(left) == Decimal(right)
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(_equivalent(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(_equivalent(a, b) for a, b in zip(left, right))
    return left == right


def _cost(usage, body=None):
    result = {"lexeme": None, "nano_usd_if_usd": None, "precision_status": "missing_cost",
              "rounding": "none", "currency_status": "not_stated"}
    currencies = [value["currency"] for value in (usage, body or {}) if "currency" in value]
    if currencies:
        result["currency_status"] = "explicit_usd" if all(v == "USD" for v in currencies) else "unsupported"
    if "cost" not in usage:
        return result
    token = usage["cost"]
    if type(token) is not _Number:
        result["precision_status"] = "unsupported_cost_type"
        return result
    result["lexeme"] = str(token)  # numeric grammar only; never arbitrary text
    if token.startswith("-"):
        result["precision_status"] = "negative_cost"
        return result
    mantissa, *exponent = re.split("[eE]", token)
    integer, _, fraction = mantissa.partition(".")
    digits = (integer + fraction).lstrip("0")
    scale = (int(exponent[0]) if exponent else 0) - len(fraction) + 9
    if not digits:
        amount = 0
    elif scale >= 0:
        if len(digits) + scale > 19:
            result["precision_status"] = "amount_overflow"
            return result
        amount = int(digits) * 10**scale
    else:
        remove = -scale
        if remove >= len(digits) or any(c != "0" for c in digits[-remove:]):
            result["precision_status"] = "not_exact_nano_usd"
            return result
        amount = int(digits[:-remove])
    if amount > MAX_NANO_USD:
        result["precision_status"] = "amount_overflow"
        return result
    result.update(precision_status="exact_nano_usd", nano_usd_if_usd=str(amount))
    return result


def _usage(usage):
    if type(usage) is not dict or len(usage) > 128:
        raise _Unsupported("unsupported_usage_schema")
    result = {}
    for key in sorted(USAGE_FIELDS & usage.keys()):
        value = usage[key]
        if type(value) is not _Number:
            raise _Unsupported("unsupported_usage_number")
        number = Decimal(value)
        if not 0 <= number <= 10**12 or number != number.to_integral_value():
            raise _Unsupported("unsupported_usage_number")
        result[key] = int(number)
    return result


def _projection(row, roles, blobs):
    route = row.get("route")
    known_route = type(route) is str and route in ROUTES
    base = {"execution_sha256": _identity(row["execution"]),
            "attempt_sha256": _identity(row["attempts"][0]),
            "artifact_sha256": {role: sorted(refs) for role, refs in roles.items()},
            "route": route if known_route else "unsupported",
            "usage": {}, "cost": _cost({}), "payload_status": "unsupported",
            "reported_charge_status": "unsupported",
            "reason_codes": [], "issuer_authenticated": False, "financial_bound": False,
            "settlement_authorized": False,
            "billing_evidence_status": "bytes_only_schema_uninterpreted" if roles["billing_evidence"] else "not_present"}
    request_sha = next(iter(roles["request"]))
    response_sha = next(iter(roles["response"]))
    proof_sha = next(iter(roles["proof"]))
    request = _json(blobs[request_sha])
    envelope = _json(blobs[response_sha])
    wrapper = _json(blobs[proof_sha])
    try:
        if (type(envelope) is not dict or set(envelope) != {"schema_version", "status", "headers", "body_base64"}
                or not _integer(envelope.get("schema_version"), 1, 1)):
            raise _Unsupported("unsupported_transport_schema")
        _need(_integer(envelope["status"], 100, 599) and type(envelope["headers"]) is dict
              and len(envelope["headers"]) <= 256
              and all(type(k) is str and type(v) is str and len(k) <= 256 and len(v) <= 8192
                      for k, v in envelope["headers"].items()), "invalid_transport_envelope")
        body = None
        try:
            _need(type(envelope["body_base64"]) is str, "invalid_transport_base64")
            decoded = base64.b64decode(envelope["body_base64"], validate=True)
            _need(base64.b64encode(decoded).decode("ascii") == envelope["body_base64"], "invalid_transport_base64")
            body = decoded
        except (ValueError, TypeError, binascii.Error):
            pass
        _need(body is not None, "invalid_transport_base64")
        data = _json(body)
        if (type(wrapper) is not dict or set(wrapper) != {"schema_version", "provider_proof_json"}
                or not _integer(wrapper.get("schema_version"), 1, 1)
                or type(wrapper["provider_proof_json"]) is not str):
            raise _Unsupported("unsupported_proof_schema")
        proof_bytes = None
        try:
            proof_bytes = wrapper["provider_proof_json"].encode("utf-8")
        except UnicodeError:
            pass
        _need(proof_bytes is not None, "invalid_private_json")
        proof = _json(proof_bytes)
        if type(proof) is not dict or set(proof) != PROOF_FIELDS:
            raise _Unsupported("unsupported_proof_schema")
        _need(proof["request_sha256"] == request_sha and proof["response_sha256"] == _sha(body),
              "private_proof_identity_conflict")
        if not known_route or row.get("model") != ROUTES[route][0]:
            raise _Unsupported("unsupported_inventory_route")
        model, continuation = ROUTES[route]
        _need(proof["route"] == route and proof["requested_model"] == model
              and proof["continuation_format"] == continuation, "private_proof_route_conflict")
        if (proof["cost_status"] != "unsettled" or type(proof["outcome"]) is not str
                or proof["outcome"] not in {"completed", "incomplete", "uncertain", "refused"}):
            raise _Unsupported("unsupported_proof_schema")
        if (type(request) is not dict or not set(request) <= {"model", "max_tokens", "messages", "stream", "provider", "tools", "system"}
                or request.get("model") != model or request.get("stream") is not False
                or type(request.get("messages")) is not list or not request["messages"]
                or not _integer(request.get("max_tokens"), 1, 65536)):
            raise _Unsupported("unsupported_request_schema")
        limits = row.get("limits", {})
        _need(type(limits) is dict and _integer(limits.get("requested_max_output_tokens"), 1, 65536)
              and request["max_tokens"] == limits["requested_max_output_tokens"], "request_limit_conflict")
        if route == "openrouter_inferencenet":
            if request.get("provider") != {"only": ["InferenceNet"], "allow_fallbacks": False,
                                            "require_parameters": True, "data_collection": "deny"}:
                raise _Unsupported("unsupported_request_provider")
        elif "provider" in request:
            raise _Unsupported("unsupported_request_provider")
        base["model"] = model
        base["max_tokens"] = int(request["max_tokens"])
        base["response_status"] = int(envelope["status"])
        if type(data) is not dict:
            raise _Unsupported("unsupported_response_schema")
        candidate = envelope["headers"].get("request-id") or envelope["headers"].get("x-request-id")
        if any(value is not None and (type(value) is not str
               or re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", value) is None)
               for value in (candidate, data.get("id"))):
            raise _Unsupported("unsupported_response_identity")
        supported = (int(envelope["status"]) == 200 and not data.get("error")
                     and data.get("model") == model
                     and (route != "openrouter_inferencenet" or data.get("provider") == "InferenceNet"))
        expected_id = candidate or (data.get("id") if supported else None)
        _need(proof["provider_request_id"] == expected_id, "private_proof_request_identity_conflict")
        expected_id_sha = _sha(expected_id.encode("utf-8")) if expected_id is not None else None
        receipts = [outcome for outcome in row["attempts"][0]["outcomes"] if outcome["custody"]]
        for receipt in receipts:
            _need(receipt.get("profile") == "investigator_provider_receipt"
                  and receipt.get("provider_request_id_sha256") == expected_id_sha
                  and receipt.get("response_outcome") == proof["outcome"], "public_receipt_identity_conflict")
        if not supported:
            raise _Unsupported("unsupported_response_status_model_or_provider")
        _need(proof["returned_model"] == model and _equivalent(proof["usage"], data.get("usage", {})),
              "private_proof_usage_or_model_conflict")
        usage = data.get("usage", {})
        base["usage"] = _usage(usage)
        public_usage = {key: usage[key] for key in USAGE_FIELDS & usage.keys()}
        _need(all(_equivalent(receipt.get("usage"), public_usage) for receipt in receipts),
              "public_receipt_usage_conflict")
        base["cost"] = _cost(usage, data)
        base["payload_status"] = "matched_metadata"
        if route == "anthropic_direct" or base["cost"]["precision_status"] != "exact_nano_usd":
            base["reason_codes"].append("no_exact_reported_account_charge")
        if base["cost"]["currency_status"] == "unsupported":
            base["reason_codes"].append("unsupported_currency")
        if (route == "openrouter_inferencenet" and base["cost"]["precision_status"] == "exact_nano_usd"
                and base["cost"]["currency_status"] != "unsupported"):
            base["reported_charge_status"] = "unauthenticated_numeric_candidate"
        return base
    except _Unsupported as exc:
        base["reason_codes"] = [str(exc)]
        return base


def inspect_provider_evidence(inventory_bytes: bytes, artifact_bytes: dict[str, bytes], *,
                              expected_inventory_sha256: str) -> dict:
    """Check the closed15/56 retained selection; pinning is custody, not trust.

    Generated tests may supply their own exact pin. Operational callers must pin
    the reviewed retained inventory, never an uploader's claimed inventory hash.
    All required blobs are checked before projection; no partial success on loss.
    """
    _need(_hash(expected_inventory_sha256) and type(inventory_bytes) is bytes
          and 0 < len(inventory_bytes) <= MAX_BYTES
          and _sha(inventory_bytes) == expected_inventory_sha256, "inventory_hash_conflict")
    inventory = _json(inventory_bytes)
    try:
        selected = inventory["report"]["inventory"]
        rows = selected["executions"]
    except (KeyError, TypeError):
        raise ProviderEvidenceError("inventory_shape") from None
    _need(type(selected) is dict and selected.get("profile") == "legacy_provider_cost_inventory_v1"
          and _integer(selected.get("schema_version"), 1, 1)
          and type(rows) is list and len(rows) == 15, "inventory_shape")
    _need(type(artifact_bytes) is dict and len(artifact_bytes) == 56, "artifact_coverage")
    registered, selections, seen_executions, seen_attempts = {}, [], set(), set()

    def enroll(ref):
        _need(type(ref) is dict and _hash(ref.get("sha256")) and _hash(ref.get("registered_row_sha256"))
              and ref.get("registered") is True and ref.get("registered_private") is True
              and _integer(ref.get("registered_size_bytes"), 1, MAX_BYTES), "registered_artifact_shape")
        sha = ref["sha256"]
        identity = (int(ref["registered_size_bytes"]), ref["registered_row_sha256"])
        _need(sha not in registered or registered[sha] == identity, "registered_artifact_conflict")
        registered[sha] = identity
        return sha

    for row in rows:
        _need(type(row) is dict and type(row.get("attempts")) is list and len(row["attempts"]) == 1,
              "inventory_attempt_coverage")
        execution, attempt = _identity(row.get("execution")), _identity(row["attempts"][0])
        _need(execution not in seen_executions and attempt not in seen_attempts, "inventory_duplicate_owner")
        seen_executions.add(execution)
        seen_attempts.add(attempt)
        roles = {"request": {enroll(row.get("request"))}, "response": set(), "proof": set(), "billing_evidence": set()}
        outcomes = row["attempts"][0].get("outcomes")
        _need(type(outcomes) is list and len(outcomes) <= 128, "inventory_outcomes")
        for outcome in outcomes:
            _need(type(outcome) is dict and type(outcome.get("custody")) is list
                  and len(outcome["custody"]) <= 2, "inventory_custody")
            outcome_roles = set()
            for ref in outcome["custody"]:
                _need(type(ref) is dict and ref.get("role") in {"response_artifact_sha256", "proof_artifact_sha256"},
                      "inventory_custody_role")
                role = "response" if ref["role"] == "response_artifact_sha256" else "proof"
                _need(role not in outcome_roles, "inventory_duplicate_custody_role")
                outcome_roles.add(role)
                roles[role].add(enroll(ref))
        billing = row.get("billing_fact_references")
        _need(type(billing) is list and len(billing) <= 16, "inventory_billing_references")
        for ref in billing:
            _need(type(ref) is dict and _identity(ref.get("attempt")) == attempt, "inventory_billing_owner")
            billing_sha = enroll(ref.get("evidence"))
            _need(billing_sha not in roles["billing_evidence"], "inventory_duplicate_billing_reference")
            roles["billing_evidence"].add(billing_sha)
        _need(len(roles["response"]) == len(roles["proof"]) == 1, "inventory_required_role_coverage")
        selections.append((row, roles))
    _need(sum(len(roles["billing_evidence"]) for _, roles in selections) == 11
          and sum(len(refs) for _, roles in selections for refs in roles.values()) == 56,
          "inventory_role_coverage")
    _need(len(registered) == 56 and set(artifact_bytes) == set(registered)
          and sum(size for size, _ in registered.values()) <= MAX_BYTES, "artifact_coverage")
    for sha, (size, _) in registered.items():
        blob = artifact_bytes[sha]
        _need(type(blob) is bytes and len(blob) == size and _sha(blob) == sha, "artifact_bytes_conflict")
    return {"schema_version": 1, "profile": PROFILE, "inventory_sha256": expected_inventory_sha256,
            "execution_count": 15, "attempt_count": 15, "artifact_count": 56,
            "artifact_bytes": sum(size for size, _ in registered.values()),
            "issuer_authenticated": False, "financial_bound": False, "settlement_authorized": False,
            "executions": [_projection(row, roles, artifact_bytes) for row, roles in selections]}
