"""Pure validation of separately authenticated, exact-request rejection evidence.

This module DOES NOT authenticate providers or classify OpenRouter error codes.
In particular, HTTP 429, ``openrouter_admission_control``, and absent output are
not no-inference evidence. A privileged coordinator must independently establish
provider authority, statement authenticity, exact request attribution, and the
no-inference meaning of the source record BEFORE creating a trust anchor.

An anchor is trusted configuration, never an object parsed from the attestation
being checked. Hashes prove integrity against that configuration, not authority.
No live authority is supplied here. Tests use explicitly synthetic anchors.
There is no transport, credential, file, database, or callback capability.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import asdict, dataclass, fields
import hashlib
import json
import math
import re

from .contracts import ContractError, digest, require, require_digest


MAX_ACK_BYTES = 16 * 1024 * 1024
MAX_ATTESTATION_BYTES = 64 * 1024
MAX_SOURCE_RECORD_BYTES = 16 * 1024 * 1024
MAX_REVIEW_BYTES = 1024 * 1024
CLAIM = "terminal_rejection_before_model_inference"
COVERAGE = "all_upstream_attempts_for_exact_request"
AUTHENTICATION_STATUS = "caller_authenticated_not_cryptographically_authenticated"


def _identifier(value, label):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,180}", value) is not None,
            f"Invalid {label}")


def _bytes(value, limit, label):
    require(type(value) is bytes and 0 < len(value) <= limit, f"Bounded nonempty {label} bytes required")
    return hashlib.sha256(value).hexdigest()


def _json(blob, limit, label):
    """Reject ambiguous keys, nonfinite numbers, oversized/deep JSON, and BOMs."""
    _bytes(blob, limit, label)

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, f"Duplicate JSON key in {label}")
            result[key] = value
        return result

    def constant(_value):
        raise ContractError(f"Nonfinite JSON number in {label}")

    def floating(value):
        parsed = float(value)
        require(math.isfinite(parsed), f"Nonfinite JSON number in {label}")
        return parsed

    try:
        value = json.loads(blob.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=constant, parse_float=floating)
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError(f"Invalid JSON in {label}") from exc
    pending = [(value, 0)]
    seen = 0
    while pending:
        node, depth = pending.pop()
        seen += 1
        require(depth <= 32 and seen <= 100_000, f"JSON complexity bound exceeded in {label}")
        if type(node) is dict:
            pending.extend((item, depth + 1) for item in node.values())
            # LIFO traversal checks every key before the corresponding values.
            # Escaped lone surrogates are invalid in object/header names too.
            pending.extend((key, depth + 1) for key in node)
        elif type(node) is list:
            pending.extend((item, depth + 1) for item in node)
        elif type(node) is str:
            try:
                node.encode("utf-8")
            except UnicodeError as exc:
                raise ContractError(f"Invalid Unicode in {label}") from exc
    require(type(value) is dict, f"JSON object required in {label}")
    return value


@dataclass(frozen=True)
class RejectionBinding:
    """Original immutable identities; current version/head remain caller CAS.

    ``release_sha256`` hashes the exact installed release JSON. ``route_sha256``
    hashes ``asdict(prepared.route)``; ``request_sha256`` additionally pins model,
    selected provider, endpoint policy, and fallback settings in request bytes.
    ``grant_request_sha256`` is the stored dispatch command's request_hash;
    ``grant_response_sha256`` is digest(json.loads(the command's response)).
    ``retained_ack_sha256`` hashes the complete executor ACK outer envelope.
    """
    session_id: str
    request_session_version: int
    bound_session_version: int
    execution_id: str
    attempt_id: str
    request_sha256: str
    policy_sha256: str
    release_sha256: str
    route_sha256: str
    grant_request_sha256: str
    grant_response_sha256: str
    retained_ack_sha256: str
    uncertain_outcome_id: str

    def __post_init__(self):
        for name in ("session_id", "execution_id", "attempt_id", "uncertain_outcome_id"):
            _identifier(getattr(self, name), name)
        for name in ("request_session_version", "bound_session_version"):
            require(type(getattr(self, name)) is int and 0 <= getattr(self, name) < 2**63,
                    f"Invalid original {name}")
        require(self.bound_session_version > self.request_session_version,
                "Bound session version must follow original request version")
        for field in fields(self):
            if field.name.endswith("_sha256"):
                require_digest(getattr(self, field.name))


@dataclass(frozen=True)
class ReviewedAttestationAuthority:
    """PRIVILEGED external trust anchor, not self-authenticating evidence.

    Construct only after independently authenticating provider source evidence
    and its attribution/meaning, retaining a review record, and reviewing the
    exact attestation bytes. The caller must persist this configuration through
    its privileged reviewed policy boundary and recheck it on replay/dispatch.
    Neither a hash nor this object's Python type performs that authentication.
    """
    authority_id: str
    provider: str
    attestation_sha256: str
    source_record_sha256: str
    authentication_review_sha256: str

    def __post_init__(self):
        _identifier(self.authority_id, "authority identity")
        _identifier(self.provider, "provider identity")
        for name in ("attestation_sha256", "source_record_sha256", "authentication_review_sha256"):
            require_digest(getattr(self, name))


@dataclass(frozen=True)
class VerifiedNoModelRejection:
    """Validation result, not an authorization token; consumers must reverify."""
    binding: RejectionBinding
    authority: ReviewedAttestationAuthority

    def as_receipt(self):
        return {
            "schema_version": 1,
            "kind": "provider_no_model_rejection",
            "binding": asdict(self.binding),
            "authority_id": self.authority.authority_id,
            "provider": self.authority.provider,
            "authority_sha256": digest(self.authority),
            "attestation_sha256": self.authority.attestation_sha256,
            "source_record_sha256": self.authority.source_record_sha256,
            "authentication_review_sha256": self.authority.authentication_review_sha256,
            "classification": CLAIM,
            "coverage": COVERAGE,
            "authentication_status": AUTHENTICATION_STATUS,
            "outcome": "failed",
            "model_response": False,
            "billing_status": "unknown",
            "cost_status": "unsettled",
            "actual_cost_nano_usd": None,
            "dispatch_authorized": False,
        }


def _acknowledgement(blob, binding):
    require(_bytes(blob, MAX_ACK_BYTES, "retained acknowledgement") == binding.retained_ack_sha256,
            "Retained acknowledgement digest mismatch")
    outer = _json(blob, MAX_ACK_BYTES, "retained acknowledgement")
    require(set(outer) == {"schema_version", "execution_id", "attempt_id", "request_sha256",
                           "policy_sha256", "response"}, "Retained acknowledgement fields mismatch")
    require(type(outer["schema_version"]) is int and outer["schema_version"] == 1,
            "Unsupported retained acknowledgement schema")
    for name in ("execution_id", "attempt_id", "request_sha256", "policy_sha256"):
        require(outer[name] == getattr(binding, name), f"Retained acknowledgement {name} mismatch")
    response = outer["response"]
    require(type(response) is dict and set(response) == {"schema_version", "status", "headers", "body_base64"},
            "Retained transport response fields mismatch")
    require(type(response["schema_version"]) is int and response["schema_version"] == 1,
            "Unsupported retained transport response schema")
    require(type(response["status"]) is int and 400 <= response["status"] <= 599,
            "Retained acknowledgement must be an HTTP error, which alone proves no rejection")
    require(type(response["headers"]) is dict and len(response["headers"]) <= 128
            and all(type(key) is str and type(value) is str and len(key) <= 1024 and len(value) <= 16384
                    for key, value in response["headers"].items()), "Invalid retained response headers")
    require(type(response["body_base64"]) is str, "Invalid retained response body encoding")
    try:
        body = base64.b64decode(response["body_base64"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ContractError("Invalid retained response body encoding") from exc
    require(len(body) <= MAX_ACK_BYTES // 2, "Retained response body exceeds bound")
    # Empty body adds no evidence. An independent attestation is still required.
    if body:
        value = _json(body, MAX_ACK_BYTES // 2, "retained response body")
        require(type(value.get("error")) is dict, "Retained response must contain an error object")
        require(not any(value.get(key) for key in ("choices", "content", "output", "completion")),
                "Retained model output contradicts a no-model rejection")


def verify_rejection(binding: RejectionBinding, retained_ack_bytes: bytes,
                     attestation_bytes: bytes, authority: ReviewedAttestationAuthority, *,
                     source_record_bytes: bytes, authentication_review_bytes: bytes) -> VerifiedNoModelRejection:
    """Validate an externally authenticated attestation; never resolve an incident.

    The caller supplies an already privileged authority, exact privately retained
    source and review records, and current authoritative immutable binding.
    Register/validate those artifacts and the original uncertain outcome under
    the coordinator writer transaction. Repeat this check for recovery claims;
    do not authorize from a serialized output receipt or a constructed result.
    """
    require(type(binding) is RejectionBinding, "Explicit rejection binding required")
    require(type(authority) is ReviewedAttestationAuthority, "Privileged reviewed authority required")
    # Revalidate even reconstructed/falsely deserialized dataclasses fail closed.
    binding.__post_init__()
    authority.__post_init__()
    _acknowledgement(retained_ack_bytes, binding)
    require(_bytes(source_record_bytes, MAX_SOURCE_RECORD_BYTES, "authoritative source record")
            == authority.source_record_sha256, "Authoritative source record digest mismatch")
    require(_bytes(authentication_review_bytes, MAX_REVIEW_BYTES, "authentication review")
            == authority.authentication_review_sha256, "Authentication review digest mismatch")
    require(_bytes(attestation_bytes, MAX_ATTESTATION_BYTES, "attestation") == authority.attestation_sha256,
            "Attestation is not pinned by the privileged authority")
    attestation = _json(attestation_bytes, MAX_ATTESTATION_BYTES, "attestation")
    require(set(attestation) == {"schema_version", "authority_id", "provider", "binding",
            "source_record_sha256", "authentication_review_sha256", "claim", "coverage"},
            "Attestation fields mismatch; unreviewed assertions are not evidence")
    require(type(attestation["schema_version"]) is int and attestation["schema_version"] == 1,
            "Unsupported attestation schema")
    require(type(attestation["binding"]) is dict and set(attestation["binding"]) == set(asdict(binding)),
            "Attestation binding fields mismatch")
    # Reconstruct for strict integer-vs-bool and digest validation before equality.
    attested_binding = RejectionBinding(**attestation["binding"])
    require(attested_binding == binding, "Attestation binding mismatch")
    for name in ("authority_id", "provider", "source_record_sha256", "authentication_review_sha256"):
        require(attestation[name] == getattr(authority, name), f"Attestation {name} mismatch")
    require(attestation["claim"] == CLAIM and attestation["coverage"] == COVERAGE,
            "Terminal no-inference evidence must cover every upstream attempt for the exact request")
    return VerifiedNoModelRejection(binding, authority)
