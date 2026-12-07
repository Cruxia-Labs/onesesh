"""One-shot client for the isolated Rust lab service's version-two wire contract.

No legacy runtime imports, database access, provider calls, redirects or retries.
An uncertain command outcome must be inspected by command receipt; it is never
converted into permission to resend. The JSON codec is deliberately narrower
than legacy canonical JSON and does not redefine historical identities.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import io
import json
import math
import re
import ssl
import time
import unicodedata
from typing import Any
from urllib.parse import quote, urlencode, urlsplit


REQUEST_LIMIT = 256 * 1024
RESPONSE_LIMIT = 8 * 1024 * 1024
ARTIFACT_LIMIT = 16 * 1024 * 1024
CONTEXT_REQUEST_LIMIT = 4 * 1024 * 1024
# The daemon wraps two canonical JSON originals in JSON strings. Quotes and
# backslashes can double each original's wire size. Keep the ordinary allowance
# for the context entity and the rest of the response envelope.
CONTEXT_DETAIL_LIMIT = RESPONSE_LIMIT + 2 * (CONTEXT_REQUEST_LIMIT + ARTIFACT_LIMIT)
ARTIFACT_ACK_LIMIT = 16 * 1024
REQUEST_DEPTH_LIMIT = 128
RESPONSE_DEPTH_LIMIT = 132
MAX_I64 = (1 << 63) - 1
MAX_SAFE_JSON_INTEGER = (1 << 53) - 1
MIN_I64 = -(1 << 63)
_ID = re.compile(r"[A-Za-z0-9_-]{1,120}\Z", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_CALIBRATION_READ_KEY = re.compile(
    r"(?:sandbox_phase:|(?:catechism_calibration_collection|qwen_mounted_collection):cx-calibration-)[0-9a-f]{64}", re.ASCII
)
_ENTITY_KINDS = frozenset({
    "session", "session_focus", "message", "message_topic", "investigation", "episode_action", "episode_followup", "queue",
    "scientific_head", "scientific_grant", "scientific_preparation", "research_context",
    "budget", "execution_scope", "execution", "attempt", "worker",
    "resource_capacity", "execution_spec", "local_collection", "cost_observation", "execution_conflict",
    "remote_tiny_collection", "remote_tiny_compute",
    "accepted_model", "model_source", "accepted_evaluation", "evaluation_source",
    "scientific_registry", "scientific_record", "scientific_assessment",
    "scientific_review", "scientific_review_state",
    "derived_artifact_requirements", "codex_capture_stream", "codex_capture_page", "codex_item_preparation",
    "investigator_session", "investigator_request",
    "provider_collection", "private_artifact",
    "provider_storage_plan", "provider_storage_allocation", "provider_storage_usage",
    "private_archive", "authority_handoff", "authority_source", "authority_handoff_current",
    "imported_obligation", "imported_capacity", "handoff_restrictions",
    "authority_activation", "authority_activation_current", "authority_activation_revocation",
    "operating_policy", "operating_policy_current", "operating_policy_use",
    "policy_tiny_result_allocation", "policy_tiny_result_usage", "policy_tiny_result_migration",
    "existing_host_policy_current", "existing_host_staged_policy", "existing_host_staged_policy_current",
    "existing_host_storage", "existing_host_window_starts",
    "inherited_exposure", "inherited_exposure_current",
    "imported_observation", "operational_scope", "operational_execution",
    "provider_billing", "provider_charge",
    "investigator_tool_batch", "investigator_tool_result", "investigation_prediction", "development_draw",
    "development_draw_target", "development_draw_seed", "round_prediction", "round_draw", "investigator_prepared_turn",
    "investigator_private_request", "provider_restricted_artifact",
    "experiment_permit", "experiment_permit_use", "experiment_recipient",
    "instrument_profile",
})
_ENVELOPE_FIELDS = frozenset(
    {"schema_version", "command_id", "expected_head", "preconditions", "type", "payload"}
)
_PAYLOAD_FIELDS = {
    "session.create": {"session_id"},
    "session.set_focus": {"session_id", "investigation_id"},
    "message.append": {"session_id", "message_id", "content"},
    "message.set_topic": {"session_id", "message_id", "label"},
    "investigation.create": {"investigation_id", "session_id", "question"},
    "codex.prepare_selected_item": {"session_id", "investigation_id", "item_id", "grant_id", "artifact_sha256", "size_bytes"},
    "codex.capture_page": {"session_id", "investigation_id", "stream_id", "phase", "previous_cursor",
                           "cursor", "items", "omissions"},
    "episode.allocate_development_draw": {"session_id", "investigation_id"},
    "episode.author_next_action": {"session_id", "investigation_id", "kind", "instruction", "source_record_id"},
    "episode.record_followup_question": {"session_id", "investigation_id", "followup_id", "question"},
    "investigation.mode": {"investigation_id", "mode"},
    "plan.accept": {"investigation_id", "plan_sha256"},
    "lab.pause": {"paused"},
    "operating_policy.install": {
        "schema_version", "profile", "policy_id", "generation",
        "activation_sha256", "release_sha256", "host_enrollment_sha256",
        "budget_id", "authority_reference_sha256", "capabilities",
        "maximum_investigators", "maximum_cpu_jobs", "maximum_gpu_jobs",
    },
    "queue.enqueue": {"item_id", "investigation_id", "operation", "arguments", "after"},
    "queue.prepare": {"item_id"},
    "queue.consume": {"item_id"},
    "queue.return": {"item_id", "status", "result"},
    "profile.enroll": {"spec", "expected_profile_sha256"},
    "profile.retire": {"profile_id", "reason"},
}


class RustLabError(Exception):
    """Base error with messages that omit tokens and remote response bodies."""


class InvalidCommand(RustLabError, ValueError):
    """Local validation failed or the service rejected an invalid request."""


class Conflict(RustLabError):
    """The request conflicts with retained identity or current state."""


class NotFound(RustLabError):
    """The requested entity or receipt was not found; this is not resend authority."""


class AuthenticationError(RustLabError):
    """Authentication was refused before an admitted command."""


class ServiceError(RustLabError):
    """A read-only request failed with a service error."""


class ProtocolError(RustLabError):
    """A read-only response did not satisfy the declared protocol."""


class TransportUnavailable(RustLabError):
    """No command request was attempted, or a read-only transport failed."""


class UncertainOutcome(RustLabError):
    """A command may have committed; perform receipt lookup without blind resend."""

    def __init__(self, command_id: str, request_hash: str, reason: str):
        self.command_id = command_id
        self.request_hash = request_hash
        self.reason = reason
        super().__init__(
            "Command outcome is uncertain; inspect its retained receipt. "
            "No automatic resend was performed."
        )


class UncertainOperation(RustLabError):
    """An operator call may already have taken effect at its scoped endpoint."""

    def __init__(self, operation: str, request_hash: str, reason: str):
        self.operation = operation
        self.request_hash = request_hash
        self.reason = reason
        super().__init__(f"Uncertain response from {operation}. Reopen the original investigation before proceeding.")


class UncertainArtifactOutcome(RustLabError):
    """Byte custody may exist; reconcile by exact hash, never a fake receipt."""

    def __init__(self, artifact_sha256: str, size_bytes: int, reason: str):
        self.artifact_sha256 = artifact_sha256
        self.size_bytes = size_bytes
        self.reason = reason
        super().__init__(
            "Artifact retention outcome is uncertain; read its exact content hash. "
            "No automatic resend was performed."
        )


class UncertainProviderStorageOutcome(RustLabError):
    """A server-derived allocation may exist; its command hash is not yet known."""

    def __init__(self, command_id: str, execution_ids: list[str], selection_sha256: str, reason: str):
        self.command_id = command_id
        self.execution_ids = tuple(execution_ids)
        self.selection_sha256 = selection_sha256
        self.reason = reason
        super().__init__(
            "Storage allocation outcome is uncertain; inspect the original command receipt "
            "and its allocated execution identities. The selection hash is not the "
            "derived command hash. No automatic resend was performed."
        )


class _DeadlineArtifactReader(io.RawIOBase):
    """Keep response-header and body reads within one monotonic deadline."""

    def __init__(self, sock, deadline):
        super().__init__()
        self._sock = sock
        self._deadline = deadline
        self._raw = None
        self._raw = sock.makefile("rb", buffering=0)

    def readable(self):
        return True

    def readinto(self, target):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Artifact request deadline expired")
        self._sock.settimeout(remaining)
        return self._raw.readinto(target)

    def close(self):
        try:
            if self._raw is not None:
                self._raw.close()
        finally:
            super().close()


class _DeadlineArtifactSocket:
    def __init__(self, sock, deadline):
        self._sock, self._deadline = sock, deadline

    def makefile(self, mode):
        if mode != "rb":
            raise ValueError("Unsupported artifact response mode")
        return io.BufferedReader(_DeadlineArtifactReader(self._sock, self._deadline))


def _identifier(value: Any) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise InvalidCommand("Invalid identifier")
    return value


def _entity_key(value: Any) -> str:
    if type(value) is not str:
        raise InvalidCommand("Invalid entity key")
    if value == "lab:control":
        return value
    prefix, sep, identity = value.partition(":")
    if not sep or prefix not in _ENTITY_KINDS:
        raise InvalidCommand("Invalid entity key")
    _identifier(identity)
    return value


def _integer(value: Any, *, minimum: int = 0, maximum: int = MAX_I64) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise InvalidCommand("Invalid integer")
    return value


def director_message_topic_policy() -> dict[str, Any]:
    """Return a fresh copy of the optional initial-response topic tool configuration."""
    return {"schema_version": 6, "profile": "lab_director_message_topic_v1", "evidence_grant_ids": [],
            "executions": [], "max_result_bytes": 8192}


def _topic_label(value: Any) -> str:
    if (type(value) is not str or not value or value.strip() != value
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value)
            or len(value.encode("utf-8")) > 160):
        raise InvalidCommand("Expected a plain, trimmed topic label of 1..160 UTF-8 bytes")
    return value


def _origin(value: Any, *, minimum: int) -> None:
    if type(value) is not dict or set(value) != {"command_id", "request_hash", "head", "sequence"}:
        raise ProtocolError("Invalid receipt origin")
    _identifier(value["command_id"])
    _integer(value["sequence"], minimum=minimum)
    if any(type(value[k]) is not str or not _DIGEST.fullmatch(value[k]) for k in ("request_hash", "head")):
        raise ProtocolError("Invalid receipt origin digest")


def _text(value: Any) -> str:
    if type(value) is not str:
        raise InvalidCommand("Text must be a string")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise InvalidCommand("Text contains invalid Unicode") from None
    if not 1 <= size <= 65536:
        raise InvalidCommand("Text exceeds the declared bounds")
    return value


def _copy_supported(value: Any, depth: int = 0, *, depth_limit: int = REQUEST_DEPTH_LIMIT) -> Any:
    """Return an independent supported JSON tree; no custom encoders are used."""
    if depth > depth_limit:
        raise InvalidCommand("JSON nesting exceeds the declared bound")
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        return _integer(value, minimum=MIN_I64)
    if type(value) is str:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise InvalidCommand("JSON contains invalid Unicode") from None
        return value
    if type(value) is list:
        return [_copy_supported(item, depth + 1, depth_limit=depth_limit) for item in value]
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise InvalidCommand("JSON object keys must be strings")
        return {
            _copy_supported(key, depth + 1, depth_limit=depth_limit):
            _copy_supported(item, depth + 1, depth_limit=depth_limit)
            for key, item in value.items()
        }
    raise InvalidCommand("Unsupported JSON value; floats are not part of this codec")


def canonical_bytes(value: Any) -> bytes:
    """Request codec only: sorted UTF8, signed64 ints, 128 levels and 256KiB."""
    encoded = json.dumps(
        _copy_supported(value), sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    if len(encoded) > REQUEST_LIMIT:
        raise InvalidCommand("Request exceeds the 256KiB limit")
    return encoded


def _validate_capture_page(payload: dict, preconditions: dict) -> None:
    stream = _identifier(payload["stream_id"])
    cursor = _identifier(payload["cursor"])
    prior = payload["previous_cursor"]
    if prior is not None:
        _identifier(prior)
    if (payload["phase"] not in ("backfill", "live") or prior == cursor
            or (prior is None and payload["phase"] != "backfill")
            or "codex_capture_stream:" + stream not in preconditions):
        raise InvalidCommand("Invalid capture phase, cursor or stream precondition")
    items, omissions = payload["items"], payload["omissions"]
    if type(items) is not list or type(omissions) is not list or len(items) + len(omissions) > 64:
        raise InvalidCommand("A capture page can contain up to 64 entries")
    seen = set()
    for item in items:
        if type(item) is not dict or item.keys() != {"item_id", "grant_id", "grant_version", "artifact_sha256"}:
            raise InvalidCommand("Expected an item with its exact grant and artifact identities")
        seen.add(_identifier(item["item_id"]))
        _identifier(item["grant_id"])
        _integer(item["grant_version"], minimum=1)
        if type(item["artifact_sha256"]) is not str or not _DIGEST.fullmatch(item["artifact_sha256"]):
            raise InvalidCommand("Invalid capture item digest")
    for omission in omissions:
        if (type(omission) is not dict or omission.keys() != {"item_id", "reason"}
                or omission["reason"] not in ("not_selected", "outside_grant", "unavailable", "redacted", "uncovered_range")):
            raise InvalidCommand("Expected an omitted item ID and a known reason")
        seen.add(_identifier(omission["item_id"]))
    if len(seen) != len(items) + len(omissions):
        raise InvalidCommand("Use each item ID once per page")


def _normalize_envelope(value: Any, payload_fields: dict[str, set[str]]) -> dict[str, Any]:
    """Validate and snapshot a command; omitted optional fields become null/{}."""
    if type(value) is not dict or set(value) - _ENVELOPE_FIELDS:
        raise InvalidCommand("Unknown or invalid envelope fields")
    if not {"schema_version", "command_id", "type", "payload"} <= set(value):
        raise InvalidCommand("Missing envelope field")
    if type(value["schema_version"]) is not int or value["schema_version"] != 2:
        raise InvalidCommand("Unsupported wire schema")
    command_id = _identifier(value["command_id"])
    head = value.get("expected_head")
    if head is not None and (type(head) is not str or not _DIGEST.fullmatch(head)):
        raise InvalidCommand("Invalid expected head")
    preconditions = value.get("preconditions", {})
    if type(preconditions) is not dict:
        raise InvalidCommand("Preconditions must be an object")
    for key, version in preconditions.items():
        _entity_key(key)
        _integer(version)
    kind = value["type"]
    if type(kind) is not str or kind not in payload_fields:
        raise InvalidCommand("Unsupported command type")
    payload = value["payload"]
    fields = payload_fields[kind]
    if kind == "message.append" and type(payload) is dict and "routing_focus_version" in payload:
        fields = fields | {"routing_focus_version"}
        _integer(payload["routing_focus_version"])
    if kind == "science.grant" and type(payload) is dict:
        fields = fields | ({"source_grant_ids", "provider_disclosure"} & payload.keys())
        if "provider_disclosure" in payload and payload["provider_disclosure"] is not False:
            raise InvalidCommand("Only an explicit restriction on provider disclosure is supported")
    if kind == "operating_policy.install" and type(payload) is dict:
        fields = fields | ({"host_resource_allowance_sha256", "result_storage"} & payload.keys())
    if kind == "episode.allocate_development_draw" and type(payload) is dict and "operating_policy_id" in payload:
        fields = fields | {"operating_policy_id"}
        _identifier(payload["operating_policy_id"])
    if kind in ("execution.scope_admit", "experiment.permit_admit", "investigator.experiment_submit") and type(payload) is dict:
        fields = fields | ({"local_tiny_policy_sha256"} & payload.keys())
    if kind == "experiment.permit_admit" and type(payload) is dict:
        fields = fields | ({"replication_of"} & payload.keys())
    if type(payload) is not dict or set(payload) != fields:
        raise InvalidCommand("Unknown or missing command payload fields")
    payload = _copy_supported(payload)
    for field in ("session_id", "message_id", "investigation_id", "item_id", "followup_id"):
        if kind == "session.set_focus" and field == "investigation_id" and payload[field] is None:
            continue
        if field in payload:
            _identifier(payload[field])
    if kind == "session.set_focus" and "session_focus:" + payload["session_id"] not in preconditions:
        raise InvalidCommand("Setting focus requires its current version")
    if kind == "message.set_topic":
        mid = payload["message_id"]
        if preconditions.get("message:" + mid) != 1 or "message_topic:" + mid not in preconditions:
            raise InvalidCommand("Setting a topic requires the source and current annotation versions")
        if payload["label"] is not None:
            _topic_label(payload["label"])
    for field in ("content", "question", "instruction"):
        if field in payload:
            _text(payload[field])
    if kind == "codex.prepare_selected_item":
        grant_id = _identifier(payload["grant_id"])
        _integer(payload["size_bytes"], minimum=1, maximum=REQUEST_LIMIT)
        if (type(payload["artifact_sha256"]) is not str or not _DIGEST.fullmatch(payload["artifact_sha256"])
                or preconditions.get("codex_item_preparation:" + grant_id) != 0):
            raise InvalidCommand("Invalid selected item digest or preparation precondition")
    if kind == "codex.capture_page":
        _validate_capture_page(payload, preconditions)
    if kind == "episode.author_next_action":
        if payload["kind"] != "record_followup_question":
            raise InvalidCommand("Unsupported episode action")
        if payload["source_record_id"] is not None:
            _identifier(payload["source_record_id"])
    if kind == "investigation.mode" and payload["mode"] not in (
        "exploration", "planning", "execution"
    ):
        raise InvalidCommand("Unsupported investigation mode")
    if kind == "plan.accept" and (
        type(payload["plan_sha256"]) is not str or
        not _DIGEST.fullmatch(payload["plan_sha256"])
    ):
        raise InvalidCommand("Invalid plan digest")
    if kind == "lab.pause" and type(payload["paused"]) is not bool:
        raise InvalidCommand("Pause state must be a boolean")
    if kind == "queue.enqueue":
        _identifier(payload["operation"])
        if type(payload["arguments"]) is not dict:
            raise InvalidCommand("Queue arguments must be an object")
        after = payload["after"]
        if type(after) is not list or len(after) > 32:
            raise InvalidCommand("Invalid queue dependencies")
        for identity in after:
            _identifier(identity)
        if len(set(after)) != len(after) or payload["item_id"] in after:
            raise InvalidCommand("Duplicate or self queue dependency")
    if kind == "queue.return" and payload["status"] not in (
        "returned", "held", "rejected"
    ):
        raise InvalidCommand("Invalid queue return state")
    normalized = {
        "schema_version": 2, "command_id": command_id,
        "expected_head": head, "preconditions": dict(preconditions),
        "type": kind, "payload": payload,
    }
    # Validate the complete normalized wire object, not just its payload. Its
    # wrapper adds depth and omitted optional fields contribute encoded bytes.
    canonical_bytes(normalized)
    return normalized


def normalize_envelope(value: Any) -> dict[str, Any]:
    return _normalize_envelope(value, _PAYLOAD_FIELDS)


def _calibration_replacement(value: dict[str, Any], attempt_id: str) -> dict[str, Any]:
    fields = {"execution_id", "original_attempt_id", "attempt_id", "replacement_ticket_sha256"}
    if isinstance(value, dict) and isinstance(value.get("payload"), dict) and "predecessor_attempt_id" in value["payload"]:
        fields.add("predecessor_attempt_id")
    cmd = _normalize_envelope(value, {"calibration.replace_attempt": fields})
    body = cmd["payload"]
    for key in ("execution_id", "original_attempt_id", "attempt_id"):
        _identifier(body[key])
    if "predecessor_attempt_id" in body:
        _identifier(body["predecessor_attempt_id"])
        if body["predecessor_attempt_id"] in (attempt_id, body["original_attempt_id"]):
            raise InvalidCommand("A chained recovery requires its distinct predecessor")
    if (not re.fullmatch(r"attempt_[a-f0-9]{64}", attempt_id)
            or body["attempt_id"] != attempt_id or body["original_attempt_id"] == attempt_id
            or not isinstance(body["replacement_ticket_sha256"], str) or not _DIGEST.fullmatch(body["replacement_ticket_sha256"])
            or cmd["command_id"] != "calibration-replace-" + attempt_id[8:]
            or cmd["expected_head"] is None or cmd["preconditions"]):
        raise InvalidCommand("Replacement command does not identify one original and one new attempt")
    return cmd


_OPERATION_FIELDS = {
    "authority.install": {"budget_id", "approval_sha256"},
    "authority.release": {"budget_id", "approval_sha256"},
    "authority.existing_host_enroll_staged": {"policy_sha256"},
    "execution.scope_admit": {"scope_id", "investigation_id", "scope_sha256"},
    "execution.submit": {"execution_id", "attempt_id", "scope_id", "specification_sha256",
                         "instrument_sha256", "request_sha256", "resource_class",
                         "reservation_nano_usd", "replication_of"},
    "attempt.claim": {"attempt_id", "worker_id"},
    "execution.settle_local": {"execution_id"},
    "execution.recover": {"execution_id", "attempt_id", "reason", "additional_reservation_nano_usd"},
    "observation.cost": {"execution_id", "attempt_id", "observation_id", "artifact_sha256"},
    "execution.conflict": {"execution_id", "conflict_id", "artifact_sha256"},
}


def normalize_operation(value: Any) -> dict[str, Any]:
    """Owner control only. No client-side start-consumption/send capability."""
    result = _normalize_envelope(value, _OPERATION_FIELDS)
    payload = result["payload"]
    for field in ("budget_id", "scope_id", "execution_id", "attempt_id", "worker_id", "observation_id", "conflict_id"):
        if field in payload:
            _identifier(payload[field])
    for field in ("approval_sha256", "policy_sha256", "scope_sha256", "specification_sha256",
                  "instrument_sha256", "request_sha256", "artifact_sha256",
                  "local_tiny_policy_sha256"):
        if field in payload and (type(payload[field]) is not str or not _DIGEST.fullmatch(payload[field])):
            raise InvalidCommand("Invalid operational artifact digest")
    if result["type"] == "execution.submit":
        if payload["resource_class"] not in ("investigator", "cpu", "gpu"):
            raise InvalidCommand("Unsupported operational resource class")
        _integer(payload["reservation_nano_usd"], maximum=9_000_000_000_000_000_000)
        if payload["replication_of"] is not None:
            _identifier(payload["replication_of"])
    if result["type"] == "execution.recover":
        _text(payload["reason"])
        _integer(payload["additional_reservation_nano_usd"], maximum=9_000_000_000_000_000_000)
    return result


def validate_envelope(value: Any) -> None:
    normalize_envelope(value)


def request_hash(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(normalize_envelope(value))).hexdigest()


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _is_receipt(value: Any) -> bool:
    return (
        type(value) is dict and type(value.get("command_id")) is str
        and bool(_ID.fullmatch(value["command_id"]))
        and type(value.get("request_hash")) is str
        and bool(_DIGEST.fullmatch(value["request_hash"]))
        and type(value.get("sequence")) is int and 1 <= value["sequence"] <= MAX_I64
        and type(value.get("head")) is str and bool(_DIGEST.fullmatch(value["head"]))
        and "outcome" in value
    )


def _is_entity(value: Any) -> bool:
    return (
        type(value) is dict and type(value.get("key")) is str
        and type(value.get("version")) is int and 1 <= value["version"] <= MAX_I64
        and type(value.get("kind")) is str and type(value.get("data")) is dict
    )


def _require_progress(ok):
    if not ok:
        raise ProtocolError("Invalid scoped episode progress")


def _progress_id(v):
    return type(v) is str and bool(_ID.fullmatch(v))


def _progress_money(v):
    return type(v) is str and bool(re.fullmatch(r"0|[1-9][0-9]{0,38}", v))


def _check_episode_execution(row, investigation):
    _require_progress(type(row) is dict and _progress_id(row.get("execution_id"))
         and row.get("investigation_id") == investigation and type(row.get("version")) is int and row["version"] >= 1
         and row.get("resource_class") in ("investigator", "cpu", "gpu")
         and row.get("status") in ("queued", "dispatching", "running", "uncertain", "completed", "failed", "refused", "cancelled_unsent")
         and all(type(row.get(k)) is bool for k in ("needs_reconciliation", "hard_conflict", "has_open_obligation"))
         and all(_progress_money(row.get(k)) for k in ("reservation_nano_usd", "effective_hold_nano_usd", "settled_spend_nano_usd")))
    recipient = row.get("recipient")
    _require_progress(type(recipient) is dict and recipient.get("human_delivery") == "not_projected"
         and recipient.get("kind") in ("unbound", "investigator_request", "experiment_recipient")
         and (set(recipient) == {"kind", "human_delivery"} if recipient["kind"] == "unbound"
              else set(recipient) == {"kind", "human_delivery", "investigator_id"} and _progress_id(recipient["investigator_id"])))
    attempts = row.get("attempts")
    _require_progress(type(attempts) is list and 1 <= len(attempts) <= 64)
    attempt_ids = set()
    for attempt in attempts:
        _require_progress(type(attempt) is dict and _progress_id(attempt.get("attempt_id")) and attempt["attempt_id"] not in attempt_ids
             and attempt.get("status") in ("queued", "dispatching", "start_consumed", "completed", "incomplete", "failed", "refused", "cancelled_unsent")
             and type(attempt.get("settled")) is bool and "known_cost_nano_usd" in attempt
             and (attempt["known_cost_nano_usd"] is None or _progress_money(attempt["known_cost_nano_usd"])) and "collection" in attempt)
        attempt_ids.add(attempt["attempt_id"])
        collection = attempt["collection"]
        if attempt["status"] == "cancelled_unsent":
            closure = attempt.get("reconciliation")
            _require_progress(collection is None and type(closure) is dict and closure.get("outcome") == "cancelled_unsent"
                              and closure.get("verification") == "retained_binding" and type(closure.get("entity_key")) is str
                              and closure["entity_key"].startswith("provider_unsent:")
                              and _progress_id(closure["entity_key"].removeprefix("provider_unsent:")))
        if collection is not None:
            _require_progress(type(collection) is dict and _progress_id(collection.get("collection_id"))
                 and collection.get("verification") == "retained_binding"
                 and collection.get("origin") in ("local", "remote", "fixture", "live_provider")
                 and collection.get("outcome") in ("completed", "failed", "refused", "incomplete", "uncertain"))
            kind = {"local": "local_collection", "remote": "remote_tiny_collection",
                    "fixture": "provider_collection", "live_provider": "provider_collection"}[collection["origin"]]
            _require_progress(collection.get("entity_key") == kind + ":" + collection["collection_id"])


def _episode_progress(value: Any, session: str, investigation: str) -> dict[str, Any]:
    """Validate the bounded scoped metadata projection, never artifact bodies."""
    _require_progress(type(value) is dict and value.get("schema") == "episode-progress/1"
         and value.get("read_only") is True and _progress_id(value.get("generation"))
         and type(value.get("head")) is str and bool(_DIGEST.fullmatch(value["head"]))
         and value.get("session_id") == session and value.get("investigation_id") == investigation
         and type(value.get("lab_paused")) is bool)
    executions, queue = value.get("executions"), value.get("queue")
    _require_progress(type(executions) is dict and executions.get("scope") == "current_scientific_executions"
         and executions.get("limit") == 32 and executions.get("coverage") in ("complete", "page")
         and type(executions.get("has_more")) is bool and "after" in executions
         and (executions["after"] is None or _progress_id(executions["after"]))
         and type(executions.get("items")) is list and len(executions["items"]) <= 32)
    _require_progress((executions["coverage"] == "complete") == (executions["after"] is None and not executions["has_more"]))
    cursor = executions.get("next_cursor")
    if executions["has_more"]:
        _require_progress(len(executions["items"]) == 32 and type(cursor) is dict
             and set(cursor) == {"generation", "head", "after_execution_id"}
             and cursor["generation"] == value["generation"] and cursor["head"] == value["head"]
             and _progress_id(cursor["after_execution_id"]))
    else:
        _require_progress(cursor is None)
    ids = set()
    for row in executions["items"]:
        _check_episode_execution(row, investigation)
        _require_progress(row["execution_id"] not in ids)
        ids.add(row["execution_id"])
    if cursor is not None:
        _require_progress(cursor["after_execution_id"] == executions["items"][-1]["execution_id"])
    _require_progress(type(queue) is dict and queue.get("coverage") in ("complete", "partial") and queue.get("limit") == 64
         and type(queue.get("items")) is list and len(queue["items"]) <= 64)
    queue_ids = set()
    for row in queue["items"]:
        _require_progress(type(row) is dict and _progress_id(row.get("item_id")) and row["item_id"] not in queue_ids
             and row.get("status") in ("queued", "prepared", "consumed", "returned", "held", "rejected"))
        queue_ids.add(row["item_id"])
    _check_progress_limitations(value)
    return value


def _check_progress_limitations(value):
    _require_progress(type(value.get("limitations")) is list and all(type(item) is str for item in value["limitations"]))
    _require_progress({"execution_pages_are_scoped_current_state",
          "unassociated_imported_and_administrative_obligations_not_projected",
          "artifact_bytes_not_reverified", "human_delivery_not_projected",
          "scientific_reviews_and_completion_not_projected"}.issubset(value["limitations"]))


class RustLabClient:
    """Authenticated local client. Each method makes at most one HTTP request.

    Use a numeric loopback address, for example http://127.0.0.1:8000.
    Name resolution, proxies, redirects and TLS verification overrides are not
    supported. Keep the token out of URLs, command payloads and terminal logs.
    """

    def __init__(self, base_url: str, *, token: str, timeout: float = 10.0):
        if (type(base_url) is not str or base_url != base_url.strip()
                or any(ord(char) < 33 or ord(char) == 127 for char in base_url)
                or any(char in base_url for char in ("\\", "?", "#"))):
            raise InvalidCommand("Invalid service URL")
        try:
            parsed = urlsplit(base_url)
            address = ipaddress.ip_address(parsed.hostname or "")
            port = parsed.port
        except (ValueError, TypeError):
            raise InvalidCommand("A numeric loopback service URL is required") from None
        if (parsed.scheme not in ("http", "https") or not address.is_loopback
                or "%" in (parsed.hostname or "") or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment
                or parsed.path not in ("", "/") or not port or not 1 <= port <= 65535):
            raise InvalidCommand("Only a direct loopback service endpoint is allowed")
        if (type(token) is not str or not 32 <= len(token) <= 4096
                or any(ord(c) < 33 or ord(c) > 126 for c in token)):
            raise InvalidCommand("Invalid bearer credential")
        if (type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 300):
            raise InvalidCommand("Invalid timeout")
        self._scheme = parsed.scheme
        self._host = str(address)
        self._port = port
        self._token = token
        self._timeout = float(timeout)

    def __repr__(self) -> str:
        return f"RustLabClient(host={self._host!r}, port={self._port}, token=<redacted>)"

    @staticmethod
    def _uncertain(command: dict[str, Any], digest: str, reason: str) -> UncertainOutcome:
        return UncertainOutcome(command["command_id"], digest, reason)

    def _request(self, method: str, path: str, *, command: dict[str, Any] | None = None,
                 response_limit: int = RESPONSE_LIMIT, operator_call: bool = False,
                 original_result: bool = False) -> Any:
        if original_result and (method != "GET" or command is not None or path not in
                ("/v2/qwen-cpu/verify/result", "/v2/qwen-cpu/calibrate/result")):
            raise InvalidCommand("Original response bytes require a mounted calibration result read")
        body = canonical_bytes(command) if command is not None else None
        if body is not None and len(body) > REQUEST_LIMIT:
            raise InvalidCommand("Request exceeds the 256KiB limit")
        digest = hashlib.sha256(body).hexdigest() if body is not None else ""
        def uncertain(reason):
            if operator_call:
                return UncertainOperation(path, digest, reason)
            return self._uncertain(command, digest, reason)

        if self._scheme == "https":
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=self._timeout,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)
        headers = {"Authorization": "Bearer " + self._token, "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        attempted = False
        try:
            connection.connect()
            attempted = True
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            if status in (400, 413, 422):
                raise InvalidCommand("Service rejected the request")
            if status in (401, 403):
                raise AuthenticationError("Service authentication refused")
            if status == 404:
                raise NotFound("Entity or receipt not found; no resend is authorized")
            if status == 409:
                raise Conflict("Command conflicts with retained identity or current state")
            if status != 200:
                if command is not None:
                    raise uncertain("non_success_response")
                if 300 <= status < 400:
                    raise ProtocolError("Service redirect refused")
                raise ServiceError("Service read failed")
            length = response.getheader("Content-Length")
            declared_length = None
            if length is not None:
                try:
                    declared_length = int(length)
                except ValueError:
                    raise ValueError("Invalid response length") from None
                if declared_length < 0 or declared_length > response_limit:
                    raise ValueError("Response exceeds bound")
            content_type = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
            if content_type != "application/json":
                raise ValueError("Response is not JSON")
            raw = response.read(response_limit + 1)
            if len(raw) > response_limit:
                raise ValueError("Response exceeds bound")
            if declared_length is not None and len(raw) != declared_length:
                raise ValueError("Response is incomplete")
            if original_result:
                # Collection hashes the exact body. Scientific numbers can also exceed the command codec.
                if not raw:
                    raise ValueError("Empty scientific result")
                return raw
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object)
            try:
                # Record/entity/page wrappers can add four levels to an
                # accepted request. This never widens request admission.
                _copy_supported(value, depth_limit=RESPONSE_DEPTH_LIMIT)
            except InvalidCommand:
                raise ValueError("Response contains unsupported JSON") from None
            return value
        except RustLabError:
            raise
        except (OSError, http.client.HTTPException, ValueError, UnicodeError, RecursionError):
            if command is not None and attempted:
                raise uncertain("transport_or_protocol_failure") from None
            if attempted:
                raise ProtocolError("Read response unavailable or invalid") from None
            raise TransportUnavailable("Service connection unavailable; no command request attempted") from None
        finally:
            connection.close()

    def calibration_preparation(self, investigation_id: str, attempt_id: str) -> dict:
        stem = self._calibration_path(investigation_id, attempt_id)
        return self._read(stem + "/preparation", dict)

    def mounted_calibration_read(self, role: str, record: str) -> dict | bytes:
        """Read one record from the currently enrolled volume-backed Qwen episode."""
        steps = ("consume", "created", "task", "collect")
        if role not in ("verify", "calibrate") or record not in (
            "status", "permit", "result", *steps, *("receipts/" + step for step in steps)
        ):
            raise InvalidCommand("Unknown mounted calibration read")
        path = "/v2/qwen-cpu/" + role + "/" + record
        if record == "result":
            return self._request("GET", path, original_result=True)
        return self._read(path, dict)

    @staticmethod
    def _calibration_path(investigation_id: str, attempt_id: str) -> str:
        return f"/v2/investigations/{_identifier(investigation_id)}/calibrations/{_identifier(attempt_id)}"

    def calibration_command(self, investigation_id: str, attempt_id: str, stage: str) -> dict:
        verbs = {"submit": "execution.submit", "claim": "attempt.claim", "consume": "attempt.consume_start"}
        if stage not in verbs:
            raise InvalidCommand("Unknown calibration stage")
        result = self._read(self._calibration_path(investigation_id, attempt_id) + "/commands/" + stage, dict)
        if stage == "submit" and result.get("type") == "calibration.replace_attempt":
            return _calibration_replacement(result, attempt_id)
        payload = result.get("payload")
        if result.get("type") != verbs[stage] or type(payload) is not dict or payload.get("attempt_id") != attempt_id:
            raise ProtocolError("Calibration command belongs to another stage or attempt")
        return result

    def calibration_action(self, investigation_id: str, attempt_id: str, action: str, body: dict) -> dict:
        """Request one scoped operation. After an interrupted start, read its original journal."""
        fields = {
            "preparation": {"command_id"}, "source-observation": {"command_id"},
            "challenge": {"claim", "command"}, "start": {"claim", "command", "nonce"},
            "journal-read": set(), "observation": {"create_original_sha256"}, "collection": set(),
        }
        if type(body) is not dict or action not in (*fields, "admission"):
            raise InvalidCommand("Unknown calibration operation or invalid body")
        if action == "admission":
            if body.get("type") == "calibration.replace_attempt":
                body = _calibration_replacement(body, attempt_id)
            elif body.get("type") in ("execution.submit", "attempt.claim"):
                body = normalize_operation(body)
            else:
                raise InvalidCommand("Only submission and claim are admitted here")
            if body["payload"]["attempt_id"] != attempt_id:
                raise InvalidCommand("Calibration command belongs to another attempt")
        elif body.keys() != fields[action]:
            raise InvalidCommand("Calibration operation fields differ")
        suffix = "preparation/source-observation" if action == "source-observation" else action
        path = self._calibration_path(investigation_id, attempt_id) + "/" + suffix
        result = self._request("POST", path, command=body, operator_call=True)
        if type(result) is not dict:
            raise UncertainOperation(path, hashlib.sha256(canonical_bytes(body)).hexdigest(), "response_shape")
        if action == "admission":
            digest = hashlib.sha256(canonical_bytes(body)).hexdigest()
            if not _is_receipt(result) or result["command_id"] != body["command_id"] or result["request_hash"] != digest:
                raise UncertainOperation(path, digest, "receipt_identity_mismatch")
        return result

    def calibration_pretransport_disposition(
        self, investigation_id: str, attempt_id: str, *, zero_charge_sha256: str | None = None
    ) -> dict:
        """Record a verified local failure, or separately settle its attributable provider charge."""
        return self._calibration_disposition(investigation_id, attempt_id, "pretransport-disposition",
                                             "disposition", "settle-unsent", zero_charge_sha256)

    def calibration_precreate_disposition(
        self, investigation_id: str, attempt_id: str, *, zero_charge_sha256: str | None = None
    ) -> dict:
        """Close a proved failure before sandbox creation, then account for sandbox compute."""
        return self._calibration_disposition(investigation_id, attempt_id, "precreate-disposition",
                                             "precreate", "settle-no-sandbox", zero_charge_sha256)

    def _calibration_disposition(self, investigation_id, attempt_id, route, label, settlement, zero_charge_sha256):
        path = self._calibration_path(investigation_id, attempt_id) + "/" + route
        body = {}
        if zero_charge_sha256 is not None:
            if not isinstance(zero_charge_sha256, str) or not _DIGEST.fullmatch(zero_charge_sha256):
                raise InvalidCommand("Invalid zero-charge evidence digest")
            body["zero_charge_sha256"] = zero_charge_sha256
            label = settlement
        command_id = f"calibration-{label}-{hashlib.sha256(attempt_id.encode()).hexdigest()}"
        result = self._request("POST", path, command=body, operator_call=True)
        if (not _is_receipt(result) or result["command_id"] != command_id
                or not isinstance(result["outcome"], dict) or result["outcome"].get("attempt_id") != attempt_id):
            raise UncertainOperation(path, hashlib.sha256(canonical_bytes(body)).hexdigest(), "receipt_identity_mismatch")
        return result

    def calibration_staging_packet(self, investigation_id: str, attempt_id: str) -> dict:
        return self._read(self._calibration_path(investigation_id, attempt_id) + "/staging", dict)

    def _read(self, path: str, expected_type: type) -> Any:
        result = self._request("GET", path)
        if type(result) is not expected_type:
            raise ProtocolError("Unexpected read response shape")
        return result

    def operating_policy(self) -> dict[str, Any]:
        """Inspect the current policy without requesting work or recovery."""
        return self._read("/v2/operating-policy", dict)

    def info(self) -> dict[str, Any]:
        return self._read("/v2/info", dict)

    def _artifact_request(self, identity: str, *, body: bytes | None,
                          episode: tuple[str, str, str, int, str] | None = None) -> bytes:
        """Closed byte-custody routes; each call owns one connection/request."""
        if type(identity) is not str or not _DIGEST.fullmatch(identity):
            raise InvalidCommand("Invalid artifact identity")
        retaining = body is not None
        if retaining and (type(body) is not bytes or len(body) > ARTIFACT_LIMIT
                          or hashlib.sha256(body).hexdigest() != identity):
            raise InvalidCommand("Artifact bytes or declared identity are invalid")
        method = "POST" if retaining else "GET"
        path = "/v2/artifacts/bytes" if retaining else "/v2/artifacts/" + identity
        if episode is not None:
            if retaining:
                raise InvalidCommand("Episode evidence is read-only")
            session, investigation, grant, version, generation = episode
            path = (f"/v2/sessions/{_identifier(session)}/investigations/{_identifier(investigation)}"
                    f"/evidence/{_identifier(grant)}/{_integer(version, minimum=1)}?"
                    + urlencode({"generation": _identifier(generation)}))
        limit = ARTIFACT_ACK_LIMIT if retaining else ARTIFACT_LIMIT
        deadline = time.monotonic() + self._timeout

        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError("Artifact request deadline expired")
            return value

        if self._scheme == "https":
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=remaining(), context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(self._host, self._port, timeout=remaining())
        connection.auto_open = 0
        connection.response_class = lambda sock, **options: http.client.HTTPResponse(
            _DeadlineArtifactSocket(sock, deadline), **options)
        attempted, response = False, None
        try:
            connection.connect()
            sock = connection.sock
            connection.putrequest(method, path, skip_accept_encoding=True)
            connection.putheader("Authorization", "Bearer " + self._token)
            connection.putheader("Connection", "close")
            connection.putheader("Accept", "application/json" if retaining else "application/octet-stream")
            if retaining:
                connection.putheader("Content-Type", "application/octet-stream")
                connection.putheader("X-Artifact-Sha256", identity)
                connection.putheader("Content-Length", str(len(body)))
            sock.settimeout(remaining())
            attempted = True
            connection.endheaders()
            if retaining:
                sock.settimeout(remaining())
                connection.send(body)
            sock.settimeout(remaining())
            response = connection.getresponse()
            status = response.status
            if status in (400, 413, 422):
                raise InvalidCommand("Service rejected artifact custody request")
            if status in (401, 403):
                raise AuthenticationError("Service authentication refused")
            if status == 404:
                raise NotFound("Artifact unavailable; no resend is authorized")
            if status == 409:
                raise Conflict("Artifact custody conflicts with current state")
            if status != 200:
                if retaining:
                    raise UncertainArtifactOutcome(identity, len(body), "non_success_response")
                if 300 <= status < 400:
                    raise ProtocolError("Artifact redirect refused")
                raise ServiceError("Artifact read failed")
            lengths = response.headers.get_all("Content-Length", [])
            if (len(lengths) != 1 or not re.fullmatch(r"0|[1-9][0-9]{0,9}", lengths[0])
                    or response.headers.get_all("Transfer-Encoding", [])):
                raise ValueError("Invalid artifact response framing")
            length = int(lengths[0])
            if length > limit:
                raise ValueError("Artifact response exceeds bound")
            types = response.headers.get_all("Content-Type", [])
            expected_type = "application/json" if retaining else "application/octet-stream"
            if len(types) != 1 or types[0].partition(";")[0].strip().lower() != expected_type:
                raise ValueError("Invalid artifact response type")
            if not retaining and response.headers.get_all("X-Artifact-Sha256", []) != [identity]:
                raise ValueError("Artifact response identity differs")
            raw = response.read(limit + 1)
            remaining()
            if len(raw) != length or len(raw) > limit:
                raise ValueError("Artifact response is incomplete or exceeds bound")
            if not retaining and hashlib.sha256(raw).hexdigest() != identity:
                raise ValueError("Artifact body identity differs")
            return raw
        except RustLabError:
            raise
        except (OSError, http.client.HTTPException, ValueError, UnicodeError, RecursionError):
            if retaining and attempted:
                raise UncertainArtifactOutcome(identity, len(body), "transport_or_protocol_failure") from None
            if attempted:
                raise ProtocolError("Artifact read response unavailable or invalid") from None
            raise TransportUnavailable("Artifact connection unavailable; no request attempted") from None
        finally:
            try:
                try:
                    if response is not None:
                        response.close()
                finally:
                    connection.close()
            except (OSError, http.client.HTTPException, ValueError):
                if retaining and attempted:
                    raise UncertainArtifactOutcome(identity, len(body), "cleanup_incomplete") from None
                if attempted:
                    raise ProtocolError("Artifact request cleanup incomplete") from None
                raise TransportUnavailable("Artifact connection cleanup incomplete") from None

    def retain_artifact(self, body: bytes, *, expected_sha256: str) -> dict[str, Any]:
        """Retain exact owner bytes once; the result grants no scientific access.

        A lost acknowledgement carries the digest in UncertainArtifactOutcome.
        Reconcile with read_artifact; this method never resends automatically.
        """
        if type(body) is not bytes:
            raise InvalidCommand("Artifact bytes must be immutable bytes")
        raw = self._artifact_request(expected_sha256, body=body)
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object)
            expected = {"schema_version": 1, "artifact": {"sha256": expected_sha256, "bytes": len(body)},
                        "scientifically_verified": False, "activated": False}
            if (value != expected or type(value["schema_version"]) is not int
                    or type(value["artifact"]["bytes"]) is not int
                    or value["scientifically_verified"] is not False or value["activated"] is not False):
                raise ValueError("Artifact acknowledgement differs")
            return value
        except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
            raise UncertainArtifactOutcome(expected_sha256, len(body), "acknowledgement_identity_mismatch") from None

    def read_artifact(self, identity: str, *, expected_size_bytes: int | None = None) -> bytes:
        """Read complete owner bytes by hash without repair, grant or execution."""
        if expected_size_bytes is not None:
            _integer(expected_size_bytes, maximum=ARTIFACT_LIMIT)
        raw = self._artifact_request(identity, body=None)
        if expected_size_bytes is not None and len(raw) != expected_size_bytes:
            raise ProtocolError("Artifact size differs from the selected identity")
        return raw

    def read_episode_evidence(self, session_id: str, investigation_id: str, grant_id: str, *, grant_version: int,
                              generation: str, expected_sha256: str, expected_size_bytes: int) -> bytes:
        """Return the complete bytes of the exact grant after the service rechecks episode access."""
        _integer(expected_size_bytes, maximum=ARTIFACT_LIMIT)
        raw = self._artifact_request(expected_sha256, body=None,
                                     episode=(session_id, investigation_id, grant_id, grant_version, generation))
        if len(raw) != expected_size_bytes:
            raise ProtocolError("Evidence size differs from the episode grant")
        return raw

    def order_consumption(self, session_id: str, investigation_id: str, item_id: str) -> dict[str, Any]:
        """Read the original queue consume for this ORDER phase, including after restart."""
        _identifier(session_id)
        _identifier(investigation_id)
        _identifier(item_id)
        result = self._read(f"/v2/sessions/{session_id}/investigations/{investigation_id}/queue/{item_id}/order-consumption", dict)
        identity = dict(schema="catechism-order-consumption/1", session_id=session_id,
                        investigation_id=investigation_id, item_id=item_id)
        if (set(result) != {*identity, "consume_id", "investigation_version"}
                or any(result[key] != value for key, value in identity.items())
                or type(result["consume_id"]) is not str
                or not re.fullmatch(r"order-consume-[0-9a-f]{32}", result["consume_id"])
                or type(result["investigation_version"]) is not int
                or not 1 <= result["investigation_version"] <= MAX_I64):
            raise ProtocolError("Invalid ORDER consumption origin")
        return result

    def order_start_enrollment(self) -> dict[str, Any]:
        """Read the worker selection and start command installed on this coordinator."""
        record = self._read("/v2/catechism/order-start/enrollment", dict)
        fields = {"schema", "configuration_sha256", "selection_sha256", "create_request_sha256",
                  "create_request_bytes", "selection", "command"}
        if (set(record) != fields or record["schema"] != "catechism-order-start-enrollment/1"
                or any(type(record[k]) is not str or not _DIGEST.fullmatch(record[k]) for k in
                       ("configuration_sha256", "selection_sha256", "create_request_sha256"))
                or type(record["create_request_bytes"]) is not int or record["create_request_bytes"] <= 0
                or type(record["selection"]) is not dict
                or hashlib.sha256(canonical_bytes(record["selection"])).hexdigest() != record["selection_sha256"]):
            raise ProtocolError("Malformed ORDER worker enrollment")
        command = _normalize_envelope(record["command"], {"attempt.consume_start": {"attempt_id", "worker_id"}})
        selection = record["selection"]
        for key in ("generation", "session_id", "investigation_id", "item_id", "scope_id", "execution_id",
                    "attempt_id", "worker_id"):
            _identifier(selection.get(key))
        if (selection.get("schema") != "catechism-order-modal-selection/1"
                or selection.get("phase") not in ("initial", "revision")
                or command["payload"] != {k: selection[k] for k in ("attempt_id", "worker_id")}
                or command["preconditions"].get("attempt:" + selection["attempt_id"]) != 2
                or any(type(selection.get(k)) is not str or not _DIGEST.fullmatch(selection[k])
                       for k in ("plan_sha256", "scope_sha256", "request_sha256"))
                or any(type(selection.get(k)) is not int or selection[k] <= 0 for k in ("request_bytes", "maximum_nano_usd"))):
            raise ProtocolError("ORDER start differs from its enrollment")
        return record

    def start_order_worker(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Consume one enrolled start. A lost reply names the receipt to recover."""
        receipt = self._start_local(envelope, "/v2/catechism/order-start/start")
        expected = {**envelope["payload"], "status": "start_consumed", "external_outcome": "unresolved",
                    "dispatch_authorized": False}
        outcome = receipt["outcome"]
        if (type(outcome) is not dict or outcome.get("dispatch_authorized") is not False
                or any(outcome.get(k) != v for k, v in expected.items())):
            raise self._uncertain(envelope, receipt["request_hash"], "start_outcome_mismatch")
        return receipt

    def execute_scientific_grant(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Grant/revoke one exact retained artifact; no model or execution effect."""
        command = _normalize_envelope(envelope, {
            "science.grant": {"grant_id", "investigation_id", "artifact_sha256", "active"}})
        payload = command["payload"]
        _identifier(payload["grant_id"])
        _identifier(payload["investigation_id"])
        if (type(payload["artifact_sha256"]) is not str or not _DIGEST.fullmatch(payload["artifact_sha256"])
                or type(payload["active"]) is not bool
                or "scientific_grant:" + payload["grant_id"] not in command["preconditions"]):
            raise InvalidCommand("Scientific grant identity, state or version is invalid")
        sources = payload.get("source_grant_ids", [])
        if type(sources) is not list or len(sources) > 64:
            raise InvalidCommand("Invalid derived grant sources")
        for source in sources:
            _identifier(source)
            if source == payload["grant_id"] or "scientific_grant:" + source not in command["preconditions"]:
                raise InvalidCommand("Derived source grant needs a distinct identity and version")
        if sources and (not payload["active"] or sources != sorted(set(sources))):
            raise InvalidCommand("Derived sources require an active grant and sorted unique IDs")
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/science/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def retain_context(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Retain a native request made from explicitly selected messages and source grants."""
        fields = {
            "context_id", "investigation_id", "message_ids", "inventory_grant_ids",
            "include_scientific_head", "route", "max_output_tokens", "max_source_bytes",
            "ordered_ids", "pinned_ids", "excluded_ids"}
        payload = envelope.get("payload") if isinstance(envelope, dict) else None
        if isinstance(payload, dict) and "tool_policy" in payload:
            if canonical_bytes(payload["tool_policy"]) != canonical_bytes(director_message_topic_policy()):
                raise InvalidCommand("Unsupported tool policy for this context client")
            fields.add("tool_policy")
        command = _normalize_envelope(envelope, {"context.retain": fields})
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/context/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def context(self, context_id: str) -> dict[str, Any]:
        """Inspect the frozen request after the service rechecks its present access grants."""
        _identifier(context_id)
        return self._context_view("/v2/context/" + context_id, context_id)

    def episode_context(self, session_id: str, investigation_id: str, context_id: str, *, generation: str) -> dict[str, Any]:
        """Read and verify one retained request within its owning episode."""
        path = (f"/v2/sessions/{_identifier(session_id)}/investigations/{_identifier(investigation_id)}"
                f"/contexts/{_identifier(context_id)}?" + urlencode({"generation": _identifier(generation)}))
        result = self._context_view(path, context_id)
        data = result["context"]["data"]
        bindings, policy = data.get("bindings"), data.get("policy")
        if (not isinstance(bindings, dict) or not isinstance(policy, dict)
                or bindings.get("human_session_id") != session_id or bindings.get("investigation_id") != investigation_id
                or policy.get("investigation_id") != investigation_id or policy.get("context_id") != context_id):
            raise ProtocolError("Retained context differs from the selected episode")
        return result

    def director_proposal(self, session_id: str, investigation_id: str, batch_id: str, call_index: int,
                          *, generation: str) -> dict[str, Any]:
        """Read a resolved proposal within its original episode and current source grants."""
        path = (f"/v2/sessions/{_identifier(session_id)}/investigations/{_identifier(investigation_id)}"
                f"/director-proposals/{_identifier(batch_id)}/{_integer(call_index, maximum=127)}")
        _identifier(generation)
        view = self._read(path, dict)
        fields = {"schema", "generation", "session_id", "investigation_id", "investigator_id", "batch_id",
                  "call_index", "call_id", "collection_id", "execution_id", "result_id", "issuer_live_qualified",
                  "observation"}
        obs_fields = {"label", "source", "human_session_id", "investigation_id", "context_id", "manifest_sha256",
                      "route", "model", "attempt_id", "visible_text_sha256", "visible_text_bytes"}
        try:
            obs = view["observation"]
            if (set(view) != fields or type(obs) is not dict or set(obs) != obs_fields
                    or view["schema"] != "director-proposal/1" or view["generation"] != generation
                    or view["session_id"] != session_id or obs["human_session_id"] != session_id
                    or view["investigation_id"] != investigation_id or obs["investigation_id"] != investigation_id
                    or view["batch_id"] != batch_id or _integer(view["call_index"]) != call_index
                    or type(view["issuer_live_qualified"]) is not bool):
                raise ProtocolError("Director proposal scope differs")
            for key in ("investigator_id", "collection_id", "execution_id"):
                _identifier(view[key])
            collection = view["collection_id"].encode()
            if (batch_id != "batch-" + hashlib.sha256(collection).hexdigest()
                    or view["result_id"] != "result-" + hashlib.sha256(f"{batch_id}:{call_index}".encode()).hexdigest()
                    or type(view["call_id"]) is not str or not 1 <= len(view["call_id"].encode()) <= 200):
                raise ProtocolError("Director proposal tool identity differs")
            _identifier(obs["context_id"])
            _identifier(obs["attempt_id"])
            _topic_label(obs["label"])
            _integer(obs["visible_text_bytes"], minimum=1)
            from .providers import ROUTES
            if type(obs["route"]) is not str or obs["route"] not in ROUTES or obs["model"] != ROUTES[obs["route"]].model:
                raise ProtocolError("Director proposal route differs")
            source = obs["source"]
            if (type(source) is not dict
                    or set(source) != {"message_id", "version", "insertion_session_version", "sha256", "source_bytes"}
                    or _integer(source["version"]) != 1):
                raise ProtocolError("Director proposal source differs")
            _identifier(source["message_id"])
            _integer(source["insertion_session_version"], minimum=2)
            _integer(source["source_bytes"], minimum=1, maximum=65536)
            for value in (source["sha256"], obs["manifest_sha256"], obs["visible_text_sha256"]):
                if type(value) is not str or not _DIGEST.fullmatch(value):
                    raise ProtocolError("Invalid director proposal digest")
        except (KeyError, InvalidCommand, UnicodeError):
            raise ProtocolError("Invalid director proposal evidence") from None
        return view

    def _context_view(self, path: str, context_id: str) -> dict[str, Any]:
        result = self._request("GET", path, response_limit=CONTEXT_DETAIL_LIMIT)
        if type(result) is not dict:
            raise ProtocolError("Unexpected context response shape")
        row = result.get("context")
        if (result.get("schema_version") != 1 or not _is_entity(row)
                or row["kind"] != "research_context" or row["key"] != "research_context:" + context_id
                or result.get("delivery") != "not_attempted" or result.get("dispatch_authorized") is not False):
            raise ProtocolError("Invalid retained context identity or delivery state")
        for kind, limit in (("request", CONTEXT_REQUEST_LIMIT), ("manifest", ARTIFACT_LIMIT)):
            original = result.get(kind + "_json")
            if type(original) is not str:
                raise ProtocolError("Retained context original is missing")
            raw = original.encode("utf-8")
            if (not 0 < len(raw) <= limit or len(raw) != row["data"].get(kind + "_bytes")
                    or hashlib.sha256(raw).hexdigest() != row["data"].get(kind + "_sha256")):
                raise ProtocolError("Retained context original differs from its recorded identity")
        return result

    def execute(self, envelope: dict[str, Any]) -> dict[str, Any]:
        command = normalize_envelope(envelope)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_operation(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Submit one owner control request; receipt recovery never resends it."""
        command = normalize_operation(envelope)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/execution/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_handoff(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Submit one closed handoff control; never supply proof or send work.

        The service verifies its administrator-enrolled inputs. An activation
        receipt does not prove a job ran. Imported observation cannot start or
        settle that operation. Lost replies require receipt lookup, not resend.
        """
        command = _normalize_envelope(envelope, {
            "authority.handoff_install": {"handoff_sha256"},
            "authority.handoff_activate": {"activation_sha256"},
            "authority.handoff_revoke": {"activation_id", "reason_sha256"},
            "imported.observe": {"imported_id", "source_attempt_id", "observation_id"},
        })
        for name, value in command["payload"].items():
            if name == "observation_id":
                _identifier(value)
            elif name == "source_attempt_id":
                if type(value) is not str or not 1 <= len(value.encode("utf-8")) <= 256 or "\0" in value:
                    raise InvalidCommand("Invalid original attempt identity")
            elif type(value) is not str or not _DIGEST.fullmatch(value):
                raise InvalidCommand("Invalid handoff artifact identity")
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/handoff/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_exposure(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Record privately verified inherited exposure; never supply a bound.

        The digest selects enrolled service inputs. This call cannot release
        funds, settle original work, activate an authority or dispatch work.
        A lost reply requires the original receipt lookup without resending.
        """
        command = _normalize_envelope(envelope, {
            "authority.exposure_record": {"mapping_sha256"},
        })
        value = command["payload"]["mapping_sha256"]
        if type(value) is not str or not _DIGEST.fullmatch(value):
            raise InvalidCommand("Invalid exposure mapping identity")
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/exposure/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_investigator(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Open, extend or bind an investigator through the authority.

        The authority checks the retained context and command-specific evidence.
        These operations do not send provider requests.
        """
        fields = {
            "investigator.open": {"investigator_id", "context_id", "allowance"},
            "investigator.bind_request": {"investigator_id", "execution_id", "attempt_id"},
            "investigator.extend_allowance": {"investigator_id", "enrollment_sha256", "allowance"},
        }
        if (type(envelope) is dict and envelope.get("type") == "investigator.bind_request"
                and type(envelope.get("payload")) is dict and "prepared_turn_id" in envelope["payload"]):
            fields["investigator.bind_request"].add("prepared_turn_id")
        command = _normalize_envelope(envelope, fields)
        for field, value in command["payload"].items():
            if field == "allowance":
                _integer(value, maximum=24)
                if value < 1:
                    raise InvalidCommand("Investigator allowance must be between one and 24")
            elif field == "enrollment_sha256":
                if type(value) is not str or not _DIGEST.fullmatch(value):
                    raise InvalidCommand("Invalid investigator enrollment digest")
            else:
                _identifier(value)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/investigator/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_experiment(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Admit/revoke exact permits or submit an already owned model call.

        This does not start a provider/worker. The daemon derives recipient and
        execution identities; neither caller result bytes nor new budget authority
        can cross this command boundary. An uncertain reply is never resent.
        """
        command = _normalize_envelope(envelope, {
            "experiment.permit_admit": {"permit_id", "scope_id", "specification_sha256",
                "hypothesis_grant_id", "intervention_grant_id", "evidence_grant_ids", "output_slots"},
            "experiment.permit_revoke": {"permit_id"},
            "investigator.experiment_submit": {"batch_id", "call_index"},
        })
        for name, value in command["payload"].items():
            if name == "call_index":
                _integer(value, maximum=127)
            elif name in ("specification_sha256", "local_tiny_policy_sha256"):
                if type(value) is not str or not _DIGEST.fullmatch(value):
                    raise InvalidCommand(f"Invalid experiment digest for {name}")
            elif name in {"evidence_grant_ids", "output_slots"}:
                maximum = 32 if name == "evidence_grant_ids" else 16
                if type(value) is not list or len(value) > maximum or (name == "output_slots" and not value):
                    raise InvalidCommand("Experiment source/output bounds are invalid")
                for item in value:
                    _identifier(item)
                if len(value) != len(set(value)):
                    raise InvalidCommand("Experiment source/output identities must be unique")
            else:
                _identifier(value)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/experiments/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_investigator_tool(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Resolve an owned read or prepare a private turn, without dispatch.

        Source calls and full results come from retained custody, never caller
        assertions. A lost reply names the original receipt and is not resent.
        """
        command = _normalize_envelope(envelope, {
            "investigator.tools_open": {"investigator_id", "source_collection_id"},
            "investigator.tool_resolve": {"batch_id", "call_index"},
            "investigator.prepare_next": {"investigator_id", "batch_id", "prepared_turn_id"},
            "investigator.prepare_next_policy": {"investigator_id", "batch_id", "prepared_turn_id", "tool_policy"},
            "investigator.prepare_prediction_permit_offer": {"investigator_id", "batch_id", "prepared_turn_id", "tool_policy"},
            "investigator.prepare_next_matched_reports": {"investigator_id", "batch_id", "prepared_turn_id",
                                                         "parent_report_grant_id", "child_report_grant_id"},
            "investigator.recover_output_limit": {
                "investigator_id", "source_collection_id", "prepared_turn_id",
                "enrollment_sha256", "max_output_tokens",
            },
        })
        for name, value in command["payload"].items():
            if name == "call_index":
                _integer(value, maximum=127)
            elif name == "max_output_tokens":
                _integer(value, maximum=65536)
                if value < 1:
                    raise InvalidCommand("Recovery output token limit must be positive")
            elif name == "enrollment_sha256":
                if type(value) is not str or not _DIGEST.fullmatch(value):
                    raise InvalidCommand("Invalid investigator enrollment digest")
            elif name == "tool_policy":
                if type(value) is not dict:
                    raise InvalidCommand("Future tool policy must be an object")
                canonical_bytes(value)
            else:
                _identifier(value)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/investigator/tools", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_scientific_record(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Record admitted science or a review decision, without dispatch.

        The authority derives the complete affected graph and review obligations;
        callers cannot supply affected IDs or a scientific truth verdict. Lost
        replies retain their original command identity, with no automatic resend.
        """
        command = _normalize_envelope(envelope, {
            "record.publish": {"record_id", "investigation_id", "document_sha256", "grant_ids"},
            "record.reassess": {"assessment_id", "investigation_id", "changed_record_ids", "reason_sha256", "grant_ids"},
            "record.review": {"review_id", "decision_sha256", "grant_ids"},
        })
        for name, value in command["payload"].items():
            if name.endswith("_sha256"):
                if type(value) is not str or not _DIGEST.fullmatch(value):
                    raise InvalidCommand("Scientific artifact identity is invalid")
            elif name in {"grant_ids", "changed_record_ids"}:
                if type(value) is not list or len(value) > 256:
                    raise InvalidCommand("Scientific reference list is invalid")
                for item in value:
                    _identifier(item)
                if len(set(value)) != len(value):
                    raise InvalidCommand("Scientific reference identities must be unique")
            else:
                _identifier(value)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/records/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def accept_tiny_model(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Adopt a structurally checked collected checkpoint, never a claimed gain.

        Only identifiers cross this boundary. The daemon derives the metadata
        from retained numerical verification and rechecks current permissions.
        This makes no grant, provider delivery or numerical execution.
        """
        command = _normalize_envelope(envelope, {
            "model.accept_tiny": {"model_id", "collection_id", "checkpoint_slot"}})
        for field in ("model_id", "collection_id", "checkpoint_slot"):
            _identifier(command["payload"][field])
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/models/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def accept_tiny_evaluation(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Accept a retained development result, not a scientific conclusion.

        The service derives the model/data/checker and exact metrics from owned
        artifacts. A missing reply retains this command identity; it never
        causes evaluation, resend, disclosure or automatic acceptance elsewhere.
        """
        command = _normalize_envelope(envelope, {
            "evaluation.accept_tiny": {"evaluation_id", "collection_id"}})
        for field in ("evaluation_id", "collection_id"):
            _identifier(command["payload"][field])
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/evaluations/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def execute_billing(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Reconcile a retained provider charge without sending a model request.

        Amounts and billing evidence are derived privately by the service.
        Accepting a charge and settling a terminal execution are separate
        commands. A lost reply keeps the original command identity for receipt
        inspection; this method never retries or treats the missing reply as
        an absent charge.
        """
        command = _normalize_envelope(envelope, {
            "provider.billing_accept": {"billing_id", "collection_id"},
            "execution.settle_provider": {"execution_id", "billing_id"},
        })
        for value in command["payload"].values():
            _identifier(value)
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/billing/commands", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def start_local_tiny(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Request one configured tiny start; the receipt is not its result.

        The daemon owns execution/collection independently of this HTTP call.
        A lost reply requires receipt inspection, never an automatic resend.
        """
        return self._start_local(envelope, "/v2/local-tiny/run")

    def start_catechism_learning(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Consume a start for the enrolled local adapter writer. Read its collection for the outcome."""
        return self._start_local(envelope, "/v2/catechism/local-learn/run")

    def catechism_learning_configuration(self) -> str:
        record = self._read("/v2/catechism/local-learn/configuration", dict)
        if (set(record) != {"schema", "config_sha256"} or record["schema"] != "catechism-rust-learn-enrollment/1"
                or type(record["config_sha256"]) is not str or not _DIGEST.fullmatch(record["config_sha256"])):
            raise ProtocolError("Invalid local learning enrollment")
        return record["config_sha256"]

    def catechism_learning_worker(self) -> dict[str, Any]:
        """Read the enrolled worker's scope and input identities through the owner API."""
        record = self._read("/v2/catechism/local-learn/worker", dict)
        ids = ("generation", "session_id", "investigation_id", "execution_id", "attempt_id", "worker_id")
        hashes = ("config_sha256", "specification_sha256", "instrument_sha256", "request_sha256")
        if (set(record) != {"schema", *ids, *hashes} or record["schema"] != "catechism-local-worker-binding/1"
                or not all(type(record[k]) is str and _ID.fullmatch(record[k]) for k in ids)
                or not all(type(record[k]) is str and _DIGEST.fullmatch(record[k]) for k in hashes)):
            raise ProtocolError("Invalid Catechism worker binding")
        return record

    def _start_local(self, envelope: dict[str, Any], route: str) -> dict[str, Any]:
        command = _normalize_envelope(envelope, {"attempt.consume_start": {"attempt_id", "worker_id"}})
        _identifier(command["payload"]["attempt_id"])
        _identifier(command["payload"]["worker_id"])
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", route, command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def reconcile_local_tiny(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Collect a qualified existing result; this can never start training.

        The original consume command binds recovery. A lost response names the
        deterministic collection receipt to inspect, never a resend of start.
        """
        return self._reconcile_local(envelope, "/v2/local-tiny/reconcile")

    def reconcile_catechism_learning(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Collect a retained, verified result under the original attempt without invoking the writer."""
        return self._reconcile_local(envelope, "/v2/catechism/local-learn/reconcile")

    def _reconcile_local(self, envelope: dict[str, Any], route: str) -> dict[str, Any]:
        command = _normalize_envelope(envelope, {"attempt.consume_start": {"attempt_id", "worker_id"}})
        attempt = _identifier(command["payload"]["attempt_id"])
        _identifier(command["payload"]["worker_id"])
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        key = "attempt:" + attempt
        version = _integer(command["preconditions"].get(key), maximum=MAX_I64 - 1) + 1
        identity = "tinycollect-" + hashlib.sha256(
            ("local-tiny-collection-v1\0" + command["command_id"] + "\0" + digest).encode()).hexdigest()
        collection = {"schema_version":2,"command_id":identity,"expected_head":None,
            "preconditions":{key:version,"local_collection:"+identity:0},
            "type":"attempt.collect_local","payload":{"attempt_id":attempt,"collection_id":identity}}
        collection_hash = hashlib.sha256(canonical_bytes(collection)).hexdigest()
        try:
            result = self._request("POST", route, command=command)
        except UncertainOutcome as error:
            raise self._uncertain(collection, collection_hash, error.reason) from None
        if (not _is_receipt(result) or result["command_id"] != identity
                or result["request_hash"] != collection_hash):
            raise self._uncertain(collection, collection_hash, "collection_receipt_identity_mismatch")
        return result

    def reserve_provider_storage(self, command_id: str, execution_ids: list[str]) -> dict[str, Any]:
        """Reserve finite result custody; this never starts inference or releases funds.

        The server derives the exact command from retained execution and root
        identities. Return both that command and its verified receipt. A missing
        acknowledgement retains the selection identity, not an invented command
        hash; recover by receipt inspection without resending the allocation.
        """
        _identifier(command_id)
        if type(execution_ids) is not list or not 1 <= len(execution_ids) <= 16:
            raise InvalidCommand("Storage selection requires one to sixteen executions")
        selected = sorted(_identifier(value) for value in execution_ids)
        if len(set(selected)) != len(selected):
            raise InvalidCommand("Duplicate storage execution")
        request = {"command_id": command_id, "execution_ids": selected}
        selection_sha256 = hashlib.sha256(canonical_bytes(request)).hexdigest()

        def uncertain(reason):
            return UncertainProviderStorageOutcome(command_id, selected, selection_sha256, reason)

        try:
            result = self._request("POST", "/v2/provider/storage", command=request)
        except UncertainOutcome as error:
            raise uncertain(error.reason) from None
        try:
            if (type(result) is not dict or set(result) != {
                    "schema_version", "selection_sha256", "command", "receipt"}
                    or type(result["schema_version"]) is not int or result["schema_version"] != 1
                    or result["selection_sha256"] != selection_sha256):
                raise InvalidCommand("Storage response selection differs")
            command = _normalize_envelope(result["command"], {"provider_storage.reserve": {"plan_sha256"}})
            plan = command["payload"]["plan_sha256"]
            if type(plan) is not str or not _DIGEST.fullmatch(plan):
                raise InvalidCommand("Storage plan identity differs")
            receipt = result["receipt"]
            if (command["command_id"] != command_id or not _is_receipt(receipt)
                    or receipt["command_id"] != command_id
                    or receipt["request_hash"] != hashlib.sha256(canonical_bytes(command)).hexdigest()):
                raise InvalidCommand("Storage command receipt differs")
            outcome = receipt["outcome"]
            if (type(outcome) is not dict or outcome.get("plan_sha256") != plan
                    or outcome.get("allocated_execution_ids") != selected
                    or type(outcome.get("allocated_executions")) is not int
                    or outcome["allocated_executions"] != len(selected)
                    or outcome.get("storage_only") is not True
                    or outcome.get("dispatch_authorized") is not False
                    or outcome.get("funds_changed") is not False
                    or outcome.get("physical_capacity_qualified") is not False):
                raise InvalidCommand("Storage outcome attribution differs")
        except (InvalidCommand, KeyError, TypeError, ValueError):
            raise uncertain("storage_response_identity_mismatch") from None
        return result

    def start_provider(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """One configured bridge start; a retained receipt cannot send again."""
        command = _normalize_envelope(envelope, {"attempt.consume_start": {"attempt_id", "worker_id"}})
        _identifier(command["payload"]["attempt_id"])
        _identifier(command["payload"]["worker_id"])
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        result = self._request("POST", "/v2/provider/run", command=command)
        if (not _is_receipt(result) or result["command_id"] != command["command_id"]
                or result["request_hash"] != digest):
            raise self._uncertain(command, digest, "receipt_identity_mismatch")
        return result

    def reconcile_provider(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Collection derivation v2: stable ownership CAS, current accounting.

        The original consumption receipt is unchanged. Its execution version
        records consumption history; collection does not freeze later costs.
        """
        command = _normalize_envelope(envelope, {"attempt.consume_start": {"attempt_id", "worker_id"}})
        attempt = _identifier(command["payload"]["attempt_id"])
        _identifier(command["payload"]["worker_id"])
        digest = hashlib.sha256(canonical_bytes(command)).hexdigest()
        original = self.receipt(command["command_id"], expected_request_hash=digest)
        conditions = original["outcome"].get("provider_collection_preconditions")
        if type(conditions) is not dict or len(conditions) != 4:
            raise ProtocolError("Original provider collection bindings unavailable")
        for key, version in conditions.items():
            _entity_key(key)
            _integer(version, minimum=1)
        if "attempt:" + attempt not in conditions:
            raise ProtocolError("Provider collection attempt differs")
        if any(sum(key.startswith(prefix) for key in conditions) != 1 for prefix in
               ("attempt:", "execution:", "investigator_session:", "investigator_request:")):
            raise ProtocolError("Provider collection ownership closure differs")
        stable_conditions = {key: version for key, version in conditions.items()
                             if not key.startswith("execution:")}
        identity = "providercollect-" + hashlib.sha256(
            ("provider-collection-v1\0" + command["command_id"] + "\0" + digest).encode()).hexdigest()
        collection = {"schema_version":2,"command_id":identity,"expected_head":None,
            "preconditions":{**stable_conditions,"provider_collection:"+identity:0},
            "type":"attempt.collect_provider","payload":{"attempt_id":attempt,"collection_id":identity}}
        collection_hash = hashlib.sha256(canonical_bytes(collection)).hexdigest()
        try:
            result = self._request("POST", "/v2/provider/reconcile", command=command)
        except UncertainOutcome as error:
            raise self._uncertain(collection, collection_hash, error.reason) from None
        if (not _is_receipt(result) or result["command_id"] != identity
                or result["request_hash"] != collection_hash):
            raise self._uncertain(collection, collection_hash, "collection_receipt_identity_mismatch")
        return result

    def session_focus(self, session_id: str) -> dict[str, Any]:
        """Read the current focus and the receipt that established it."""
        _identifier(session_id)
        result = self._read(f"/v2/sessions/{session_id}/focus", dict)
        try:
            if (set(result) != {"schema", "session_id", "investigation_id", "version", "origin"}
                    or result["schema"] != "session-focus/1" or result["session_id"] != session_id):
                raise ProtocolError("Invalid session focus")
            version = _integer(result["version"])
            if result["investigation_id"] is not None:
                _identifier(result["investigation_id"])
            origin = result["origin"]
            if version == 0:
                if origin is not None or result["investigation_id"] is not None:
                    raise ProtocolError("Untouched focus has an origin or target")
            else:
                _origin(origin, minimum=version)
        except InvalidCommand:
            raise ProtocolError("Invalid session focus") from None
        return result

    def message_topic(self, session_id: str, message_id: str, *, command_id: str | None = None) -> dict[str, Any]:
        """Read one version of the account-authored topic and its original source. No model authorship is implied."""
        path = f"/v2/sessions/{_identifier(session_id)}/messages/{_identifier(message_id)}/topic"
        if command_id is not None:
            path += "?" + urlencode({"command_id": _identifier(command_id)})
        result = self._read(path, dict)
        try:
            if (set(result) != {"schema", "generation", "session_id", "message_id", "source", "director_availability",
                                "author", "status", "version", "label", "origin", "previous_command_id"}
                    or result["schema"] != "message-topic/1" or result["session_id"] != session_id
                    or result["message_id"] != message_id or result["director_availability"] != "unavailable"):
                raise ProtocolError("Invalid message topic")
            _identifier(result["generation"])
            source = result["source"]
            if (type(source) is not dict or set(source) != {"entity_version", "insertion_session_version",
                                                          "text_sha256", "text_bytes", "origin"}
                    or _integer(source["entity_version"]) != 1 or type(source["text_sha256"]) is not str
                    or not _DIGEST.fullmatch(source["text_sha256"])):
                raise ProtocolError("Invalid topic source")
            _integer(source["text_bytes"], minimum=1, maximum=65536)
            _origin(source["origin"], minimum=_integer(source["insertion_session_version"], minimum=2))
            version = _integer(result["version"])
            if version == 0:
                if (result["status"] != "not_supplied" or command_id is not None
                        or any(result[k] is not None for k in ("label", "author", "origin", "previous_command_id"))):
                    raise ProtocolError("Invalid empty message topic")
            else:
                if result["author"] != "owner" or result["status"] not in ("active", "dismissed"):
                    raise ProtocolError("Invalid message topic provenance")
                if result["status"] == "active":
                    _topic_label(result["label"])
                elif result["label"] is not None or version == 1:
                    raise ProtocolError("Invalid dismissed topic")
                _origin(result["origin"], minimum=source["origin"]["sequence"] + version)
                current_id = result["origin"]["command_id"]
                if command_id is not None and current_id != command_id:
                    raise ProtocolError("Different topic command")
                previous = result["previous_command_id"]
                if version == 1 and previous is not None or version > 1 and _identifier(previous) == current_id:
                    raise ProtocolError("Invalid previous topic version")
        except (KeyError, InvalidCommand):
            raise ProtocolError("Invalid message topic") from None
        return result

    def session_investigations(self, session_id: str, *, limit: int = 20,
                               after: str | None = None,
                               expected_head: str | None = None) -> dict[str, Any]:
        """List a session's investigations. Pass the previous page's head and cursor to continue."""
        _identifier(session_id)
        query = {"limit": str(_integer(limit, minimum=1, maximum=20))}
        if after is not None:
            query["after"] = _identifier(after)
            if expected_head is None:
                raise InvalidCommand("Continuing a session index requires the previous head")
        if expected_head is not None:
            if type(expected_head) is not str or not _DIGEST.fullmatch(expected_head):
                raise InvalidCommand("Invalid expected head")
            query["expected_head"] = expected_head

        page = self._read(f"/v2/sessions/{session_id}/investigations?" + urlencode(query), dict)
        if (set(page) != {"schema", "read_only", "generation", "head", "session_id", "items", "next_cursor"}
                or page["schema"] != "session-investigations/1" or page["read_only"] is not True
                or page["session_id"] != session_id or type(page["head"]) is not str
                or not _DIGEST.fullmatch(page["head"])
                or (expected_head is not None and page["head"] != expected_head)
                or type(page["items"]) is not list or len(page["items"]) > limit):
            raise ProtocolError("Invalid session investigation page")
        previous = after
        try:
            _identifier(page["generation"])
            for item in page["items"]:
                if (type(item) is not dict or set(item) != {"investigation_id", "question", "mode", "version"}
                        or item["mode"] not in ("exploration", "planning", "execution")):
                    raise ProtocolError("Invalid session investigation")
                investigation = _identifier(item["investigation_id"])
                _text(item["question"])
                _integer(item["version"], minimum=1)
                if previous is not None and investigation <= previous:
                    raise ProtocolError("Session investigations are out of order")
                previous = investigation
        except InvalidCommand:
            raise ProtocolError("Invalid session investigation data") from None
        if page["next_cursor"] is not None and (len(page["items"]) != limit or page["next_cursor"] != previous):
            raise ProtocolError("Invalid session investigation cursor")
        return page

    def episode_contexts(self, session_id: str, investigation_id: str, *, generation: str,
                         limit: int = 32, before_sequence: int | None = None,
                         expected_head: str | None = None) -> dict[str, Any]:
        """Read one newest-first page. Continued pages pin the same ledger head."""
        maximum = (1 << 53) - 1
        path = f"/v2/sessions/{_identifier(session_id)}/investigations/{_identifier(investigation_id)}/contexts?"
        query = {"generation": _identifier(generation), "limit": str(_integer(limit, minimum=1, maximum=32))}
        if before_sequence is not None:
            query["before_sequence"] = str(_integer(before_sequence, minimum=1, maximum=maximum))
            if expected_head is None:
                raise InvalidCommand("Context continuation requires the previous head")
        if expected_head is not None:
            if type(expected_head) is not str or not _DIGEST.fullmatch(expected_head):
                raise InvalidCommand("Invalid expected head")
            query["expected_head"] = expected_head
        page = self._read(path + urlencode(query), dict)
        if (set(page) != {"schema", "read_only", "generation", "session_id", "investigation_id", "head",
                          "items", "next_before_sequence"} or page["schema"] != "episode-contexts/1"
                or page["read_only"] is not True or page["generation"] != generation or page["session_id"] != session_id
                or page["investigation_id"] != investigation_id or type(page["head"]) is not str
                or not _DIGEST.fullmatch(page["head"]) or (expected_head is not None and page["head"] != expected_head)
                or type(page["items"]) is not list or len(page["items"]) > limit):
            raise ProtocolError("Invalid episode context page")
        previous = before_sequence
        try:
            for item in page["items"]:
                if type(item) is not dict or type(item.get("accessible")) is not bool:
                    raise ProtocolError("Invalid context entry")
                fields = {"accessible", "sequence"}
                if item["accessible"]:
                    fields.update(("context_id", "request_bytes", "manifest_bytes", "route"))
                if set(item) != fields:
                    raise ProtocolError("Invalid context metadata fields")
                sequence = _integer(item["sequence"], minimum=1, maximum=maximum)
                if previous is not None and sequence >= previous:
                    raise ProtocolError("Context sequence is out of order")
                previous = sequence
                if item["accessible"]:
                    _identifier(item["context_id"])
                    if item["route"] not in ("anthropic_direct", "openrouter_inferencenet"):
                        raise ProtocolError("Invalid retained context route")
                    _integer(item["request_bytes"], minimum=1, maximum=ARTIFACT_LIMIT)
                    _integer(item["manifest_bytes"], minimum=1, maximum=ARTIFACT_LIMIT)
        except InvalidCommand:
            raise ProtocolError("Invalid context metadata") from None
        cursor = page["next_before_sequence"]
        if cursor is not None and (type(cursor) is not int or len(page["items"]) != limit or cursor != previous):
            raise ProtocolError("Invalid context page cursor")
        return page

    def episode_return(self, session_id: str, investigation_id: str) -> dict[str, Any]:
        """Read the scoped question, current versions and explicit continuation in one request."""
        path = ("/v2/sessions/" + _identifier(session_id) + "/investigations/"
                + _identifier(investigation_id) + "/return")
        result = self._read(path, dict)
        if "progress" in result:
            progress = _episode_progress(result["progress"], session_id, investigation_id)
            if progress["head"] != result.get("head") or progress["generation"] != result.get("generation"):
                raise ProtocolError("Episode progress belongs to another snapshot")
        episode = result.get("episode")
        if (result.get("schema") != "episode-return/1" or result.get("read_only") is not True
                or not isinstance(result.get("head"), str) or not _DIGEST.fullmatch(result["head"])
                or not isinstance(episode, dict) or episode.get("session_id") != session_id
                or not _is_entity(episode.get("investigation"))
                or episode["investigation"]["key"] != "investigation:" + investigation_id
                or episode["investigation"]["data"].get("session_id") != session_id):
            raise ProtocolError("Invalid episode return view")
        action = episode.get("authored_next_action")
        if (type(action) is not dict or type(episode.get("session_version")) is not int
                or episode["session_version"] < 1 or type(episode.get("action_version")) is not int
                or episode["action_version"] < 0 or "source_record" not in result):
            raise ProtocolError("Invalid episode continuation")
        if action.get("status") in ("not_recorded", "source_unavailable"):
            if set(action) != {"status"} or result["source_record"] is not None:
                raise ProtocolError("Unavailable episode continuation has content")
            return result
        record = action.get("record")
        if (action.get("status") not in ("pending", "completed", "requires_reauthoring")
                or type(record) is not dict or record.get("session_id") != session_id
                or record.get("investigation_id") != investigation_id
                or record.get("kind") != "record_followup_question"
                or type(record.get("instruction")) is not str or not record["instruction"]
                or "source_record_id" not in record):
            raise ProtocolError("Invalid authored episode action")
        source = result["source_record"]
        citation = record["source_record_id"]
        if citation is None:
            if source is not None:
                raise ProtocolError("Unexpected source for episode action")
        elif (type(citation) is not str or type(source) is not dict
              or not _is_entity(source.get("record"))
              or source["record"]["key"] != "scientific_record:" + citation
              or source["record"]["data"].get("investigation_id") != investigation_id
              or not _is_entity(source.get("review_state"))
              or source["review_state"]["key"] != "scientific_review_state:" + citation
              or type(source.get("document_json")) is not str):
            raise ProtocolError("Episode source identity mismatch")
        return result

    def episode_progress(self, session_id: str, investigation_id: str, *, cursor: dict[str, str] | None = None) -> dict[str, Any]:
        """Read a scoped current-state page; a changed head invalidates its cursor."""
        path = ("/v2/sessions/" + _identifier(session_id) + "/investigations/"
                + _identifier(investigation_id) + "/progress")
        if cursor is not None:
            if (type(cursor) is not dict or set(cursor) != {"generation", "head", "after_execution_id"}
                    or type(cursor["head"]) is not str or not _DIGEST.fullmatch(cursor["head"])):
                raise InvalidCommand("Invalid episode progress cursor")
            _identifier(cursor["generation"])
            _identifier(cursor["after_execution_id"])
            path += "?" + urlencode({"generation": cursor["generation"], "expected_head": cursor["head"],
                                     "after_execution_id": cursor["after_execution_id"]})
        result = _episode_progress(self._read(path, dict), session_id, investigation_id)
        if cursor is not None and (result["generation"] != cursor["generation"] or result["head"] != cursor["head"]
                                   or result["executions"]["after"] != cursor["after_execution_id"]):
            raise ProtocolError("Episode progress cursor binding differs")
        if cursor is None and result["executions"]["after"] is not None:
            raise ProtocolError("Episode progress unexpectedly omitted its first page")
        return result

    def episode_execution_progress(self, session_id: str, investigation_id: str, execution_id: str) -> dict[str, Any]:
        """Read one known execution in its episode, using the same projection as the activity list."""
        path = ("/v2/sessions/" + _identifier(session_id) + "/investigations/" + _identifier(investigation_id)
                + "/progress/executions/" + _identifier(execution_id))
        result = self._read(path, dict)
        _require_progress(result.get("schema") == "episode-execution-progress/1" and result.get("read_only") is True
                          and result.get("session_id") == session_id and result.get("investigation_id") == investigation_id
                          and _progress_id(result.get("generation")) and type(result.get("head")) is str
                          and _DIGEST.fullmatch(result["head"]))
        row = result.get("execution")
        _check_episode_execution(row, investigation_id)
        _require_progress(row["execution_id"] == execution_id)
        _check_progress_limitations(result)
        return result

    def episode_followup(self, session_id: str, investigation_id: str, followup_id: str) -> dict[str, Any]:
        path = ("/v2/sessions/" + _identifier(session_id) + "/investigations/" + _identifier(investigation_id)
                + "/followups/" + _identifier(followup_id))
        note = self._read(path, dict)
        if (not _is_entity(note) or note["key"] != "episode_followup:" + followup_id
                or note["data"].get("session_id") != session_id or note["data"].get("investigation_id") != investigation_id):
            raise ProtocolError("Invalid episode follow-up")
        return note

    def episode_command(self, session_id: str, investigation_id: str, command_id: str, *,
                        expected_generation: str,
                        expected_request_hash: str | None = None) -> dict[str, Any]:
        """Inspect one committed episode action without relying on a browser journal.

        This does not send a command. An absent or inaccessible event leaves any
        uncertain submission unresolved; it is never permission to resend.
        Only the two owner-authored episode action types can be returned.
        """
        for value in (session_id, investigation_id, command_id, expected_generation):
            _identifier(value)
        if expected_request_hash is not None and (
                type(expected_request_hash) is not str or not _DIGEST.fullmatch(expected_request_hash)):
            raise InvalidCommand("Invalid expected request hash")
        path = ("/v2/sessions/" + session_id + "/investigations/" + investigation_id
                + "/commands/" + command_id)
        result = self._read(path, dict)
        try:
            if (set(result) != {"schema", "generation", "head", "session_id", "investigation_id",
                               "read_only", "command", "receipt"}
                    or result["schema"] != "episode-command/1"
                    or result["generation"] != expected_generation
                    or result["session_id"] != session_id
                    or result["investigation_id"] != investigation_id
                    or result["read_only"] is not True
                    or type(result["head"]) is not str or not _DIGEST.fullmatch(result["head"])):
                raise InvalidCommand("Recovered episode scope differs")
            original = result["command"]
            if (type(original) is not dict or set(original) != _ENVELOPE_FIELDS
                    or original.get("command_id") != command_id
                    or original.get("type") not in ("episode.author_next_action", "episode.record_followup_question")):
                raise InvalidCommand("Recovered episode command differs")
            # The Rust event retains its actual payload, including omission of
            # optional source_record_id. Validate through a temporary copy, but
            # hash and return the original without inserting fields into it.
            checked = _copy_supported(original)
            if checked["type"] == "episode.author_next_action":
                checked["payload"].setdefault("source_record_id", None)
            normalized = normalize_envelope(checked)
            if (normalized["payload"]["session_id"] != session_id
                    or normalized["payload"]["investigation_id"] != investigation_id):
                raise InvalidCommand("Recovered command attribution differs")
            digest = hashlib.sha256(canonical_bytes(original)).hexdigest()
            receipt = result["receipt"]
            if (not _is_receipt(receipt) or receipt["command_id"] != command_id
                    or receipt["request_hash"] != digest):
                raise InvalidCommand("Recovered command receipt differs")
        except (InvalidCommand, KeyError, TypeError, AttributeError):
            raise ProtocolError("Invalid committed episode command view") from None
        if expected_request_hash is not None and digest != expected_request_hash:
            raise Conflict("Committed episode command belongs to a different request")
        return result

    def entity(self, key: str) -> dict[str, Any]:
        # These projected rows have digest-derived read identities. They do not
        # add a command type or a new write precondition to the generic client.
        if not (isinstance(key, str) and _CALIBRATION_READ_KEY.fullmatch(key)):
            _entity_key(key)
        result = self._read("/v2/entities/" + quote(key, safe=""), dict)
        if not _is_entity(result) or result["key"] != key:
            raise ProtocolError("Entity identity mismatch")
        return result

    def receipt(self, command_id: str, *, expected_request_hash: str | None = None) -> dict[str, Any]:
        _identifier(command_id)
        if expected_request_hash is not None and (
            type(expected_request_hash) is not str or not _DIGEST.fullmatch(expected_request_hash)
        ):
            raise InvalidCommand("Invalid expected request hash")
        result = self._read("/v2/receipts/" + quote(command_id, safe=""), dict)
        if not _is_receipt(result) or result["command_id"] != command_id:
            raise ProtocolError("Receipt identity mismatch")
        if expected_request_hash is not None and result.get("request_hash") != expected_request_hash:
            raise Conflict("Receipt belongs to a different request")
        return result

    def ready(self, *, limit: int = 100) -> list[dict[str, Any]]:
        _integer(limit, minimum=1, maximum=100)
        result = self._read("/v2/ready?" + urlencode({"limit": limit}), list)
        if len(result) > limit or any(not _is_entity(item) or item["kind"] != "queue" for item in result):
            raise ProtocolError("Invalid ready-work page")
        return result

    def message_history(self, session_id: str, view: str, *, investigation_id: str | None = None,
                        after: int = 0, snapshot: str | None = None, limit: int = 100,
                        latest: bool = False, before: int | None = None) -> dict[str, Any]:
        """Read routed messages in chronological order, starting at either end of the retained history."""
        _identifier(session_id)
        _integer(after)
        _integer(limit, minimum=1, maximum=100)
        if type(latest) is not bool:
            raise InvalidCommand("Invalid latest message selection")
        if before is not None:
            _integer(before, minimum=1, maximum=MAX_SAFE_JSON_INTEGER)
        recent = latest or before is not None
        if recent and after:
            raise InvalidCommand("Choose one message history direction")
        query = {"view": view, "limit": limit}
        if before is not None:
            query["before"] = before
        elif not recent:
            query["after"] = after
        if view == "investigation":
            query["investigation_id"] = _identifier(investigation_id)
        elif view not in ("general", "legacy") or investigation_id is not None:
            raise InvalidCommand("Invalid message history selection")
        if snapshot is not None:
            if type(snapshot) is not str or not _DIGEST.fullmatch(snapshot):
                raise InvalidCommand("Invalid message history snapshot")
            query["snapshot"] = snapshot
        elif after or before is not None:
            raise InvalidCommand("Continuing message history requires its snapshot")

        # A 64 KiB message can expand to six bytes per source byte in JSON.
        # Record metadata uses bounded ASCII IDs and integer versions.
        wire_limit = 2048 + limit * (6 * 65536 + 1024)
        resource = "recent-message-history" if recent else "message-history"
        cursor_field = "previous_cursor" if recent else "next_cursor"
        page = self._request("GET", f"/v2/sessions/{session_id}/{resource}?" + urlencode(query),
                             response_limit=wire_limit)
        if type(page) is not dict:
            raise ProtocolError("Invalid message history response")
        try:
            if (set(page) != {"schema", "generation", "session_id", "view", "investigation_id",
                              "snapshot", "items", cursor_field, "has_more"}
                    or page["schema"] != f"session-{resource}/1" or page["session_id"] != session_id
                    or page["view"] != view or page["investigation_id"] != investigation_id
                    or type(page["snapshot"]) is not str or not _DIGEST.fullmatch(page["snapshot"])
                    or (snapshot is not None and page["snapshot"] != snapshot)
                    or type(page["items"]) is not list or len(page["items"]) > limit
                    or type(page["has_more"]) is not bool or (page["has_more"] and len(page["items"]) != limit)):
                raise ProtocolError("Invalid message history page")
            _identifier(page["generation"])
            cursor = _integer(page[cursor_field], maximum=MAX_SAFE_JSON_INTEGER if recent else MAX_I64)
            if not page["items"]:
                valid_cursor = cursor == (before or after)
            elif recent:
                valid_cursor = cursor > 0 and (before is None or cursor < before)
            else:
                valid_cursor = cursor > after
            if not valid_cursor:
                raise ProtocolError("Invalid message history continuation")
            previous_version = 1
            for item in page["items"]:
                if not _is_entity(item) or item["kind"] != "message" or item["version"] != 1:
                    raise ProtocolError("Invalid message in history")
                data = item["data"]
                fields = {"session_id", "message_id", "content", "insertion_session_version"}
                if view != "legacy":
                    fields.update(("routing_focus_version", "routing_investigation_id"))
                if (set(data) != fields or data["session_id"] != session_id
                        or item["key"] != "message:" + _identifier(data["message_id"])):
                    raise ProtocolError("Message history source differs")
                previous_version = _integer(data["insertion_session_version"], minimum=previous_version + 1)
                _text(data["content"])
                if view != "legacy":
                    _integer(data["routing_focus_version"], minimum=int(view == "investigation"))
                    if data["routing_investigation_id"] != investigation_id:
                        raise ProtocolError("Message history routing differs")
        except (InvalidCommand, KeyError):
            raise ProtocolError("Invalid message history page") from None
        return page

    def messages(self, session_id: str, *, after: int = 0, limit: int = 100) -> dict[str, Any]:
        _identifier(session_id)
        _integer(after)
        _integer(limit, minimum=1, maximum=100)
        result = self._read(
            "/v2/sessions/" + quote(session_id, safe="") + "/messages?"
            + urlencode({"after": after, "limit": limit}), dict,
        )
        if (set(result) != {"items", "next_cursor", "has_more"}
                or type(result["items"]) is not list
                or type(result["next_cursor"]) is not int or result["next_cursor"] < after
                or type(result["has_more"]) is not bool):
            raise ProtocolError("Invalid message page")
        if len(result["items"]) > limit or any(
            not _is_entity(item) or item["kind"] != "message"
            or item["data"].get("session_id") != session_id for item in result["items"]
        ):
            raise ProtocolError("Message page belongs to another session")
        return result
