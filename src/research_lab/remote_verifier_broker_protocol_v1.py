"""Inert private wire contract for two fixed, future broker operations.

No socket, runner invocation, SQL, file access, numerical import, authentication
or journal is supplied. A trusted root launcher must enroll immutable profiles;
construction validates their shape, NOT root ownership or current installation.
Only their digests travel in requests: caller metadata cannot select executable
paths, commands, images or a different profile. Snapshot paths are data only.

All wire bytes and decoded reports are PRIVATE, including development payloads.
Confirmation evaluation is excluded. Structural IDs must match the original
remote binding; evaluation snapshots have no execution IDs, so their IDs are
correlation only. A future catalog must join current accepted-effect authority.
Report validation establishes consistency, not genuine execution or adoption.

The future broker must authenticate the caller, durably consume an invocation
before running either original fixed runner, and preserve uncertain consumption.
Parsing this stateless protocol twice does not authorize two executions. Future
proxy runners/catalogv2 need a reviewed additive interface; do not monkeypatch
the existing exact-type runners/catalogs or accept caller-supplied reports there.
After authentication and durable consumption, a future root dispatcher can pass
DecodedRequest.snapshot to the enrolled RemoteVerifierRunner.verify_checkpoint
or RemoteEvaluationRunner.verify, then encode that actual runner report. A
future coordinator proxy can decode_response before catalogv2 rechecks its
current accepted-effect anchor and commits through the single Runtime authority.
Neither dispatcher, proxy, journal nor catalogv2 is implemented by this codec.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from functools import wraps
import hashlib
import json
import re

from .contracts import ContractError, canonical_json, digest
from . import remote_verifier_runner as structural
from . import remote_evaluation_runner as evaluation
from .remote_tiny_verification import _snapshot as structural_snapshot
from .remote_evaluation_verification import _snapshot as evaluation_snapshot, BLOB_FIELDS
from .remote_worker_contracts import _plain, validate_receipt, validate_request, verify_inputs

REFUSAL = "Private verifier broker protocol refused; no execution or retry authorized"
STRUCTURAL = "structural_checkpoint"
EVALUATION = "development_evaluation"
MAX_BLOB_BYTES = 32 * 1024**2
MAX_JSON_BYTES = 1024**2
MAX_TOTAL_BYTES = 260 * 1024**2
MAX_REQUEST_BYTES = 4 * ((MAX_TOTAL_BYTES + 2) // 3) + 4 * MAX_JSON_BYTES
MAX_RESPONSE_BYTES = 2 * MAX_JSON_BYTES
MAX_PROFILES = 16
_BINDING = frozenset({"operation", "profile_sha256", "snapshot_sha256", "execution_id",
                      "attempt_id", "nonce", "checkpoint_name"})
_FALSE = frozenset({"execution_authenticated", "verification_execution_authorized",
    "dispatch_authorized", "retry_authorized", "accepted", "adoption_authorized",
    "scientific_authority_verified", "settlement_authorized", "reservation_released",
    "confirmation_released"})


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _hex(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _fields(value, names):
    _need(type(value) is dict and set(value) == set(names))


def _json(raw, maximum):
    _need(type(raw) is bytes and 0 < len(raw) <= maximum)
    def pairs(items):
        _need(len(items) <= 128)
        result = {}
        for key, value in items:
            _need(key not in result)
            result[key] = value
        return result
    def invalid(_):
        raise ContractError(REFUSAL)
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    _need(canonical_json(value) == raw)
    return value


def _profile(value):
    _need(type(value) is dict)
    if value.get("kind") == "remote-verifier-runner/v1":
        return STRUCTURAL, structural.RemoteVerifierRunner(profile=value).profile()
    _need(value.get("kind") == "remote-evaluation-runner/v1")
    return EVALUATION, evaluation.RemoteEvaluationRunner(profile=value).profile()


def _binding(value):
    _fields(value, _BINDING)
    _need(value["operation"] in {STRUCTURAL, EVALUATION})
    for key in ("profile_sha256", "snapshot_sha256", "nonce"):
        _hex(value[key])
    for name, prefix in (("execution_id", "exec_"), ("attempt_id", "attempt_")):
        _need(type(value[name]) is str and re.fullmatch(prefix + r"[0-9a-f]{32}", value[name]) is not None)
    if value["operation"] == STRUCTURAL:
        structural._checkpoint(value["checkpoint_name"])
    else:
        _need(value["checkpoint_name"] is None)


def _snapshot(value, binding):
    if binding["operation"] == STRUCTURAL:
        copied, identity = structural_snapshot(value)
        request = validate_request(copied["remote_request"], release=copied["release"])
        receipt = validate_receipt(copied["receipt"], request=request, release=copied["release"])
        _need(request["spec"]["operation"] in {"initialize", "train", "fork"}
              and receipt["state"] == "completed"
              and receipt["cost"] == {"state": "unknown", "nano_usd": None})
        _need(all(request["binding"][key] == binding[key] for key in ("execution_id", "attempt_id")))
        verify_inputs(request, release=copied["release"], blobs=copied["input_blobs"])
        _need(binding["checkpoint_name"] in copied["output_blobs"])
    else:
        copied, identity = evaluation_snapshot(value)
        _need(copied["evaluation"]["name"] == "dev"
              and copied["evaluation"]["visibility"] == "development")
    _need(identity == binding["snapshot_sha256"])
    return copied


def _split(snapshot, operation):
    if operation == EVALUATION:
        return ({k: v for k, v in snapshot.items() if k not in BLOB_FIELDS},
                {k: snapshot[k] for k in BLOB_FIELDS})
    fields = {"request_blob", "manifest_blob", "input_blobs", "output_blobs"}
    blobs = {k: snapshot[k] for k in ("request_blob", "manifest_blob")}
    for group in ("input_blobs", "output_blobs"):
        blobs.update({group + "/" + name: blob for name, blob in snapshot[group].items()})
    return {k: v for k, v in snapshot.items() if k not in fields}, blobs


def _limit(name, operation):
    if operation == EVALUATION:
        _need(name in BLOB_FIELDS)
        return MAX_JSON_BYTES if name in BLOB_FIELDS[:3] else MAX_BLOB_BYTES
    _need(name in {"request_blob", "manifest_blob"}
          or type(name) is str and re.fullmatch(r"(input_blobs|output_blobs)/[A-Za-z0-9_]{1,100}", name) is not None)
    return MAX_JSON_BYTES if name in {"request_blob", "manifest_blob"} else MAX_BLOB_BYTES


def _decode_blobs(rows, operation):
    _need(type(rows) is dict and 0 < len(rows) <= 26)
    result, total = {}, 0
    for name, row in rows.items():
        maximum = _limit(name, operation)
        _fields(row, {"sha256", "size_bytes", "base64"})
        _hex(row["sha256"])
        size = row["size_bytes"]
        _need(type(size) is int and 0 < size <= maximum)
        total += size
        _need(total <= MAX_TOTAL_BYTES)
        encoded = row["base64"]
        _need(type(encoded) is str and len(encoded) == 4 * ((size + 2) // 3))
        blob = base64.b64decode(encoded, validate=True)
        _need(len(blob) == size and _sha(blob) == row["sha256"]
              and base64.b64encode(blob).decode("ascii") == encoded)
        result[name] = blob
    return result


@dataclass(frozen=True, slots=True)
class DecodedRequest:
    """Private data for a future fixed dispatcher, never a grant or receipt."""
    request_sha256: str
    binding: dict = field(repr=False)
    snapshot: dict = field(repr=False)
    profile: dict = field(repr=False)


class VerifierBrokerProtocol:
    """Defensively captured enrollment; no mutable registry or effect methods.

    ``enrolled_profiles`` maps digest(profile) to root-selected profile values.
    The future launcher owns root-file custody, exact source/image/runtime
    qualification and this protocol's source pin. No such claim is made here.
    """
    __slots__ = ("_profiles",)

    def __setattr__(self, name, value):
        raise AttributeError("Verifier broker enrollment is immutable")

    def __delattr__(self, name):
        raise AttributeError("Verifier broker enrollment is immutable")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Verifier broker protocol cannot be subclassed")

    @_safe
    def __init__(self, *, enrolled_profiles):
        _need(type(enrolled_profiles) is dict and 0 < len(enrolled_profiles) <= MAX_PROFILES)
        copied = {}
        for identity, raw in enrolled_profiles.items():
            _hex(identity)
            _, profile = _profile(raw)
            _need(digest(profile) == identity)
            copied[identity] = profile
        object.__setattr__(self, "_profiles", canonical_json(copied))

    def _selected(self, binding):
        profiles = json.loads(self._profiles)
        _need(binding["profile_sha256"] in profiles)
        operation, profile = _profile(profiles[binding["profile_sha256"]])
        _need(operation == binding["operation"] and digest(profile) == binding["profile_sha256"])
        return profile

    @_safe
    def encode_request(self, *, operation, profile_sha256, snapshot, snapshot_sha256,
                       execution_id, attempt_id, nonce, checkpoint_name=None):
        binding = dict(operation=operation, profile_sha256=profile_sha256, snapshot_sha256=snapshot_sha256,
            execution_id=execution_id, attempt_id=attempt_id, nonce=nonce, checkpoint_name=checkpoint_name)
        _binding(binding); self._selected(binding)
        metadata, blobs = _split(_snapshot(snapshot, binding), operation)
        _plain(metadata)
        _need(sum(map(len, blobs.values())) <= MAX_TOTAL_BYTES)
        encoded = {}
        for name, blob in blobs.items():
            _need(type(blob) is bytes and 0 < len(blob) <= _limit(name, operation))
            encoded[name] = dict(sha256=_sha(blob), size_bytes=len(blob), base64=base64.b64encode(blob).decode("ascii"))
        raw = canonical_json(dict(schema_version=1, kind="remote-verifier-broker-request/v1",
                                  **binding, snapshot=metadata, blobs=encoded))
        _need(len(raw) <= MAX_REQUEST_BYTES)
        return raw

    @_safe
    def decode_request(self, raw):
        value = _json(raw, MAX_REQUEST_BYTES)
        _fields(value, {"schema_version", "kind", "snapshot", "blobs", *_BINDING})
        _need(type(value["schema_version"]) is int and value["schema_version"] == 1
              and value["kind"] == "remote-verifier-broker-request/v1")
        binding = {key: value[key] for key in _BINDING}
        _binding(binding); profile = self._selected(binding)
        metadata = _plain(value["snapshot"])
        _need(type(metadata) is dict)
        blobs = _decode_blobs(value["blobs"], binding["operation"])
        if binding["operation"] == EVALUATION:
            _need(set(blobs) == set(BLOB_FIELDS) and not set(blobs).intersection(metadata))
            snapshot = dict(metadata, **blobs)
        else:
            _need(not {"request_blob", "manifest_blob", "input_blobs", "output_blobs"}.intersection(metadata))
            snapshot = dict(metadata, input_blobs={}, output_blobs={})
            for name, blob in blobs.items():
                if "/" in name:
                    group, key = name.split("/")
                    snapshot[group][key] = blob
                else:
                    snapshot[name] = blob
        return DecodedRequest(_sha(raw), binding, _snapshot(snapshot, binding), profile)

    def _report(self, request, report):
        raw = canonical_json(_plain(report))
        _need(len(raw) <= MAX_JSON_BYTES)
        binding = request.binding
        if binding["operation"] == STRUCTURAL:
            return structural._report(raw, request.profile, request.snapshot,
                                      binding["snapshot_sha256"], binding["checkpoint_name"])
        return evaluation.validate_report(request.snapshot, expected_snapshot_sha256=binding["snapshot_sha256"],
                                          report=report, profile=request.profile)

    @_safe
    def encode_response(self, request_bytes, *, report=None):
        """None means uncertain, never zero cost, failure-without-effects or retry.

        A supplied report must pass the original nonnumerical validators. The
        future broker, not this encoder, must establish its execution provenance.
        """
        request = self.decode_request(request_bytes)
        checked = None if report is None else self._report(request, report)
        value = dict(schema_version=1, kind="remote-verifier-broker-response/v1", **request.binding,
            request_sha256=request.request_sha256, status="uncertain" if checked is None else "report_validated",
            report=checked, report_sha256=None if checked is None else digest(checked),
            **{key: False for key in _FALSE})
        raw = canonical_json(value)
        _need(len(raw) <= MAX_RESPONSE_BYTES)
        return raw

    @_safe
    def decode_response(self, raw, *, request_bytes):
        request = self.decode_request(request_bytes)
        value = _json(raw, MAX_RESPONSE_BYTES)
        _fields(value, {"schema_version", "kind", "request_sha256", "status", "report", "report_sha256", *_BINDING, *_FALSE})
        _need(type(value["schema_version"]) is int and value["schema_version"] == 1
              and value["kind"] == "remote-verifier-broker-response/v1"
              and value["request_sha256"] == request.request_sha256
              and all(value[key] == request.binding[key] for key in _BINDING)
              and all(value[key] is False for key in _FALSE))
        if value["status"] == "uncertain":
            _need(value["report"] is None and value["report_sha256"] is None)
        else:
            _need(value["status"] == "report_validated" and type(value["report"]) is dict)
            checked = self._report(request, value["report"])
            _need(value["report_sha256"] == digest(checked))
        return _plain(value)
