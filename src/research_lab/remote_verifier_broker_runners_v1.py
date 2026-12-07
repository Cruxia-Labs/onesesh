"""Immutable coordinator facades for the fixed private verifier broker.

Profiles remain the original host scientific profiles. The separate binding
pins the endpoint/configuration checked by the authenticated root service.
Deployment must still establish the trusted root-owned loaded installation.
Construction, profile/binding reads and source maps never perform IPC.

Only explicit verification sends one execute OR retrieve request. Deterministic
domain-separated identities allow retained-only retrieval after restart without
new nonces, retries or local fallback. All returned reports still require the
catalog's current accepted-effect, model, data and financial joins.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import json
from pathlib import Path
import re

from .contracts import ContractError, canonical_json, digest
from .remote_verifier_runner import RemoteVerifierRunner, _read
from .remote_evaluation_runner import RemoteEvaluationRunner
from .remote_verifier_broker_protocol_v1 import VerifierBrokerProtocol, STRUCTURAL, EVALUATION
from .remote_verifier_broker_client_v1 import VerifierBrokerClient
from .remote_verifier_broker_service_v1 import source_fingerprints as service_sources

REFUSAL = "Broker verification unavailable; explicit retained-only retrieval may be required; no retry authorized"
NEW_SOURCES = ("remote_verifier_broker_client_v1.py", "remote_verifier_broker_runners_v1.py")
_CLIENT_INIT = VerifierBrokerClient.__init__
_CLIENT_EXECUTE = VerifierBrokerClient.execute
_CLIENT_RETRIEVE = VerifierBrokerClient.retrieve
_CLIENT_EXCHANGE = VerifierBrokerClient._exchange


def _need(value):
    if not value:
        raise ContractError(REFUSAL)


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def source_fingerprints():
    root = Path(__file__).resolve().parent
    return dict(sorted({**service_sources(), **{name: hashlib.sha256(
        _read(root / name, 1024**2)).hexdigest() for name in NEW_SOURCES}}.items()))


def _construct(self, profile, socket_directory, expected_config_sha256, mode, timeout_seconds, host_type):
    _need(type(mode) is str and mode in {"execute", "retrieve"})
    _need(type(socket_directory) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{1,500}", socket_directory)
          and str(Path(socket_directory)) == socket_directory
          and not {".", ".."}.intersection(Path(socket_directory).parts))
    _need(type(expected_config_sha256) is str and re.fullmatch("[0-9a-f]{64}", expected_config_sha256))
    _need(type(timeout_seconds) is int and 1 <= timeout_seconds <= 1900)
    checked = host_type(profile=profile).profile()
    _need(checked["source_sha256"] == host_type.source_fingerprints())
    binding = dict(schema_version=1, kind="coordinator-verifier-broker/v1",
        socket_directory=socket_directory, expected_config_sha256=expected_config_sha256,
        timeout_seconds=timeout_seconds, caller_uid=10001, server_uid=0)
    for name, value in dict(_profile_bytes=canonical_json(checked), _binding_bytes=canonical_json(binding),
                           _source_bytes=canonical_json(source_fingerprints()), _mode=mode).items():
        object.__setattr__(self, name, value)


def _verify(self, snapshot, expected_snapshot_sha256, *, operation, execution_id, attempt_id, checkpoint_name=None):
    _need(type(self) in {RemoteVerifierBrokerRunner, RemoteEvaluationBrokerRunner}
          and VerifierBrokerClient.__init__ is _CLIENT_INIT
          and VerifierBrokerClient.execute is _CLIENT_EXECUTE
          and VerifierBrokerClient.retrieve is _CLIENT_RETRIEVE
          and VerifierBrokerClient._exchange is _CLIENT_EXCHANGE)
    _need(canonical_json(source_fingerprints()) == self._source_bytes)
    profile, endpoint = json.loads(self._profile_bytes), json.loads(self._binding_bytes)
    codec = VerifierBrokerProtocol(enrolled_profiles={digest(profile): profile})
    identity = dict(operation=operation, profile_sha256=digest(profile),
        snapshot_sha256=expected_snapshot_sha256, execution_id=execution_id,
        attempt_id=attempt_id, checkpoint_name=checkpoint_name)
    nonce = digest(dict(schema_version=1, kind="coordinator-verifier-broker-nonce/v1",
                        broker_binding=endpoint, **identity))
    request = codec.encode_request(snapshot=snapshot, nonce=nonce, **identity)
    client = VerifierBrokerClient(socket_directory=endpoint["socket_directory"], protocol=codec,
        expected_config_sha256=endpoint["expected_config_sha256"], timeout_seconds=endpoint["timeout_seconds"])
    # One branch, one call; refusal/transport uncertainty never selects another.
    result = (_CLIENT_EXECUTE if self._mode == "execute" else _CLIENT_RETRIEVE)(client, request)
    _need(type(result) is dict and set(result) == {"transport_status", "request_sha256",
        "response_bytes", "response", "retry_authorized"}
        and result["transport_status"] == "retained" and result["retry_authorized"] is False
        and result["request_sha256"] == hashlib.sha256(request).hexdigest())
    response = codec.decode_response(result["response_bytes"], request_bytes=request)
    _need(response == result["response"] and response["status"] == "report_validated"
          and type(response["report"]) is dict
          and canonical_json(source_fingerprints()) == self._source_bytes)
    return response["report"]


class _BrokerRunner:
    __slots__ = ("_profile_bytes", "_binding_bytes", "_source_bytes", "_mode")

    def __setattr__(self, name, value):
        raise AttributeError("Broker runner is immutable")

    def __delattr__(self, name):
        raise AttributeError("Broker runner is immutable")

    @staticmethod
    def source_fingerprints():
        return source_fingerprints()

    @_safe
    def profile(self):
        _need(canonical_json(source_fingerprints()) == self._source_bytes)
        return json.loads(self._profile_bytes)

    @_safe
    def broker_binding(self):
        _need(canonical_json(source_fingerprints()) == self._source_bytes)
        return json.loads(self._binding_bytes)


class RemoteVerifierBrokerRunner(_BrokerRunner):
    """Structural verification; IDs come from the exact worker request binding."""
    __slots__ = ()

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Broker runner cannot be subclassed")

    @_safe
    def __init__(self, *, profile, socket_directory, expected_config_sha256, mode, timeout_seconds=1860):
        _need(type(self) is RemoteVerifierBrokerRunner)
        _construct(self, profile, socket_directory, expected_config_sha256, mode, timeout_seconds, RemoteVerifierRunner)

    @_safe
    def verify_checkpoint(self, snapshot, *, expected_snapshot_sha256, checkpoint_name):
        binding = snapshot["remote_request"]["binding"]
        return _verify(self, snapshot, expected_snapshot_sha256, operation=STRUCTURAL,
            execution_id=binding["execution_id"], attempt_id=binding["attempt_id"], checkpoint_name=checkpoint_name)


class RemoteEvaluationBrokerRunner(_BrokerRunner):
    """Development only; caller catalog supplies current accepted-intent IDs."""
    __slots__ = ()

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Broker runner cannot be subclassed")

    @_safe
    def __init__(self, *, profile, socket_directory, expected_config_sha256, mode, timeout_seconds=1860):
        _need(type(self) is RemoteEvaluationBrokerRunner)
        _construct(self, profile, socket_directory, expected_config_sha256, mode, timeout_seconds, RemoteEvaluationRunner)

    @_safe
    def verify(self, snapshot, *, expected_snapshot_sha256, execution_id, attempt_id):
        return _verify(self, snapshot, expected_snapshot_sha256, operation=EVALUATION,
                       execution_id=execution_id, attempt_id=attempt_id)
