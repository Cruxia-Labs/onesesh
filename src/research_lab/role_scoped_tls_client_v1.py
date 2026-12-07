"""Closed role validation over a genuine FixedTLSWorkerClient.

The original run_tiny_once owns start; construction never starts or connects.
Trusted fixed Python code is assumed (this is not a hostile-code sandbox).
Profile/envelope pins require independent launch authentication, not supplied
JSON authority. Existing numerical runtime and isolation checks remain required.
"""
import hashlib
from pathlib import Path
import threading

from .contracts import canonical_json, digest, require
from . import remote_tls_transport as tls
from .remote_worker_contracts import _plain, validate_receipt, _verify_bytes
from .role_endpoint_contracts_v1 import REFUSAL, validate_envelope, validate_profile


def source_fingerprints():
    result = tls.source_fingerprints()
    for name in ("role_endpoint_contracts_v1.py", "role_scoped_tls_client_v1.py"):
        result["research_lab/" + name] = hashlib.sha256(
            Path(__file__).with_name(name).read_bytes()).hexdigest()
    return result


class RoleScopedTLSClient:
    """Finite runner interface; no callbacks, retries or alternative clients."""
    __slots__ = ("_profile", "_envelope", "_client", "_lock", "_state", "_inputs")

    def __init__(self, *, profile, expected_profile_sha256, envelope,
                 expected_envelope_sha256, ca_pem, remote_job_id, remote_invocation_id):
        self._profile = validate_profile(profile, expected_sha256=expected_profile_sha256)
        self._envelope = validate_envelope(envelope, profile=self._profile,
            expected_profile_sha256=expected_profile_sha256, expected_sha256=expected_envelope_sha256)
        require(self._profile["client_sources"] == source_fingerprints(), REFUSAL)
        endpoint = self._profile["endpoint"]
        self._client = tls.FixedTLSWorkerClient(host=endpoint["host"], port=endpoint["port"],
            ca_pem=ca_pem, expected_ca_sha256=endpoint["ca_sha256"],
            timeout_seconds=endpoint["timeout_seconds"], token=self._envelope["token"],
            binding_id="radm_" + self._envelope["request"]["request_sha256"],
            remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
        self._lock = threading.RLock(); self._state = "new"; self._inputs = set()

    @property
    def identity(self):
        return self._client.identity

    def _check(self, state):
        require(self._state == state and self._profile["client_sources"] == source_fingerprints(), REFUSAL)

    def start(self):
        with self._lock:
            self._check("new")
            self._state = "held"  # Unknown is consumed; never reopen after error/control.
            result = self._client.start()
            require(self._profile["client_sources"] == source_fingerprints(), REFUSAL)
            self._state = "started"
            return result

    def context(self):
        with self._lock:
            self._check("started"); self._state = "held"
            result = _plain(self._client.context())
            expected = {key: self._envelope[key] for key in ("request", "release")}
            require(canonical_json(result) == canonical_json(expected)
                    and self._profile["client_sources"] == source_fingerprints(), REFUSAL)
            self._state = "context_verified"
            return _plain(expected)

    def input(self, name, size):
        with self._lock:
            self._check("context_verified")
            slots = {row["name"]: row for row in self._envelope["request"]["spec"]["inputs"]}
            require(type(name) is str and name in slots and name not in self._inputs
                    and type(size) is int and size == slots[name]["size_bytes"], REFUSAL)
            self._state = "held"; self._inputs.add(name)
            blob = self._client.input(name, size)
            _verify_bytes([slots[name]], {name: blob})
            require(self._profile["client_sources"] == source_fingerprints(), REFUSAL)
            self._state = "context_verified"
            return blob

    def publish(self, receipt, blobs):
        with self._lock:
            self._check("context_verified")
            request, release = self._envelope["request"], self._envelope["release"]
            require(self._inputs == {row["name"] for row in request["spec"]["inputs"]}, REFUSAL)
            receipt = validate_receipt(receipt, request=request, release=release)
            require(receipt["state"] == "completed" and all(receipt[key] == self.identity[key]
                for key in ("remote_job_id", "remote_invocation_id")), REFUSAL)
            _verify_bytes(receipt["artifacts"], blobs)
            self._state = "held"
            result = self._client.publish(receipt, blobs)
            require(type(result) is dict and result.get("binding_id") == self.identity["binding_id"]
                    and result.get("request_sha256") == request["request_sha256"]
                    and result.get("publication_sha256") == digest(receipt)
                    and result.get("collection_state") == "bytes_verified"
                    and result.get("disposition") in {"candidate", "duplicate"}
                    and all(result.get(key) is False for key in ("unresolved_conflict", "accepted",
                        "settlement_authorized", "reservation_released", "provider_attested")), REFUSAL)
            require(self._profile["client_sources"] == source_fingerprints(), REFUSAL)
            self._state = "published"
            return result

    @property
    def completion_client(self):
        """Genuine exact type for original v2 publisher, only after runner result.

        This grants no acceptance and is for the fixed trusted orchestrator;
        original publisher owns its independent durable one-shot completion.
        """
        with self._lock:
            self._check("published")
            require(type(self._client) is tls.FixedTLSWorkerClient, REFUSAL)
            return self._client
