"""One-use remote start admission in the existing coordinator authority.

Trusted coordinator APIs only: no HTTP listener, Modal SDK, input/output transfer,
worker database access, scientific compiler, acceptance or billing authority.
The caller supplies a random 256-bit token; records contain only its SHA-256.
Possession authenticates this narrow capability, NOT a provider or physical job.
A committed grant is consumed even when its response is lost. No replay, lease
expiry, new invocation identifier or coordinator restart can renew that grant.
Generic Runtime/database administrators remain trusted; this is not a sandbox
against them. Network reachability and authenticated worker delivery are separate
qualification gates. Remote artifacts cannot fabricate local catalog provenance.
"""
from __future__ import annotations

from functools import wraps
import hashlib
import hmac
import json
from pathlib import Path
import re
import time

from .contracts import Conflict, ContractError, canonical_json, digest
from .remote_worker_contracts import validate_release, validate_request
from .source_phase import source_map


RELEASE = "remote.admission.release.v1:"
BINDING = "remote.admission.binding.v1:"
ATTEMPT = "remote.admission.attempt.v1:"
TOKEN = "remote.admission.token.v1:"
REFUSAL = "Remote admission refused; inspect the original binding, never retry a start automatically"
FALSE_FLAGS = {"accepted": False, "settlement_authorized": False,
               "reservation_released": False, "provider_attested": False}


def _safe(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Conflict:
            raise Conflict(REFUSAL) from None
        except Exception:
            raise ContractError(REFUSAL) from None
    return call


def _need(condition):
    if not condition:
        raise ContractError(REFUSAL)


def _text(value, pattern):
    _need(type(value) is str and re.fullmatch(pattern, value) is not None)


def _sha(value):
    _text(value, r"[0-9a-f]{64}")


def _identifier(value):
    _text(value, r"[A-Za-z0-9_.:/-]{1,200}")


def _binding_id(value):
    _text(value, r"radm_[0-9a-f]{64}")


def _cas(expected_head, command_id):
    _sha(expected_head)
    _identifier(command_id)


def _insert(connection, key, value):
    connection.execute("INSERT INTO meta(key,value) VALUES(?,?)", (key, canonical_json(value).decode()))


def _json(text):
    _need(type(text) is str and len(text) <= 1024 * 1024)
    return json.loads(text)


class RemoteAdmission:
    """Inert facade. Only a new successful admit_start return permits one start."""

    def __init__(self, runtime):
        self.runtime = runtime

    @staticmethod
    @_safe
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        return source_map(root,
                ("remote_admission.py", "remote_worker_contracts.py", "runtime.py", "contracts.py", "artifacts.py", "source_phase.py"))

    @staticmethod
    @_safe
    def validate_start(binding_id, *, token, remote_job_id, remote_invocation_id):
        """Read-free bounded shape validation. Returned token must never be logged."""
        _binding_id(binding_id)
        _sha(token)
        _identifier(remote_job_id)
        _identifier(remote_invocation_id)
        return dict(binding_id=binding_id, token=token, remote_job_id=remote_job_id,
                    remote_invocation_id=remote_invocation_id)

    def _release(self, connection, release_id, release_sha256):
        installed = self.runtime._meta(connection, RELEASE + release_id)
        _need(type(installed) is dict and installed["source_sha256"] == self.source_fingerprints())
        release = validate_release(installed["release"])
        _need(release["release_id"] == release_id and digest(release) == release_sha256)
        return release

    @_safe
    def install_release(self, release, *, source_sha256, expected_head, command_id):
        """Privately install an immutable versioned release; never grant a start."""
        _cas(expected_head, command_id)
        release = validate_release(release)
        _need(type(source_sha256) is dict and source_sha256 == self.source_fingerprints())
        payload = {"schema_version": 1, "release": release, "source_sha256": dict(source_sha256)}
        def action(connection):
            _need(self.runtime._meta(connection, RELEASE + release["release_id"]) is None)
            _insert(connection, RELEASE + release["release_id"], payload)
            return dict(release_id=release["release_id"], release_sha256=digest(release),
                        start_authorized=False, **FALSE_FLAGS)
        return self.runtime._mutate("remote.admission.release_installed", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _current(self, connection, request, *, expires_at):
        """Writer-local binding/hold guard, also used for initial binding."""
        binding = request["binding"]
        runtime = self.runtime
        run = runtime._row(connection, "executions", binding["execution_id"])
        attempt = runtime._row(connection, "attempts", binding["attempt_id"])
        latest = connection.execute("SELECT id FROM attempts WHERE execution_id=? ORDER BY ordinal DESC LIMIT 1",
                                    (run["id"],)).fetchone()
        _need(run["resource"] == "cpu" and run["status"] == attempt["status"] == "dispatching"
              and attempt["execution_id"] == run["id"] and latest[0] == attempt["id"]
              and attempt["ordinal"] == 1 and not attempt["settled"]
              and not run["needs_reconciliation"] and run["accepted_result_id"] is None
              and run["settled_spend_nano_usd"] is None and run["spec_id"] == binding["spec_id"])
        now = time.time()
        _need(now < expires_at <= attempt["lease_expires_at"] and not runtime._meta(connection, "paused")
              and runtime._meta(connection, "authority") is not None
              and runtime._budget(connection)["available_nano_usd"] >= 0)
        cost = request["spec"]["resources"]["max_cost_nano_usd"]
        _need(cost > 0 and attempt["reservation_nano_usd"] >= cost
              and run["reservation_nano_usd"] >= cost
              and runtime._ledger(connection)[run["id"]]["effective_hold"] >= cost)
        command = connection.execute("SELECT request_hash,response FROM commands WHERE id=?", (binding["claim_id"],)).fetchone()
        event = connection.execute("SELECT kind,payload FROM events WHERE hash=?", (binding["claim_head"],)).fetchone()
        _need(command is not None and event is not None and event["kind"] == "attempt.claimed")
        receipt, payload = _json(command["response"]), _json(event["payload"])
        _need(receipt == {**payload["result"], "head": binding["claim_head"]}
              and receipt["dispatch_authorized"] is True and receipt["command_replayed"] is False
              and receipt["execution_id"] == run["id"] and receipt["attempt_id"] == attempt["id"]
              and receipt["spec_id"] == run["spec_id"] and receipt["lease_expires_at"] == attempt["lease_expires_at"]
              and payload["worker_id"] == attempt["worker_id"])
        claim_payload = {key: value for key, value in payload.items() if key != "result"}
        _need(command["request_hash"] == digest({"kind": "attempt.claimed", "payload": claim_payload}))
        spec = _json(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        _need(receipt["spec"] == spec and "spec_" + digest(spec) == run["spec_id"])
        # This verifies coordinator registration/roles, not file bytes or a
        # scientific compilation from the original specification to worker spec.
        purposes = {"training": {"training"}, "development": {"development"},
                    "model": {"model", "checkpoint"}, "evidence": {"evidence", "load_receipt"}}
        for item in request["spec"]["inputs"]:
            row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (item["sha256"],)).fetchone()
            _need(row is not None and row["size_bytes"] == item["size_bytes"]
                  and row["visibility"] == item["role"] and row["purpose"] in purposes[item["role"]])

    @_safe
    def bind_claim(self, request, *, release_id, release_sha256, token_sha256, expires_at,
                   expected_head, command_id):
        """Bind a reviewed request to an existing claim, not a new submit/send.

        claim_id must name the original persisted Runtime.claim command; its
        claim_head must name the corresponding committed event. Specification
        IDs and worker-spec hashes stay distinct. This trusted mapping is not a
        scientific compiler. Recovered attempts require a future reviewed route.
        """
        _cas(expected_head, command_id)
        _identifier(release_id); _sha(release_sha256); _sha(token_sha256)
        _need(type(expires_at) is int and 0 < expires_at <= 10**12)
        with self.runtime._read() as connection:
            release = self._release(connection, release_id, release_sha256)
        request = validate_request(request, release=release)
        _identifier(request["binding"]["claim_id"])
        _need(request["spec"]["release_sha256"] == release_sha256)
        binding_id = "radm_" + request["request_sha256"]
        payload = dict(schema_version=1, binding_id=binding_id, request=request,
                       release_id=release_id, release_sha256=release_sha256,
                       token_sha256=token_sha256, expires_at=expires_at, grant=None)
        def action(connection):
            self._release(connection, release_id, release_sha256)
            self._current(connection, request, expires_at=expires_at)
            _need(expires_at <= time.time() + release["caps"]["timeout_seconds"])
            _need(self.runtime._meta(connection, ATTEMPT + request["binding"]["attempt_id"]) is None
                  and self.runtime._meta(connection, TOKEN + token_sha256) is None)
            _insert(connection, BINDING + binding_id, payload)
            _insert(connection, ATTEMPT + request["binding"]["attempt_id"], binding_id)
            _insert(connection, TOKEN + token_sha256, binding_id)
            return dict(binding_id=binding_id, request_sha256=request["request_sha256"],
                        start_authorized=False, **FALSE_FLAGS)
        return self.runtime._mutate("remote.admission.bound", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    @_safe
    def admit_start(self, binding_id, *, token, remote_job_id, remote_invocation_id):
        """Consume once before compute. A refused/lost reply never permits retry.

        No caller command ID, cached command receipt or renewal path exists.
        Worker-supplied job/invocation IDs are retained claims, not attestation.
        Does not mark the execution running: receipt of a grant is not execution.
        """
        self.validate_start(binding_id, token=token, remote_job_id=remote_job_id,
                            remote_invocation_id=remote_invocation_id)
        token_sha256 = hashlib.sha256(token.encode("ascii")).hexdigest()
        payload = dict(binding_id=binding_id, remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)
        def action(connection):
            binding = self.runtime._meta(connection, BINDING + binding_id)
            _need(type(binding) is dict and hmac.compare_digest(binding["token_sha256"], token_sha256)
                  and binding["grant"] is None)
            release = self._release(connection, binding["release_id"], binding["release_sha256"])
            request = validate_request(binding["request"], release=release)
            _need(binding_id == "radm_" + request["request_sha256"])
            self._current(connection, request, expires_at=binding["expires_at"])
            binding["grant"] = {**payload, "request_sha256": request["request_sha256"]}
            connection.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json(binding).decode(), BINDING + binding_id))
            return dict(**binding["grant"], start_authorized=True, **FALSE_FLAGS)
        # Crucial: no command_id. Every invocation enters the same writer-local
        # consumed check; a second call rolls back and cannot replay true.
        return self.runtime._mutate("remote.admission.start_granted", payload, action)

    @_safe
    def status(self, binding_id):
        """Inert trusted historical status, never permission or current eligibility."""
        _binding_id(binding_id)
        with self.runtime._read() as connection:
            binding = self.runtime._meta(connection, BINDING + binding_id)
            _need(type(binding) is dict)
            return dict(binding_id=binding_id, request_sha256=binding["request"]["request_sha256"],
                        state="start_granted" if binding["grant"] is not None else "bound",
                        expired=time.time() >= binding["expires_at"], expires_at=binding["expires_at"],
                        start_authorized=False, **FALSE_FLAGS)
