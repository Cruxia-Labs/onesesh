"""Explicit same-execution recovery for frozen typed investigator sessions.

No authority is installed by construction. Offline attestation authorities are
privileged caller-reviewed pins, not cryptographic authentication or a live error
classifier. HTTP errors alone never authorize reconciliation or another send.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import stat

from .contracts import Conflict, ContractError, canonical_json, digest, require, require_digest
from .investigators import (InvestigatorStore, SESSION_PREFIX, MAX_PRIVATE_BYTES,
                            _conversation, _identifier, _plain, _receipt_material)
from .investigator_tools import InvestigatorToolsV2, TypedProviderExecutor
from .provider_execution import (EXECUTION_PREFIX, POLICY_PREFIX, RESPONSE_PREFIX,
                                 COLLECTION_PREFIX, ProviderExecutor)
from .provider_rejection import (RejectionBinding, ReviewedAttestationAuthority,
                                 verify_rejection, _json, AUTHENTICATION_STATUS)
from .providers import ROUTES
from .runtime import Runtime, TERMINAL

RELEASE = "provider.recovery.release:"
AUTHORITY = "provider.recovery.authority:"
SESSION = "provider.recovery.session:"
BINDING = "provider.recovery.attempt:"
ACTIVE = "provider.recovery.active:"
RESOLUTION = "provider.recovery.resolution:"
BILLING = "provider.recovery.billing:"
BILLING_OBSERVATION = "provider.recovery.billing_observation:"
MAX_ATTEMPTS = 32
MAX_OUTCOMES = 256


def _cas(expected_head, command_id):
    require_digest(expected_head)
    require(type(command_id) is str and 0 < len(command_id) <= 300 and bool(command_id.strip()),
            "Explicit bounded recovery command identity required")


def _insert(connection, key, value):
    old = ProviderExecutor._meta(connection, key)
    require(old is None or old == value, "Recovery metadata is immutable")
    if old is None:
        ProviderExecutor._put_meta(connection, key, value)


class _BoundedLegacyStore(InvestigatorToolsV2):
    """Keep frozen identities, but bound registered reads before allocation."""
    def _registered(self, connection, sha256, *, visible=False, private=False):
        require_digest(sha256)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha256,)).fetchone()
        require(row is not None and type(row["size_bytes"]) is int and 0 <= row["size_bytes"] <= MAX_PRIVATE_BYTES,
                "Registered complete artifact exceeds recovery bound")
        if visible:
            require(row["visibility"] in {"evidence", "development"}, "Restricted bytes cannot enter visible context")
        if private:
            require(row["visibility"] == row["purpose"] == "private_continuation", "Private continuation scope required")
        try:
            fd = os.open(self.runtime.artifacts.path_for(sha256), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as source:
                metadata = os.fstat(source.fileno())
                require(stat.S_ISREG(metadata.st_mode) and metadata.st_size == row["size_bytes"], "Artifact size/type changed")
                blob = source.read(row["size_bytes"] + 1)
        except OSError as exc:
            raise ContractError("Recovery artifact unavailable") from exc
        require(len(blob) == row["size_bytes"] and hashlib.sha256(blob).hexdigest() == sha256,
                "Recovery artifact integrity changed")
        return dict(row), blob


class _TransactionRuntime(Runtime):
    """Only fixed core operations run inside the caller's existing transaction.

    This does not invoke Runtime._mutate recursively or issue a second grant.
    The outer command retains all inputs/results and supplies the only event/CAS.
    """
    def __init__(self, runtime, connection, allowed):
        super().__init__(runtime.root)
        self.connection, self.allowed = connection, frozenset(allowed)

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind in self.allowed, "Unsupported composed recovery operation")
        return action(self.connection)


class _PublicationRuntime(Runtime):
    """Fixed writer-local publication fence; no caller-supplied verifier callback."""
    def __init__(self, recovery, session_id, execution_id, attempt_id, expected_version):
        super().__init__(recovery.runtime.root)
        self.recovery, self.session_id = recovery, session_id
        self.execution_id, self.attempt_id, self.expected_version = execution_id, attempt_id, expected_version

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind in {"investigator.provider_material_retained", "attempt.outcome_recorded"},
                "Publication runtime cannot perform other operations")
        def guarded(connection):
            state, _ = self.recovery.store._load(connection, self.session_id)
            require(state["version"] == self.expected_version, "Provider publication version changed")
            self.recovery.store._provider_history(connection, state)
            binding = self.recovery._binding(connection, self.execution_id, self.attempt_id)
            require(binding["session_id"] == self.session_id, "Provider publication session changed")
            self.recovery._active(connection, binding)
            _AttemptView(self.recovery, self.execution_id, self.attempt_id)._committed_grant(connection, binding)
            return action(connection)
        return super()._mutate(kind, payload, guarded, **kwargs)


@dataclass(frozen=True)
class ReviewedBillingAuthority:
    """Offline privileged exact-bill pins; never infer these from usage/JSON."""
    authority_id: str
    attestation_sha256: str
    source_record_sha256: str
    authentication_review_sha256: str

    def __post_init__(self):
        _identifier(self.authority_id)
        for name in ("attestation_sha256", "source_record_sha256", "authentication_review_sha256"):
            require_digest(getattr(self, name))


class RecoveryInvestigatorStore(_BoundedLegacyStore):
    """Original v2 tools/scope with an explicit fail-closed private handoff."""
    def __init__(self, runtime, recovery):
        super().__init__(runtime)
        self.recovery = recovery

    # Inherit the LEGACY fingerprint method: original scientific specs/releases
    # still pin that unchanged map. Recovery code has a separate release map.
    def _load_identity(self, connection, session_id):
        """Private fact-ingress identity check, never a continuation permission.

        Attributable bills must remain retainable after operational ambiguity.
        Only billing ingress uses this history-free path; normal consumers use
        _load below, including every claim/publication/tool/delivery boundary.
        """
        head = self._meta(connection, SESSION_PREFIX + _identifier(session_id))
        require(head is not None and type(head.get("schema_version")) is int and head["schema_version"] == 1
                and type(head.get("version")) is int and head["version"] > 0, "Unknown recovery session")
        self._release(connection, head["release_id"])
        _, blob = self._registered(connection, head["artifact_sha256"], private=True)
        state = _json(blob, MAX_PRIVATE_BYTES, "recovery-owned private state")
        expected = {"schema_version", "session_id", "version", "release_id", "branch_id", "parent_session_id",
                    "conversation", "pending_provider", "tool_bindings", "tool_history", "observed_outcomes", "recovery_release"}
        require(type(state) is dict and set(state) == expected and type(state["schema_version"]) is int
                and state["schema_version"] == 2 and state["session_id"] == session_id
                and type(state["version"]) is int and state["version"] == head["version"]
                and state["release_id"] == head["release_id"], "Explicit recovery-owned private schema required")
        conversation = _conversation(state["conversation"])
        require(conversation.investigator_id == session_id and conversation.route_name == head["route_name"],
                "Recovery session route changed")
        self._scope(connection, state)
        marker = state["recovery_release"]
        require(type(marker) is dict and set(marker) == {"release_id", "sha256"}, "Exact recovery consumer marker required")
        release = self.recovery._release(connection, marker["release_id"], marker["sha256"])
        sidecar = self._meta(connection, SESSION + session_id)
        require(state["release_id"] == release["original_release_id"] and sidecar is not None
                and sidecar["recovery_release"] == marker, "Exact recovery-owned fact-ingress identity required")
        return state, head

    def _load(self, connection, session_id):
        state, head = self._load_identity(connection, session_id)
        self.recovery._history(connection, state)
        # Some inherited publication/billing paths only call _load. Validate
        # ordinary consumed replies and typed dependencies there as well.
        super()._provider_history(connection, state)
        return state, head

    def _provider_history(self, connection, state, *, settled=False):
        self.recovery._history(connection, state)
        return super()._provider_history(connection, state, settled=settled)

    def ingest_response(self, session_id, execution_id, attempt_id, response, *, expected_version,
                        actual_cost_nano_usd=None, expected_head=None, command_id=None):
        require(actual_cost_nano_usd is None, "Provider usage cannot replace separately verified attempt billing")
        guarded = _PublicationRuntime(self.recovery, session_id, execution_id, attempt_id, expected_version)
        consumer = RecoveryInvestigatorStore(guarded, self.recovery)
        return InvestigatorStore.ingest_response(consumer, session_id, execution_id, attempt_id, response,
            expected_version=expected_version, expected_head=expected_head, command_id=command_id)

    def _commit(self, kind, payload, state, expected_version, *, expected_head, command_id, validate=None):
        require(state.get("schema_version") == 2 and "recovery_release" in state, "Recovery handoff cannot be discarded")
        def guarded(connection):
            before, _ = self._load(connection, state["session_id"])
            require(before["recovery_release"] == state["recovery_release"], "Recovery consumer release cannot change")
            self._provider_history(connection, before)
            if validate:
                validate(connection)
        return super()._commit(kind, payload, state, expected_version,
                               expected_head=expected_head, command_id=command_id, validate=guarded)

    def start(self, *args, **kwargs):
        raise ContractError("Recovery consumer only continues explicitly handed-off sessions")

    def fork(self, *args, **kwargs):
        raise ContractError("Forking a recovery-owned session requires a separately reviewed handoff")


class _AttemptView(TypedProviderExecutor):
    """A private immutable per-call binding view; no shared executor remapping."""
    def __init__(self, recovery, execution_id, attempt_id):
        super().__init__(recovery.runtime, transport=recovery.transport, credential_reader=recovery.credential_reader)
        self.recovery, self.execution_id, self.attempt_id = recovery, execution_id, attempt_id
        self.store = recovery.store

    def _meta(self, connection, key):
        if key == EXECUTION_PREFIX + self.execution_id:
            binding = ProviderExecutor._meta(connection, BINDING + self.attempt_id)
            require(binding is not None and binding["execution_id"] == self.execution_id, "Exact recovery attempt binding required")
            return binding
        return ProviderExecutor._meta(connection, key)

    def _policy(self, connection, policy_id, policy_sha256=None):
        binding = self._meta(connection, EXECUTION_PREFIX + self.execution_id)
        self.recovery._release(connection, binding["recovery_release_id"], binding["recovery_release_sha256"])
        return super()._policy(connection, policy_id, policy_sha256)

    def _bound(self, connection, binding, *, queued=False):
        return self.recovery._bound(connection, binding, queued=queued)

    def collect(self, execution_id):
        with self.runtime._read() as connection:
            binding = self._meta(connection, EXECUTION_PREFIX + execution_id)
            self.recovery._active(connection, binding)
            self.store._load(connection, binding["session_id"])
        return super().collect(execution_id)


class RecoveryProviderExecutor:
    def __init__(self, runtime: Runtime, *, transport=None, credential_reader=None):
        self.runtime, self.transport, self.credential_reader = runtime, transport, credential_reader
        self.legacy = TypedProviderExecutor(runtime)
        self.legacy.store = _BoundedLegacyStore(runtime)
        self.store = RecoveryInvestigatorStore(runtime, self)

    @staticmethod
    def source_fingerprints():
        root = Path(__file__).resolve().parent
        names = set(InvestigatorToolsV2.source_fingerprints()) | {"provider_recovery.py", "provider_rejection.py"}
        return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in sorted(names)}

    def install_release(self, release_id, *, source_sha256, original_release_id, original_release_sha256,
                        policy_id, policy_sha256, expected_head, command_id):
        _cas(expected_head, command_id)
        _identifier(release_id)
        require(source_sha256 == self.source_fingerprints(), "Explicit reviewed recovery source map required")
        payload = dict(schema_version=1, recovery_release_id=release_id, source_sha256=_plain(source_sha256),
                       original_release_id=original_release_id, original_release_sha256=original_release_sha256,
                       policy_id=policy_id, policy_sha256=policy_sha256, private_session_schema=2,
                       authentication_status=AUTHENTICATION_STATUS, transport_self_qualified=False)
        def action(connection):
            original = self.legacy.store._release(connection, original_release_id)
            policy = self.legacy._policy(connection, policy_id, policy_sha256)
            require(digest(original) == original_release_sha256 and policy["source_sha256"] == original["source_sha256"],
                    "Exact original typed release and policy required")
            require(source_sha256 == self.source_fingerprints(), "Recovery source changed before installation")
            _insert(connection, RELEASE + release_id, payload)
            return {"recovery_release_id": release_id, "recovery_release_sha256": digest(payload), "dispatch_authorized": False}
        return self.runtime._mutate("provider.recovery_release_installed", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _release(self, connection, release_id, expected_digest=None):
        release = ProviderExecutor._meta(connection, RELEASE + _identifier(release_id))
        require(release is not None and release["source_sha256"] == self.source_fingerprints(), "Reviewed recovery source changed or release missing")
        require(expected_digest is None or digest(release) == expected_digest, "Recovery release identity changed")
        original = self.legacy.store._release(connection, release["original_release_id"])
        self.legacy._policy(connection, release["policy_id"], release["policy_sha256"])
        require(digest(original) == release["original_release_sha256"], "Original investigator release changed")
        return release

    def authorize_evidence(self, release_id, authority, *, expected_head, command_id):
        """Explicit privileged offline trust enrollment, never artifact inference.

        Caller must independently authenticate/attribute evidence BEFORE invoking
        this operation. Synthetic test anchors do not qualify live evidence.
        """
        _cas(expected_head, command_id)
        require(type(authority) in {ReviewedAttestationAuthority, ReviewedBillingAuthority}, "Explicit reviewed evidence authority required")
        authority.__post_init__()
        kind = "rejection" if type(authority) is ReviewedAttestationAuthority else "billing"
        payload = {"release_id": release_id, "kind": kind, "authority": asdict(authority)}
        def action(connection):
            self._release(connection, release_id)
            for field in ("attestation_sha256", "source_record_sha256", "authentication_review_sha256"):
                self.legacy.store._registered(connection, getattr(authority, field), private=True)
            _insert(connection, AUTHORITY + release_id + ":" + digest(authority), payload)
            return {"authority_sha256": digest(authority), "authentication_status": AUTHENTICATION_STATUS,
                    "dispatch_authorized": False, "billing_inferred": False}
        return self.runtime._mutate("provider.recovery_evidence_authorized", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _authority(self, connection, release_id, authority_sha256, kind):
        require_digest(authority_sha256)
        record = ProviderExecutor._meta(connection, AUTHORITY + release_id + ":" + authority_sha256)
        require(record is not None and record["release_id"] == release_id and record["kind"] == kind,
                "Evidence has no privileged reviewed authority enrollment")
        cls = ReviewedAttestationAuthority if kind == "rejection" else ReviewedBillingAuthority
        authority = cls(**record["authority"])
        require(digest(authority) == authority_sha256, "Reviewed authority changed")
        return authority

    def _binding(self, connection, execution_id, attempt_id, *, original=False):
        binding = ProviderExecutor._meta(connection, BINDING + attempt_id)
        if binding is None and original:
            binding = ProviderExecutor._meta(connection, EXECUTION_PREFIX + execution_id)
        require(binding is not None and binding["execution_id"] == execution_id and binding["attempt_id"] == attempt_id,
                "Exact immutable provider attempt binding required")
        return binding

    def rejection_binding(self, execution_id, attempt_id, uncertain_outcome_id):
        """Read-only original identifiers for separate offline authentication."""
        with self.runtime._read() as connection:
            return self._rejection_binding(connection, execution_id, attempt_id, uncertain_outcome_id)

    def _rejection_binding(self, connection, execution_id, attempt_id, uncertain_outcome_id):
        binding = self._binding(connection, execution_id, attempt_id, original=True)
        if "recovery_release_id" in binding:
            _AttemptView(self, execution_id, attempt_id)._committed_grant(connection, binding)
        else:
            self.legacy._committed_grant(connection, binding)
        grant = connection.execute("SELECT * FROM commands WHERE id=?", ("provider-dispatch:" + attempt_id,)).fetchone()
        run = self.runtime._row(connection, "executions", execution_id)
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        release = self.legacy.store._release(connection, spec["release_id"])
        pointer = ProviderExecutor._meta(connection, RESPONSE_PREFIX + attempt_id)
        collection = ProviderExecutor._meta(connection, COLLECTION_PREFIX + attempt_id)
        require(pointer is not None and collection is not None and collection["outcome_id"] == uncertain_outcome_id
                and collection["provider_outcome"] == "uncertain", "Exact retained and collected uncertain acknowledgement required")
        return RejectionBinding(binding["session_id"], binding["request_session_version"], binding["bound_session_version"],
            execution_id, attempt_id, binding["request_sha256"], binding["policy_sha256"], digest(release),
            digest(asdict(ROUTES[spec["route"]])), grant["request_hash"], digest(json.loads(grant["response"])),
            pointer["artifact_sha256"], uncertain_outcome_id)

    def _proof(self, connection, release_id, binding, authority_sha256):
        authority = self._authority(connection, release_id, authority_sha256, "rejection")
        def blob(sha):
            return self.legacy.store._registered(connection, sha, private=True)[1]
        return verify_rejection(binding, blob(binding.retained_ack_sha256), blob(authority.attestation_sha256), authority,
            source_record_bytes=blob(authority.source_record_sha256), authentication_review_bytes=blob(authority.authentication_review_sha256))

    def _history(self, connection, state):
        marker = state["recovery_release"]
        require(type(marker) is dict and set(marker) == {"release_id", "sha256"}, "Exact recovery consumer marker required")
        release = self._release(connection, marker["release_id"], marker["sha256"])
        require(state["release_id"] == release["original_release_id"], "Original session release cannot be substituted")
        sidecar = ProviderExecutor._meta(connection, SESSION + state["session_id"])
        require(sidecar is not None and sidecar["recovery_release"] == marker and len(sidecar["rejected_attempts"]) <= MAX_ATTEMPTS,
                "Recovery session history missing or over bound")
        for attempt_id in sidecar["rejected_attempts"]:
            resolution = ProviderExecutor._meta(connection, RESOLUTION + attempt_id)
            require(resolution is not None, "Recovery resolution disappeared")
            binding = self._rejection_binding(connection, resolution["execution_id"], attempt_id, resolution["uncertain_outcome_id"])
            require(asdict(binding) == resolution["binding"] and binding.session_id == state["session_id"], "Historical recovery identity changed")
            proof = self._proof(connection, marker["release_id"], binding, resolution["authority_sha256"])
            require(proof.as_receipt() == resolution["receipt"], "Historical no-model proof changed")
            run = self.runtime._row(connection, "executions", binding.execution_id)
            attempt = self.runtime._row(connection, "attempts", attempt_id)
            require(not run["needs_reconciliation"] and attempt["status"] == "failed", "Late recovery facts require reconciliation")
            rows = [dict(row) for row in connection.execute("SELECT * FROM outcomes WHERE attempt_id=? LIMIT ?", (attempt_id, MAX_OUTCOMES + 1))]
            require(len(rows) <= MAX_OUTCOMES, "Recovery outcome history exceeds bound")
            billing = ProviderExecutor._meta(connection, BILLING + attempt_id)
            if billing is not None:
                terminal = self._terminal(connection, self._binding(connection, binding.execution_id, attempt_id))
                fact = self._billing_proof(connection, self._binding(connection, binding.execution_id, attempt_id), terminal, billing["authority_sha256"])
                require(fact == billing["fact"] and billing["terminal_outcome_id"] == terminal["id"], "Recovery billing identity changed")
            for row in rows:
                if row["id"] in resolution["outcome_fingerprints"]:
                    require(digest(row) == resolution["outcome_fingerprints"][row["id"]], "Retained prior outcome changed")
                else:
                    require(billing is not None and row["id"] == billing["cost_outcome_id"] and not row["anomaly"]
                            and not row["accepted"] and row["status"] == "failed" and json.loads(row["receipt"]) == resolution["receipt"]
                            and row["actual_cost_nano_usd"] == billing["fact"]["actual_cost_nano_usd"]
                            and row["artifacts"] == terminal["artifacts"],
                            "Unreviewed late facts block recovered continuation")
            require(set(resolution["outcome_fingerprints"]) <= {row["id"] for row in rows}, "Retained recovery outcome missing")

    def reconcile_no_model(self, execution_id, attempt_id, *, recovery_release_id, authority_sha256,
                           uncertain_outcome_id, expected_version, expected_head, command_id):
        _cas(expected_head, command_id)
        require(type(expected_version) is int and expected_version > 0, "Explicit current investigator version required")
        payload = dict(execution_id=execution_id, attempt_id=attempt_id, recovery_release_id=recovery_release_id,
            authority_sha256=authority_sha256, uncertain_outcome_id=uncertain_outcome_id, expected_version=expected_version)
        def action(connection):
            release = self._release(connection, recovery_release_id)
            binding = self._binding(connection, execution_id, attempt_id, original=True)
            sidecar = ProviderExecutor._meta(connection, SESSION + binding["session_id"])
            consumer = self.store if sidecar else self.legacy.store
            state, _ = consumer._load(connection, binding["session_id"])
            consumer._provider_history(connection, state)
            require(state["version"] == expected_version, "Investigator version is stale")
            pending = state["pending_provider"]
            require(pending is not None and pending["execution_id"] == execution_id and pending["attempt_id"] == attempt_id
                    and pending["request_sha256"] == binding["request_sha256"] and pending["uncertain"] is True,
                    "Only the exact pending uncertain request can be reconciled")
            require(state["release_id"] == release["original_release_id"] and binding["policy_id"] == release["policy_id"]
                    and binding["policy_sha256"] == release["policy_sha256"], "Recovery release does not authorize these original pins")
            original = {**state, "version": pending["request_session_version"]}
            run, attempt, _ = self.legacy.store._request_binding(connection, original, execution_id, attempt_id, binding["request_sha256"], queued=False)
            require(run["status"] == attempt["status"] == "uncertain" and not run["needs_reconciliation"]
                    and run["accepted_result_id"] is None and not attempt["settled"], "Recovery requires an unresolved noncompeting attempt")
            proof_binding = self._rejection_binding(connection, execution_id, attempt_id, uncertain_outcome_id)
            row = connection.execute("SELECT * FROM outcomes WHERE id=?", (uncertain_outcome_id,)).fetchone()
            require(row is not None and row["attempt_id"] == attempt_id and row["status"] == "uncertain"
                    and not row["anomaly"] and not row["accepted"] and uncertain_outcome_id in state["observed_outcomes"],
                    "Exact observed uncertainty required")
            proof = self._proof(connection, recovery_release_id, proof_binding, authority_sha256)
            prior_rows = list(connection.execute("SELECT * FROM outcomes WHERE attempt_id=? LIMIT ?", (attempt_id, MAX_OUTCOMES + 1)))
            require(len(prior_rows) < MAX_OUTCOMES and all(not r["anomaly"] and not r["accepted"]
                    and r["status"] in {"running", "uncertain"} for r in prior_rows), "Competing prior facts prevent no-model resolution")
            receipt = proof.as_receipt()
            scoped = _TransactionRuntime(self.runtime, connection, {"attempt.reconciled", "provider.recovery_session_handed_off"})
            result = scoped.reconcile(attempt_id, status="failed", receipt=receipt,
                artifacts=[proof.authority.attestation_sha256, proof.authority.source_record_sha256, proof.authority.authentication_review_sha256])
            require(not result["accepted"] and not result["anomaly"], "No-model resolution cannot become a model result")
            marker = {"release_id": recovery_release_id, "sha256": digest(release)}
            require(sidecar is None or sidecar["recovery_release"] == marker, "Recovery consumer cannot be silently repinned")
            rejected = [*(sidecar["rejected_attempts"] if sidecar else []), attempt_id]
            require(len(set(rejected)) == len(rejected) <= MAX_ATTEMPTS, "Recovery history is duplicate or over bound")
            resolution = {**payload, "session_id": binding["session_id"], "binding": asdict(proof_binding), "receipt": receipt,
                "terminal_outcome_id": result["outcome_id"], "outcome_fingerprints": {r["id"]: digest(dict(r)) for r in
                    connection.execute("SELECT * FROM outcomes WHERE attempt_id=?", (attempt_id,))}}
            _insert(connection, RESOLUTION + attempt_id, resolution)
            retained_binding = {**binding, "recovery_release_id": recovery_release_id, "recovery_release_sha256": digest(release)}
            _insert(connection, BINDING + attempt_id, retained_binding)
            connection.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (SESSION + binding["session_id"], canonical_json({"recovery_release": marker, "rejected_attempts": rejected}).decode()))
            active = ProviderExecutor._meta(connection, ACTIVE + execution_id)
            require(active is None or active["attempt_id"] == attempt_id, "Active recovery attempt changed")
            connection.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (ACTIVE + execution_id, canonical_json({"attempt_id": attempt_id, "binding_sha256": digest(retained_binding)}).decode()))
            state = {**state, "schema_version": 2, "recovery_release": marker}
            committed = InvestigatorStore._commit(RecoveryInvestigatorStore(scoped, self), "provider.recovery_session_handed_off",
                payload, state, expected_version, expected_head=None, command_id=None)
            return {"execution_id": execution_id, "attempt_id": attempt_id, "terminal_outcome_id": result["outcome_id"],
                "session_version": committed["version"], "billing_status": "unknown", "dispatch_authorized": False}
        return self.runtime._mutate("provider.no_model_reconciled", payload, action, expected_head=expected_head, command_id=command_id)

    def prepare_recovery(self, execution_id, rejected_attempt_id, *, reason, expected_version, expected_head, command_id):
        _cas(expected_head, command_id)
        require(type(expected_version) is int and expected_version > 0, "Explicit current investigator version required")
        require(type(reason) is str and 0 < len(reason) <= 2000 and bool(reason.strip()), "Explicit bounded recovery reason required")
        payload = dict(execution_id=execution_id, rejected_attempt_id=rejected_attempt_id, reason=reason, expected_version=expected_version)
        def action(connection):
            previous = self._binding(connection, execution_id, rejected_attempt_id)
            state, _ = self.store._load(connection, previous["session_id"])
            require(state["version"] == expected_version and state["pending_provider"] is not None
                    and state["pending_provider"]["attempt_id"] == rejected_attempt_id, "Pending recovery version/attempt changed")
            self._active(connection, previous)
            require(ProviderExecutor._meta(connection, RESOLUTION + rejected_attempt_id) is not None, "Verified terminal no-model resolution required")
            attempts = connection.execute("SELECT COUNT(*) FROM attempts WHERE execution_id=?", (execution_id,)).fetchone()[0]
            require(attempts < MAX_ATTEMPTS, "Recovery attempt bound exceeded")
            policy = self.legacy._policy(connection, previous["policy_id"], previous["policy_sha256"])
            scoped = _TransactionRuntime(self.runtime, connection, {"recovery.authorized", "provider.recovery_session_bound"})
            job = scoped.authorize_recovery(execution_id, reason=reason, additional_reservation_nano_usd=policy["reservation_nano_usd"])
            binding = {**previous, "attempt_id": job["attempt_id"], "bound_session_version": expected_version + 1,
                       "rejected_attempt_id": rejected_attempt_id}
            _insert(connection, BINDING + job["attempt_id"], binding)
            state = _plain(state)
            state["pending_provider"] = {**state["pending_provider"], "attempt_id": job["attempt_id"], "uncertain": False}
            connection.execute("UPDATE meta SET value=? WHERE key=?", (canonical_json({"attempt_id": job["attempt_id"],
                "binding_sha256": digest(binding)}).decode(), ACTIVE + execution_id))
            committed = self.store.__class__(scoped, self)._commit("provider.recovery_session_bound", payload, state,
                expected_version, expected_head=None, command_id=None)
            self._bound(connection, binding, queued=True)
            return {**job, "session_version": committed["version"], "request_sha256": binding["request_sha256"],
                    "policy_sha256": binding["policy_sha256"], "recovery_release_sha256": binding["recovery_release_sha256"],
                    "dispatch_authorized": False}
        return self.runtime._mutate("provider.recovery_prepared", payload, action, expected_head=expected_head, command_id=command_id)

    def _active(self, connection, binding):
        require(ProviderExecutor._meta(connection, ACTIVE + binding["execution_id"]) == {
            "attempt_id": binding["attempt_id"], "binding_sha256": digest(binding)}, "Active recovery attempt changed")

    def _bound(self, connection, binding, *, queued=False):
        self._active(connection, binding)
        self._release(connection, binding["recovery_release_id"], binding["recovery_release_sha256"])
        policy = self.legacy._policy(connection, binding["policy_id"], binding["policy_sha256"])
        state, _ = self.store._load(connection, binding["session_id"])
        self.store._provider_history(connection, state)
        pending = state["pending_provider"]
        require(pending is not None and pending["execution_id"] == binding["execution_id"]
                and pending["attempt_id"] == binding["attempt_id"] and pending["request_sha256"] == binding["request_sha256"]
                and pending["request_session_version"] == binding["request_session_version"], "Exact pending recovery binding required")
        require(state["version"] == binding["bound_session_version"], "Exact recovery-bound session version required")
        original = {**state, "version": pending["request_session_version"]}
        run, attempt, prepared = self.store._request_binding(connection, original, binding["execution_id"], binding["attempt_id"], binding["request_sha256"], queued=queued)
        require(not run["needs_reconciliation"] and run["original_reservation_nano_usd"] == attempt["reservation_nano_usd"] == policy["reservation_nano_usd"],
                "Recovery reservation or reconciliation state changed")
        if attempt["ordinal"] > 1:
            require(ProviderExecutor._meta(connection, RESOLUTION + binding.get("rejected_attempt_id", "")) is not None,
                    "Recovery grant lacks a verified predecessor")
        require(prepared.route.name == policy["route"]["name"] and len(prepared.body) <= policy["max_request_bytes"]
                and json.loads(prepared.body)["max_tokens"] <= policy["max_output_tokens"], "Request exceeds original policy")
        return policy, prepared

    def dispatch(self, execution_id, attempt_id, *, recovery_release_sha256, allow_send=False):
        require(allow_send is True, "Recovery dispatch is default-deny")
        with self.runtime._read() as connection:
            binding = self._binding(connection, execution_id, attempt_id)
            require(binding["recovery_release_sha256"] == recovery_release_sha256, "Exact recovery release required")
        return _AttemptView(self, execution_id, attempt_id).dispatch(execution_id,
            policy_sha256=binding["policy_sha256"], allow_send=allow_send)

    def collect(self, execution_id, attempt_id):
        with self.runtime._read() as connection:
            binding = self._binding(connection, execution_id, attempt_id)
            self._active(connection, binding)
            self.store._load(connection, binding["session_id"])
        return _AttemptView(self, execution_id, attempt_id).collect(execution_id)

    def status(self, execution_id, attempt_id):
        return _AttemptView(self, execution_id, attempt_id).status(execution_id)

    def prepare_next(self, session_id, *, expected_version, max_output_tokens, expected_head, command_id):
        """Explicit next conversation turn, only after the recovered response.

        This is never a substitute for recovery of a pending original request.
        A crash before the final per-attempt binding is resumable and unsendable.
        """
        _cas(expected_head, command_id)
        require(type(expected_version) is int and expected_version > 0, "Explicit current investigator version required")
        payload = dict(session_id=session_id, expected_version=expected_version, max_output_tokens=max_output_tokens)
        replay = self.legacy.store._replay("provider.recovery_next_prepared", payload, command_id)
        if replay:
            return replay
        with self.runtime._read() as connection:
            state, _ = self.store._load(connection, session_id)
            release = self._release(connection, state["recovery_release"]["release_id"], state["recovery_release"]["sha256"])
        consumer = TypedProviderExecutor(self.runtime)
        consumer.store = self.store
        job = consumer.prepare(session_id, release["policy_id"], expected_version=expected_version,
            max_output_tokens=max_output_tokens, expected_head=expected_head, command_id=command_id + ":legacy-prepare")
        def finish(connection):
            state, _ = self.store._load(connection, session_id)
            binding = ProviderExecutor._meta(connection, EXECUTION_PREFIX + job["execution_id"])
            require(binding is not None and state["pending_provider"] is not None
                    and state["pending_provider"]["attempt_id"] == job["attempt_id"], "Next request binding changed")
            binding = {**binding, "recovery_release_id": release["recovery_release_id"], "recovery_release_sha256": digest(release)}
            _insert(connection, BINDING + job["attempt_id"], binding)
            _insert(connection, ACTIVE + job["execution_id"], {"attempt_id": job["attempt_id"], "binding_sha256": digest(binding)})
            self._bound(connection, binding, queued=True)
            return {**job, "recovery_release_sha256": digest(release), "dispatch_authorized": False}
        return self.runtime._mutate("provider.recovery_next_prepared", payload, finish, command_id=command_id)

    def record_late_response(self, execution_id, attempt_id, response, *, expected_head, command_id):
        """Retain a received late fact without a send, pointer overwrite or turn.

        The core runtime marks a new fact on a rejected terminal attempt anomalous;
        future recovery mutations/claims then fail their history fence.
        """
        _cas(expected_head, command_id)
        with self.runtime._read() as connection:
            binding = self._binding(connection, execution_id, attempt_id)
            view = _AttemptView(self, execution_id, attempt_id)
            view._committed_grant(connection, binding)
            require(ProviderExecutor._meta(connection, RESOLUTION + attempt_id) is not None,
                    "This late-fact boundary is restricted to reconciled no-model attempts")
            _, request = self.legacy.store._registered(connection, binding["request_sha256"], private=True)
            policy = self.legacy._policy(connection, binding["policy_id"], binding["policy_sha256"])
        from .providers import PreparedRequest
        public, proof, raw, reply = _receipt_material(PreparedRequest(ROUTES[policy["route"]["name"]], request), response)
        require(raw is not None, "Late observation requires complete received response bytes")
        blobs = {public["proof_artifact_sha256"]: proof, public["response_artifact_sha256"]: raw}
        for sha, blob in blobs.items():
            require(self.runtime.artifacts.put(blob) == sha, "Late response integrity failure")
        status = "uncertain" if reply.outcome == "uncertain" else "refused" if reply.outcome == "refused" else "completed"
        payload = dict(execution_id=execution_id, attempt_id=attempt_id, receipt=public)
        def action(connection):
            view._committed_grant(connection, binding)
            for sha, blob in blobs.items():
                existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
                require(existing is None or (existing["visibility"] == existing["purpose"] == "private_continuation"
                    and existing["media_type"] == "application/json"), "Late provider bytes cannot be reclassified")
                require(self.runtime.artifacts.verify(sha)["size_bytes"] == len(blob), "Late provider bytes changed")
                connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                    (sha, len(blob), "application/json", "private_continuation", "private_continuation"))
            scoped = _TransactionRuntime(self.runtime, connection, {"attempt.outcome_recorded"})
            result = scoped.record_outcome(attempt_id, status, receipt=public, artifacts=list(blobs))
            require(not result["accepted"] and result["anomaly"], "Late rejected-attempt fact must block continuation")
            return {**result, "dispatch_authorized": False, "private_artifacts": list(blobs)}
        return self.runtime._mutate("provider.recovery_late_fact_retained", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _terminal(self, connection, binding):
        resolution = ProviderExecutor._meta(connection, RESOLUTION + binding["attempt_id"])
        collection = ProviderExecutor._meta(connection, COLLECTION_PREFIX + binding["attempt_id"])
        outcome_id = resolution["terminal_outcome_id"] if resolution else collection["outcome_id"] if collection else None
        row = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
        require(row is not None and row["attempt_id"] == binding["attempt_id"] and row["status"] in TERMINAL
                and not row["anomaly"], "Exact known terminal receipt required; uncertain receipt cannot authorize billing")
        return dict(row)

    def _billing_proof(self, connection, binding, row, authority_sha256):
        authority = self._authority(connection, binding["recovery_release_id"], authority_sha256, "billing")
        for key in ("attestation_sha256", "source_record_sha256", "authentication_review_sha256"):
            self.legacy.store._registered(connection, getattr(authority, key), private=True)
        _, blob = self.legacy.store._registered(connection, authority.attestation_sha256, private=True)
        fact = _json(blob, 64 * 1024, "exact billing attestation")
        expected = {"schema_version", "authority_id", "execution_id", "attempt_id", "request_sha256", "policy_sha256",
                    "terminal_outcome_id", "terminal_receipt_sha256", "actual_cost_nano_usd", "claim",
                    "source_record_sha256", "authentication_review_sha256"}
        require(set(fact) == expected and type(fact["schema_version"]) is int and fact["schema_version"] == 1,
                "Exact billing attestation schema required")
        for key in ("execution_id", "attempt_id", "request_sha256", "policy_sha256"):
            require(fact[key] == binding[key], "Billing attribution differs from original attempt")
        require(fact["authority_id"] == authority.authority_id and fact["source_record_sha256"] == authority.source_record_sha256
                and fact["authentication_review_sha256"] == authority.authentication_review_sha256
                and fact["terminal_outcome_id"] == row["id"] and fact["terminal_receipt_sha256"] == digest(json.loads(row["receipt"])),
                "Exact terminal receipt and authenticated billing source required")
        amount = fact["actual_cost_nano_usd"]
        require(type(amount) is int and 0 <= amount <= 10**15 and fact["claim"] == "exact_final_attempt_charge",
                "Affirmative exact final attempt billing required, including zero")
        return fact

    def record_billing(self, execution_id, attempt_id, *, authority_sha256, expected_head, command_id):
        """Retain exact attributed facts even while continuation is fenced.

        A differently priced final bill is evidence of conflict, not permission
        to replace the first bill. Its distinct core anomaly restores liability;
        an equal-price source is only corroboration. Neither can authorize send,
        delivery, interpretation, conflict resolution or settlement.
        """
        _cas(expected_head, command_id)
        payload = dict(execution_id=execution_id, attempt_id=attempt_id, authority_sha256=authority_sha256)
        def action(connection):
            binding = self._binding(connection, execution_id, attempt_id)
            self.store._load_identity(connection, binding["session_id"])
            _AttemptView(self, execution_id, attempt_id)._committed_grant(connection, binding)
            row = self._terminal(connection, binding)
            fact = self._billing_proof(connection, binding, row, authority_sha256)
            old = ProviderExecutor._meta(connection, BILLING + attempt_id)
            if old:
                original = self._billing_proof(connection, binding, row, old["authority_sha256"])
                require(old["fact"] == original and old["terminal_outcome_id"] == row["id"], "Original billing attribution changed")
                cost_row = connection.execute("SELECT * FROM outcomes WHERE id=?", (old["cost_outcome_id"],)).fetchone()
                require(cost_row is not None and cost_row["attempt_id"] == attempt_id and not cost_row["accepted"]
                        and not cost_row["anomaly"] and cost_row["status"] == row["status"]
                        and cost_row["receipt"] == row["receipt"] and cost_row["artifacts"] == row["artifacts"]
                        and cost_row["actual_cost_nano_usd"] == original["actual_cost_nano_usd"], "Original billing outcome changed")
                if old["authority_sha256"] == authority_sha256:
                    return {**old, "duplicate": True, "dispatch_authorized": False,
                            "needs_reconciliation": bool(self.runtime._row(connection, "executions", execution_id)["needs_reconciliation"])}
                observation_key = BILLING_OBSERVATION + attempt_id + ":" + authority_sha256
                previous = ProviderExecutor._meta(connection, observation_key)
                if previous is not None:
                    require(previous["fact"] == fact, "Retained billing observation changed")
                    return {**previous, "duplicate": True, "dispatch_authorized": False,
                            "needs_reconciliation": bool(self.runtime._row(connection, "executions", execution_id)["needs_reconciliation"])}
                count = connection.execute("SELECT COUNT(*) FROM meta WHERE key LIKE ?", (BILLING_OBSERVATION + attempt_id + ":%",)).fetchone()[0]
                require(count < MAX_OUTCOMES - 1, "Billing observation bound exceeded; prior fences remain in effect")
                different = fact["actual_cost_nano_usd"] != original["actual_cost_nano_usd"]
                observation = {**payload, "fact": fact, "terminal_outcome_id": row["id"],
                    "original_authority_sha256": old["authority_sha256"], "conflicting": different,
                    "corroborating": not different, "dispatch_authorized": False, "settled": False}
                if different:
                    # A DISTINCT receipt intentionally creates a core anomaly,
                    # unlike ordinary exact-receipt financial enrichment. Keep
                    # the original operational status and accepted result intact.
                    receipt = {"kind": "provider_billing_conflict", "execution_id": execution_id, "attempt_id": attempt_id,
                        "request_sha256": binding["request_sha256"], "policy_sha256": binding["policy_sha256"],
                        "terminal_outcome_id": row["id"], "terminal_receipt_sha256": fact["terminal_receipt_sha256"],
                        "original_authority_sha256": old["authority_sha256"], "incoming_authority_sha256": authority_sha256,
                        "original_actual_cost_nano_usd": original["actual_cost_nano_usd"],
                        "incoming_actual_cost_nano_usd": fact["actual_cost_nano_usd"], "billing_reconciliation_required": True}
                    authorities = [self._authority(connection, binding["recovery_release_id"], sha, "billing")
                                   for sha in (old["authority_sha256"], authority_sha256)]
                    evidence = sorted({getattr(authority, field) for authority in authorities
                        for field in ("attestation_sha256", "source_record_sha256", "authentication_review_sha256")})
                    scoped = _TransactionRuntime(self.runtime, connection, {"attempt.outcome_recorded"})
                    result = scoped.record_outcome(attempt_id, row["status"], receipt=receipt, artifacts=evidence,
                        actual_cost_nano_usd=fact["actual_cost_nano_usd"])
                    require(result["anomaly"] and not result["accepted"], "Contradictory verified bill must remain a non-model anomaly")
                    observation["cost_outcome_id"] = result["outcome_id"]
                observation["needs_reconciliation"] = bool(self.runtime._row(connection, "executions", execution_id)["needs_reconciliation"])
                _insert(connection, observation_key, observation)
                return observation
            require(self.runtime._row(connection, "attempts", attempt_id)["status"] == row["status"], "Billing terminal status changed")
            scoped = _TransactionRuntime(self.runtime, connection, {"attempt.outcome_recorded"})
            cost = scoped.record_outcome(attempt_id, row["status"], receipt=json.loads(row["receipt"]),
                artifacts=json.loads(row["artifacts"]), actual_cost_nano_usd=fact["actual_cost_nano_usd"])
            require(not cost["accepted"] and not cost["anomaly"] and (cost.get("enrichment") or cost.get("duplicate")),
                    "Billing must enrich only the exact original terminal receipt")
            record = {**payload, "fact": fact, "terminal_outcome_id": row["id"], "cost_outcome_id": cost["outcome_id"]}
            _insert(connection, BILLING + attempt_id, record)
            return {**record, "dispatch_authorized": False, "settled": False,
                    "needs_reconciliation": bool(self.runtime._row(connection, "executions", execution_id)["needs_reconciliation"])}
        return self.runtime._mutate("provider.recovery_billing_recorded", payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def settle(self, execution_id, *, expected_head, command_id):
        _cas(expected_head, command_id)
        payload = {"execution_id": execution_id}
        def action(connection):
            attempts = self.runtime._row(connection, "executions", execution_id)
            self.store._load(connection, attempts["investigator_id"])
            total = 0
            for attempt in connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (execution_id,)):
                binding = self._binding(connection, execution_id, attempt["id"])
                billing = ProviderExecutor._meta(connection, BILLING + attempt["id"])
                require(billing is not None, "Verified final bills for every attempt are required before settlement")
                row = self._terminal(connection, binding)
                fact = self._billing_proof(connection, binding, row, billing["authority_sha256"])
                require(fact == billing["fact"], "Verified final bill changed")
                total += fact["actual_cost_nano_usd"]
            scoped = _TransactionRuntime(self.runtime, connection, {"execution.settled"})
            return {**scoped.settle(execution_id, total), "dispatch_authorized": False, "billing_verified_for_all_attempts": True}
        return self.runtime._mutate("provider.recovery_settled", payload, action,
                                    expected_head=expected_head, command_id=command_id)
