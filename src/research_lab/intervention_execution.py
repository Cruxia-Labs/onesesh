"""Director-bound, one-shot local execution; no provider or cloud transport."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .intervention_director import InterventionDirector, PREPARED, _plain, _public, _same
from .investigators import _identifier
from .local_execution import LocalExecutor
from .runtime import Runtime

RELEASE = "intervention.execution.release:"
CLAIM = "intervention.execution.claim:"


class _ClaimRuntime(Runtime):
    """Only the claim action is augmented; collection keeps its original IDs."""
    def __init__(self, root, bridge, binding):
        super().__init__(root)
        self.bridge, self.binding = bridge, binding
        self.fresh_grant = False

    def _mutate(self, kind, payload, action, **kwargs):
        if kind != "attempt.claimed":
            return super()._mutate(kind, payload, action, **kwargs)
        binding = self.binding
        scoped = {**payload, "director_binding": binding}
        def guarded(connection):
            _, envelope, spec, attempt = self.bridge._association(connection, binding, fresh=True)
            self.bridge.director._validate_envelope(connection, envelope)
            require(attempt["status"] == "queued" and attempt["ordinal"] == 1,
                    "Only the original unclaimed director attempt is supported")
            require(payload == {"execution_id": binding["execution_id"], "worker_id": binding["worker_id"],
                                "lease_seconds": spec["timeout_seconds"]}, "Claim differs from the exact director grant")
            result = action(connection)  # Runtime pause, funds and capacity gates, under the same writer.
            require(result["attempt_id"] == binding["attempt_id"] and result["spec_id"] == binding["spec_id"]
                    and result["dispatch_authorized"] is True, "Claim does not match the staged attempt")
            require(self.bridge.director.store._meta(connection, CLAIM + binding["attempt_id"]) is None,
                    "Director attempt already has a claim association")
            connection.execute("INSERT INTO meta VALUES(?,?)", (CLAIM + binding["attempt_id"], canonical_json(binding).decode()))
            return result
        result = super()._mutate(kind, scoped, guarded, **kwargs)
        self.fresh_grant = result["dispatch_authorized"] is True
        return result


class InterventionExecutor:
    def __init__(self, runtime: Runtime, *, _executor_factory=None):
        self.runtime = runtime
        self.director = InterventionDirector(runtime)
        # Trusted test seam only: never selectable by request, policy or draft.
        self._executor_factory = _executor_factory or (lambda runtime: LocalExecutor(runtime, development=True))

    @staticmethod
    def source_fingerprints():
        result = InterventionDirector.source_fingerprints()
        result["intervention_execution.py"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        return result

    def _release(self, connection, release_id):
        value = self.director.store._meta(connection, RELEASE + _identifier(release_id))
        require(value is not None and value["schema_version"] == 1
                and value["execution_boundary"] == "local_development", "Explicit local execution release required")
        require(value["source_sha256"] == self.source_fingerprints(), "Intervention execution source release changed")
        return value

    @_public
    def install_release(self, release_id, *, source_sha256, director_policy_ids, expected_head, command_id):
        """Trusted standing-authority installation, not investigator self-approval."""
        _identifier(release_id); _identifier(command_id); require_digest(expected_head)
        pins = _plain(source_sha256)
        require(pins == self.source_fingerprints(), "Exact reviewed execution source fingerprints required")
        require(type(director_policy_ids) is list and 1 <= len(director_policy_ids) <= 32
                and all(type(v) is str for v in director_policy_ids)
                and len(set(director_policy_ids)) == len(director_policy_ids), "Exact bounded director policy IDs required")
        for policy_id in director_policy_ids:
            _identifier(policy_id)
        value = dict(schema_version=1, release_id=release_id, source_sha256=pins,
                     director_policy_ids=list(director_policy_ids), execution_boundary="local_development")
        def action(connection):
            require(pins == self.source_fingerprints(), "Execution source changed during installation")
            for policy_id in director_policy_ids:
                self.director._policy(connection, policy_id)
            prior = self.director.store._meta(connection, RELEASE + release_id)
            require(prior is None or prior == value, "Execution releases are immutable")
            connection.execute("INSERT OR IGNORE INTO meta VALUES(?,?)", (RELEASE + release_id, canonical_json(value).decode()))
            return {"release_id": release_id, "release_sha256": digest(value), "dispatch_authorized": False}
        return self.runtime._mutate("intervention.execution.release_installed", {"release": value}, action,
                                    expected_head=expected_head, command_id=command_id)

    def _association(self, connection, binding, *, fresh):
        release = self._release(connection, binding["release_id"])
        _, envelope = self.director._load_compilation(connection, binding["compilation_id"])
        require(envelope["compiled"]["status"] == "compiled"
                and envelope["command"]["policy_id"] in release["director_policy_ids"], "Compilation is outside the execution release")
        policy = self.director._policy(connection, envelope["command"]["policy_id"])
        spec = self.director._expected_spec(envelope)
        spec["branch_id"] = policy["branch_id"]
        expected = dict(schema_version=1, compilation_id=binding["compilation_id"], execution_id=binding["execution_id"],
                        spec_id="spec_" + digest(spec), request_sha256=spec["request_sha256"], dispatch_authorized=False)
        require(self.director.store._meta(connection, PREPARED + binding["compilation_id"]) == expected,
                "Exact retained director preparation association required")
        run = self.runtime._row(connection, "executions", binding["execution_id"])
        attempt = self.runtime._row(connection, "attempts", binding["attempt_id"])
        actual = connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()
        require(actual is not None and _same(json.loads(actual[0]), spec) and binding["spec_id"] == run["spec_id"] == expected["spec_id"]
                and attempt["execution_id"] == run["id"] and run["resource"] == "cpu"
                and run["original_reservation_nano_usd"] == 0
                and run["investigator_id"] == envelope["command"]["identity"]["session_id"], "Prepared execution/attempt/specification differs")
        require(attempt["ordinal"] == 1, "Recovery attempts require a future explicit director recovery protocol")
        require(binding["release_sha256"] == digest(release), "Execution release binding changed")
        if fresh:
            latest = connection.execute("SELECT id FROM attempts WHERE execution_id=? ORDER BY ordinal DESC LIMIT 1", (run["id"],)).fetchone()
            require(latest[0] == attempt["id"], "Director binding is not the latest exact attempt")
            require(not run["needs_reconciliation"] and run["status"] == "queued", "Director work is not fresh queued work")
        return run, envelope, spec, attempt

    def _binding(self, connection, compilation_id, execution_id, attempt_id, release_id, worker_id, claim_command_id):
        pointer = self.director.store._meta(connection, PREPARED + compilation_id)
        require(pointer is not None, "Compilation has no retained preparation")
        release = self._release(connection, release_id)
        return dict(schema_version=1, compilation_id=compilation_id, execution_id=execution_id, attempt_id=attempt_id,
                    spec_id=pointer["spec_id"], release_id=release_id, release_sha256=digest(release),
                    worker_id=worker_id, claim_command_id=claim_command_id)

    @_public
    def run(self, compilation_id, execution_id, attempt_id, *, release_id, allow_dispatch=False,
            expected_head, claim_command_id, worker_id="director-tiny-worker"):
        require(allow_dispatch is True, "Director execution defaults to no dispatch")
        for value in (compilation_id, execution_id, attempt_id, release_id, claim_command_id, worker_id):
            _identifier(value)
        require_digest(expected_head)
        with self.runtime._read() as connection:
            require(self.runtime._head(connection) == expected_head, "Expected event head is stale")
            binding = self._binding(connection, compilation_id, execution_id, attempt_id, release_id, worker_id, claim_command_id)
            run, envelope, _, attempt = self._association(connection, binding, fresh=False)
            existing = self.director.store._meta(connection, CLAIM + attempt_id)
            if attempt["status"] != "queued":
                require(existing == binding, "Attempt was not claimed by this exact director binding")
                return {"execution_id": execution_id, "attempt_id": attempt_id, "status": run["status"],
                        "dispatch_authorized": False, "requires_collection": True, "head": self.runtime._head(connection)}
            require(existing is None, "Claimed work cannot be resent")
            self.director._validate_envelope(connection, envelope)
        guarded = _ClaimRuntime(self.runtime.root, self, binding)
        executor = self._executor_factory(guarded)
        try:
            return executor.run(execution_id, worker_id=worker_id, claim_command_id=claim_command_id, expected_head=expected_head)
        except Exception:
            # The durable claim, if present, is spent even when receipt storage or
            # status inspection fails. Never infer proof of no send from an error.
            known_claim = guarded.fresh_grant
            inspection_unknown = False
            attempt_status = None
            try:
                with self.runtime._read() as connection:
                    known_claim = known_claim or self.director.store._meta(connection, CLAIM + attempt_id) == binding
                    attempt_status = self.runtime._row(connection, "attempts", attempt_id)["status"]
            except Exception:
                inspection_unknown = True
            if known_claim or inspection_unknown:
                if known_claim and attempt_status in {"dispatching", "running", "uncertain"}:
                    try:
                        self.runtime.record_outcome(attempt_id, "uncertain",
                            receipt={"executor": "director-local-development", "reason": "execution_or_recording_interrupted"},
                            command_id=f"director:{attempt_id}:uncertain:interrupted")
                    except Exception:
                        pass  # Existing dispatching/running state still consumes capacity.
                return {"execution_id": execution_id, "attempt_id": attempt_id, "status": "uncertain",
                        "dispatch_authorized": False, "requires_collection": True,
                        "claim_state": "committed" if known_claim else "unknown",
                        "reason": "local_execution_or_recording_interrupted"}
            raise ContractError("Director launch refused before a committed grant; no automatic retry") from None

    @_public
    def collect(self, compilation_id, execution_id, attempt_id, *, expected_head=None):
        """Adopt retained output without send, including after session advancement."""
        for value in (compilation_id, execution_id, attempt_id):
            _identifier(value)
        if expected_head is not None:
            require_digest(expected_head)
        with self.runtime._read() as connection:
            if expected_head is not None:
                require(self.runtime._head(connection) == expected_head, "Expected event head is stale")
            binding = self.director.store._meta(connection, CLAIM + attempt_id)
            require(binding is not None and binding["compilation_id"] == compilation_id
                    and binding["execution_id"] == execution_id and binding["attempt_id"] == attempt_id,
                    "Collection requires the exact retained director claim")
            self._association(connection, binding, fresh=False)
        # Already-performed effects must remain observable; history changes do not
        # authorize a resend, and are not a reason to erase a retained completion.
        return self._executor_factory(self.runtime).collect(attempt_id, expected_head=expected_head)
