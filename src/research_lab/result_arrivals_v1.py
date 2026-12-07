"""Owner result inbox. Observation, acceptance, integrity and agreement differ."""
from __future__ import annotations

import json

from .artifacts import ArtifactError
from .contracts import Conflict, ContractError, canonical_json
from .human_sessions_v1 import HumanSessionStore, _identifier
from .investigation_modes_v1 import _get

PREFIX = "result_arrivals_v1:"
MAX_ARRIVALS = 4096
MAX_READ_VERIFY_BYTES = 8 * 1024 * 1024


class ResultArrivalStore:
    """Trusted owner API, not a grant of evidence access to investigators."""

    def __init__(self, runtime):
        self.runtime = runtime

    def _load(self, connection, session_id):
        HumanSessionStore(self.runtime)._load(connection, session_id)
        return self.runtime._meta(connection, PREFIX + session_id) or {
            "schema_version": 1, "session_id": session_id, "arrivals": []}

    def _save(self, connection, state):
        connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (PREFIX + state["session_id"], canonical_json(state).decode()))

    def _source(self, connection, outcome_id):
        outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
        if outcome is None:
            raise ContractError("Unknown outcome")
        attempt = self.runtime._row(connection, "attempts", outcome["attempt_id"])
        run = self.runtime._row(connection, "executions", attempt["execution_id"])
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        binding = _get(connection, "binding:" + run["id"])
        branch = spec.get("branch_id")
        if binding:
            if binding.get("execution_id") != run["id"] or (branch is not None and branch != binding["branch_id"]):
                raise Conflict("Outcome specification and immutable binding disagree")
            branch = binding["branch_id"]
        if branch is None:
            raise ContractError("Outcome has no authoritative investigation branch")
        self.runtime._row(connection, "branches", branch)
        return outcome, run, branch

    def arrive(self, session_id, outcome_id, *, expected_head=None, command_id=None):
        _identifier(session_id, "session_id")
        _identifier(outcome_id, "outcome_id")
        def action(connection):
            state = self._load(connection, session_id)
            outcome, run, branch = self._source(connection, outcome_id)
            existing = next((x for x in state["arrivals"] if x["outcome_id"] == outcome_id), None)
            if existing:
                return {**existing, "duplicate": True}
            if len(state["arrivals"]) >= MAX_ARRIVALS:
                raise ContractError("Result inbox bound exceeded; no truncation")
            item = {"outcome_id": outcome["id"], "execution_id": run["id"], "branch_id": branch,
                    "ordinal": len(state["arrivals"]) + 1, "seen": False}
            state["arrivals"].append(item)
            self._save(connection, state)
            return {**item, "duplicate": False}
        return self.runtime._mutate("human_session.result_arrived.v1", {
            "session_id": session_id, "outcome_id": outcome_id}, action,
            expected_head=expected_head, command_id=command_id)

    def mark_seen(self, session_id, outcome_id, *, expected_head=None, command_id=None):
        _identifier(session_id, "session_id")
        _identifier(outcome_id, "outcome_id")
        def action(connection):
            state = self._load(connection, session_id)
            item = next((x for x in state["arrivals"] if x["outcome_id"] == outcome_id), None)
            if item is None:
                raise ContractError("Unknown result arrival")
            unchanged = item["seen"]
            item["seen"] = True
            self._save(connection, state)
            return {"session_id": session_id, "outcome_id": outcome_id, "seen": True,
                    "unchanged": unchanged, "scientific_agreement": "not_asserted"}
        return self.runtime._mutate("human_session.result_seen.v1", {
            "session_id": session_id, "outcome_id": outcome_id}, action,
            expected_head=expected_head, command_id=command_id)

    def read(self, session_id):
        _identifier(session_id, "session_id")
        with self.runtime._read() as connection:
            state = self._load(connection, session_id)
            projected = []
            remaining_verify_bytes = MAX_READ_VERIFY_BYTES
            for item in state["arrivals"]:
                outcome, run, branch = self._source(connection, item["outcome_id"])
                if item["branch_id"] != branch or item["execution_id"] != run["id"]:
                    raise Conflict("Retained result routing disagrees with source")
                artifacts, omitted = [], 0
                for digest in json.loads(outcome["artifacts"]):
                    row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (digest,)).fetchone()
                    if row is None or row["visibility"] not in {"evidence", "development"}:
                        omitted += 1
                        continue
                    read_bound = max(1, row["size_bytes"])
                    if read_bound > remaining_verify_bytes:
                        integrity = "not_checked_read_bound"
                    else:
                        remaining_verify_bytes -= read_bound
                        try:
                            # The capture bounds the actual file read, including
                            # a corrupt replacement larger than its registration.
                            with self.runtime.artifacts.capture_reads(max_bytes=read_bound, max_artifacts=1):
                                verified = self.runtime.artifacts.verify(digest)
                            integrity = "verified" if verified["size_bytes"] == row["size_bytes"] else "unavailable_or_corrupt"
                        except ArtifactError:
                            integrity = "unavailable_or_corrupt"
                    artifacts.append({"sha256": digest, "size_bytes": row["size_bytes"],
                                      "purpose": row["purpose"], "integrity": integrity})
                reconciles = bool(run["needs_reconciliation"])
                accepted = bool(outcome["accepted"]) and run["accepted_result_id"] == outcome["id"]
                projected.append({**item, "observed_status": outcome["status"],
                    "current_execution_status": run["status"], "coordinator_accepted": accepted,
                    "needs_reconciliation": reconciles, "anomaly": bool(outcome["anomaly"]),
                    "acceptance_contested": accepted and reconciles,
                    "scientific_verification": "not_established_by_arrival",
                    "scientific_agreement": "not_asserted", "artifacts": artifacts,
                    "restricted_or_missing_artifact_count": omitted})
            return {**state, "arrivals": projected, "head": self.runtime._head(connection), "read_only": True}
