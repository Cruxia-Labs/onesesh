"""Application entry point for a supervised, admitted Catechism learning operation."""
import json

from .catechism_learning_operation import learning_handle, reopen_learning
from .catechism_teaching_return import reopen as reopen_proposal
from .contracts import canonical_json, require


class Catechism:
    """Use the originating episode's authenticated client. A learning handle carries identity only."""

    def __init__(self, episode, episode_handle):
        self.episode = episode
        self.episode_handle = dict(episode_handle)

    def _operation(self, experience):
        prepared = reopen_proposal(self.episode, self.episode_handle, experience)
        selection = prepared["selection"]
        operation = reopen_learning(self.episode, self.episode_handle, selection["execution_id"])
        require(operation.request["selection_sha256"] == prepared["selection_sha256"]
                and operation.plan == prepared["plan_sha256"]
                and operation.request["sources"] == prepared["teaching"]["sources"],
                "The admitted execution belongs to a different teaching proposal")
        return prepared, operation

    def learn(self, lineage, experience, responds_to, objective, budget):
        """Start the enrolled adapter or resume its original unconsumed claim. Return the run handle."""
        prepared, operation = self._operation(experience)
        require(lineage == operation.spec["parent_model_id"]
                and responds_to == prepared["initial_record_id"]
                and canonical_json(objective) == canonical_json(operation.spec["objective"])
                and budget == operation.budget,
                "Parent, original decision, objective or budget differs from the admitted intervention")
        locator = self.from_execution(operation.execution)
        state = operation.status()
        if state["status"] == "dispatching":
            attempt = state["attempt"]
            require(attempt["attempt_id"] == operation.attempt and attempt["worker_id"] == operation.worker
                    and attempt["consumption_command_id"] is None and attempt["recovery_reason"] is None,
                    "The original learning claim is not available for this worker")
        if state["status"] in ("queued", "dispatching"):
            worker = self.episode.lab.catechism_learning_worker()
            require(all(worker[k] == v for k, v in operation.configuration_ids().items()),
                    "The enrolled worker serves a different operation")
            operation.start(worker["config_sha256"])
        return locator

    def lookup(self, experience):
        """Recover a handle from the retained proposal, including after a lost start response."""
        _, operation = self._operation(experience)
        return self.from_execution(operation.execution)

    def from_execution(self, execution_id):
        """Recover the operational identity even after its scientific source grants change."""
        return learning_handle(self.episode, self.episode_handle, execution_id)

    def _check(self, handle):
        require(type(handle) is dict and type(handle.get("execution_id")) is str, "Invalid learning handle")
        require(handle == self.from_execution(handle["execution_id"]), "Learning handle differs from the recorded attempt")

    def reopen(self, handle):
        """Read the episode's operational status even if a scientific source was withdrawn."""
        self._check(handle)
        result = self.episode.lab.episode_execution_progress(handle["session_id"], handle["investigation_id"],
                                                             handle["execution_id"])
        require(result["generation"] == handle["generation"], "The authority generation changed")
        row = result["execution"]
        require(any(a["attempt_id"] == handle["attempt_id"] for a in row["attempts"]),
                "The recorded learning attempt is missing")
        return row

    def workbench_link(self, handle, *, workbench_origin=None):
        """Give another operator a read-only link to the execution identified by this handle."""
        self._check(handle)
        return self.episode.workbench_link(handle["investigation_id"], execution_id=handle["execution_id"],
                                           workbench_origin=workbench_origin)

    def candidate(self, handle):
        """Read the verified worker output under its current source grants."""
        self._check(handle)
        operation = reopen_learning(self.episode, self.episode_handle, handle["execution_id"])
        require(operation.operation_sha256 == handle["operation_sha256"], "Selected learning operation changed")
        proof = operation.proof()
        require(reopen_learning(self.episode, self.episode_handle, handle["execution_id"]).operation_sha256
                == handle["operation_sha256"],
                "The granted operation changed while reading its candidate")
        return json.loads(proof)

    def mounted_calibration(self, *, tokenizer=None):
        """Read owned Qwen worker progress. Supply the pinned public tokenizer to recheck a collected result."""
        from .catechism_mounted_readback import reopen_selected

        self.episode._check_handle(self.episode_handle)
        return reopen_selected(self.episode, self.episode_handle["investigation_id"], tokenizer=tokenizer)
