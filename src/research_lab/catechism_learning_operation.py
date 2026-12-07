"""Supervise a selected local training intervention through the Rust execution authority."""
import hashlib
import json
from pathlib import Path
import sys

from .backends import catechism_adapter_learn as writer
from .backends.catechism_learn_worker import INSTRUMENT
from .catechism_adoption import _envelope, _grant, _grant_id, _read, _scope
from .catechism_codex import _id, _name
from .contracts import canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict, NotFound
from .order_visit_journal import derived_grant

SCOPE_PREFIX = "cx-learn-scope-"

def _request(selection, selection_sha256, intervention, teaching):
    return dict(schema="catechism-rust-learn-request/1", episode=selection["episode"],
                owner_id=selection["owner_id"], execution_id=selection["execution_id"],
                selection_sha256=selection_sha256, teaching_sha256=intervention.training_data.sha256,
                intervention_id=intervention.id, parent_sha256=selection["parent_sha256"], sources=teaching["sources"])


def prepare(episode, handle, inputs, *, selection_sha256, plan_sha256, budget_id):
    """Freeze the selection and admission preconditions. All coordinator access here is read-only."""
    inv = _scope(episode, handle)
    require_digest(plan_sha256)
    _name(budget_id)
    selection, intervention = writer.selected(inputs, selection_sha256)
    require(writer.read_original(inputs / "selection.json", 262144) == canonical_json(selection),
            "Expected the exact canonical selection file")
    teaching, refs = writer._teaching_packet(inputs, selection, intervention)
    require(selection["episode"] == {k: handle[k] for k in ("generation", "session_id", "investigation_id")},
            "Training selection belongs to a different episode")
    investigation = episode.lab.entity("investigation:" + inv)
    require(investigation["data"]["accepted_plan_sha256"] == plan_sha256 and
            investigation["data"]["mode"] == "execution", "Expected the selected plan in execution mode")
    budget = episode.lab.entity("budget:" + budget_id)
    for role, binding in teaching["sources"].items():
        original = episode.read_evidence(handle, binding["grant_id"], grant_version=binding["grant_version"],
                                         expected_sha256=binding["sha256"])
        require(original == writer._checked_bytes(inputs / role, refs[role], 8 * 1024**2),
                "Staged teaching source differs from its grant")
    request = _request(selection, selection_sha256, intervention, teaching)
    return dict(schema="catechism-local-learning-operation/1", request=request,
                specification=selection["intervention"], accepted_plan_sha256=plan_sha256, budget_id=budget_id,
                budget_version=budget["version"], investigation_version=investigation["version"])


def _operation_grant(inv, pin):
    return dict(grant_id=_id("learn-operation", inv, pin), grant_version=1, sha256=pin)


def learning_handle(episode, handle, execution_id):
    """Look up an admitted attempt using operational metadata independent of scientific access."""
    inv = _scope(episode, handle)
    data = episode.lab.entity("execution:" + _name(execution_id))["data"]
    attempt = _id("learn-attempt", inv, execution_id)
    require(data["investigation_id"] == inv and isinstance(data.get("scope_id"), str)
            and data["scope_id"].startswith(SCOPE_PREFIX) and data["current_attempt_id"] == attempt,
            "This execution does not belong to this episode's learning operation")
    pin = data["scope_id"][len(SCOPE_PREFIX):]
    require_digest(pin)
    return dict(schema="catechism-learning-handle/1", generation=handle["generation"], session_id=handle["session_id"],
                investigation_id=inv, execution_id=execution_id, attempt_id=attempt, operation_sha256=pin)


def reopen_learning(episode, handle, execution_id):
    """Reopen the source-bound operation only while its scientific grants allow it."""
    locator = learning_handle(episode, handle, execution_id)
    pin = locator["operation_sha256"]
    raw = _read(episode, handle, _operation_grant(locator["investigation_id"], pin))
    op = LearningOperation(episode, handle, json.loads(raw), pin)
    require(op.execution == execution_id, "Operation selects a different execution")
    op._execution()
    return op


def open_operation(episode, handle, execution_id):
    """Recover the exact operation bytes from this episode's execution, scope and current grant."""
    return reopen_learning(episode, handle, execution_id).operation_bytes


class LearningOperation:
    """One operator-approved, zero-external-cost selection. The operation contains no paths or executable code."""

    def __init__(self, episode, handle, operation, expected_sha256):
        require_digest(expected_sha256)
        self.inv = _scope(episode, handle)
        self.episode, self.handle, self.lab = episode, handle, episode.lab
        require(digest(operation) == expected_sha256 and operation["schema"] == "catechism-local-learning-operation/1",
                "Expected the pinned learning operation")
        self.request = request = operation["request"]
        self.spec = operation["specification"]
        require(request["schema"] == "catechism-rust-learn-request/1" and
                request["episode"] == {k: handle[k] for k in ("generation", "session_id", "investigation_id")} and
                request["intervention_id"] == "spec_" + digest(self.spec) and self.spec["backend"] == writer.BACKEND and
                self.spec["resources"]["max_cost_nusd"] == 0 and self.spec["training_data"]["sha256"] == request["teaching_sha256"],
                "Selected training request differs from its episode or numerical specification")
        require(set(request["sources"]) == set(writer.ROLES) and
                {b["sha256"] for b in request["sources"].values()} == {ref["sha256"] for ref in self.spec["evidence"]},
                "Selected teaching grants do not cover the scientific sources")
        self.execution = _name(request["execution_id"])
        self.budget = _name(operation["budget_id"])
        self.budget_version, self.inv_version = operation["budget_version"], operation["investigation_version"]
        self.plan = operation["accepted_plan_sha256"]
        require_digest(self.plan)
        self.documents = {"specification": self.spec, "request": request, "instrument": INSTRUMENT}
        self.hashes = {role + "_sha256": digest(value) for role, value in self.documents.items()}
        self.attempt = _id("learn-attempt", self.inv, self.execution)
        self.worker = "catechism-local-cpu"
        self.operation_bytes = canonical_json(operation)
        self.operation_sha256 = expected_sha256
        self.scope_id = SCOPE_PREFIX + expected_sha256
        self.grant_versions = {"scientific_grant:" + b["grant_id"]: b["grant_version"] for b in request["sources"].values()}
        for role in self.documents:
            key = "scientific_grant:" + _grant_id(self.inv, "learn-" + role, self.hashes[role + "_sha256"])
            self.grant_versions[key] = 1
        require(len(self.grant_versions) == 6, "Expected six distinct input grants")

    def configuration_ids(self):
        return dict(**self.request["episode"], execution_id=self.execution, attempt_id=self.attempt,
                    worker_id=self.worker, **self.hashes)

    def configuration(self, parent, inputs, output_directory):
        """Describe the installed interpreter, fixed script and private paths for this selection."""
        from .backends import catechism_learn_worker as worker

        # Preserve the venv launch path: resolving a symlink can select different packages.
        python = Path(sys.executable).absolute()
        script = Path(worker.__file__).resolve(strict=True)
        selected, intervention = writer.selected(inputs, self.request["selection_sha256"])
        teaching, _ = writer._teaching_packet(inputs, selected, intervention)
        require(_request(selected, self.request["selection_sha256"], intervention, teaching) == self.request and
                digest(selected["intervention"]) == self.hashes["specification_sha256"],
                "Config inputs differ from the selected operation")
        with python.open("rb") as executable:
            python_hash = hashlib.file_digest(executable, "sha256").hexdigest()
        return dict(schema="catechism-rust-learn-config/1", **self.configuration_ids(),
                    python=str(python), python_sha256=python_hash, worker_script=str(script),
                    worker_sha256=hashlib.sha256(script.read_bytes()).hexdigest(),
                    parent_directory=str(parent.resolve(strict=True)), inputs_directory=str(inputs.resolve(strict=True)),
                    output_directory=str(output_directory.resolve(strict=True)),
                    timeout_seconds=self.spec["resources"]["timeout_seconds"])

    def _command(self, label, kind, payload, versions):
        return _envelope(_id("learn-" + label, self.inv, self.execution, digest(payload), digest(versions)),
                         kind, versions, payload)

    def admit(self):
        """Register exact grants and scope, then queue the run. Starts no worker."""
        locator = _operation_grant(self.inv, self.operation_sha256)
        derived_grant(self.episode, self.handle, locator, list(self.request["sources"].values()),
                      retain=lambda: self.lab.retain_artifact(self.operation_bytes, expected_sha256=self.operation_sha256))
        for role, value in self.documents.items():
            _grant(self.episode, self.handle, "learn-" + role, canonical_json(value), self.hashes[role + "_sha256"])
        inv, scope, budget = "investigation:" + self.inv, "execution_scope:" + self.scope_id, "budget:" + self.budget
        entry = dict(**self.hashes, resource_class="cpu", maximum_reservation_nano_usd=0,
                     grant_ids=sorted(k.split(":", 1)[1] for k in self.grant_versions))
        document = dict(schema_version=1, investigation_id=self.inv, plan_sha256=self.plan, budget_id=self.budget,
                        entries=[entry])
        self.lab.retain_artifact(canonical_json(document), expected_sha256=digest(document))
        scope_receipt = self.lab.execute_operation(self._command("scope", "execution.scope_admit", dict(
            scope_id=self.scope_id, investigation_id=self.inv, scope_sha256=digest(document)),
            {scope: 0, inv: self.inv_version, budget: self.budget_version, **self.grant_versions}))
        payload = dict(**self.hashes, scope_id=self.scope_id, execution_id=self.execution, attempt_id=self.attempt,
                       resource_class="cpu", reservation_nano_usd=0, replication_of=None)
        receipt = self.lab.execute_operation(self._command("submit", "execution.submit", payload, {
            scope: 1, inv: self.inv_version, budget: self.budget_version, "execution:" + self.execution: 0,
            "attempt:" + self.attempt: 0, **self.grant_versions}))
        require((receipt["outcome"]["execution_id"], receipt["outcome"]["attempt_id"]) == (self.execution, self.attempt),
                "The authority already owns this specification under another execution")
        self._execution()
        return {"scope": scope_receipt, "submission": receipt}

    def _execution(self):
        entity = self.lab.entity("execution:" + self.execution)
        data = entity["data"]
        require(data["investigation_id"] == self.inv and data["current_attempt_id"] == self.attempt and
                data["scope_id"] == self.scope_id and data["plan_sha256"] == self.plan and data["budget_id"] == self.budget and
                all(data[k] == v for k, v in self.hashes.items()), "Different execution or current attempt")
        return entity

    def _attempt_command(self, label, kind, version):
        return self._command(label, kind, dict(attempt_id=self.attempt, worker_id=self.worker),
                             {"attempt:" + self.attempt: version})

    def _consume(self, config_sha256):
        require_digest(config_sha256)
        command = self._attempt_command("start", "attempt.consume_start", 2)
        command["command_id"] = "catechism-learn-start-" + digest(
            ["catechism-rust-learn-start/1", config_sha256, self.attempt, self.worker])
        return command

    def start(self, config_sha256):
        """Only this explicit action requests a numerical effect. The daemon owns a consumed start."""
        consume = self._consume(config_sha256)
        self._execution()
        try:
            return self.lab.receipt(consume["command_id"], expected_request_hash=digest(consume))
        except NotFound:
            pass
        if self.lab.catechism_learning_configuration() != config_sha256:
            raise Conflict("A different local learning configuration is installed")
        self.lab.execute_operation(self._attempt_command("claim", "attempt.claim", 1))
        return self.lab.start_catechism_learning(consume)

    def reconcile(self, config_sha256):
        self._execution()
        return self.lab.reconcile_catechism_learning(self._consume(config_sha256))

    def status(self):
        # Each HTTP read is independent. When collection lands between reads,
        # take a fresh view before reporting the attempt alongside its ledger.
        for _ in range(3):
            try:
                execution = self._execution()
            except NotFound:
                return {"status": "unregistered", "execution_id": self.execution}
            attempt = self.lab.entity("attempt:" + self.attempt)["data"]
            require(attempt["execution_id"] == self.execution, "Attempt belongs to a different execution")
            collection = None
            if attempt["collection_id"] is not None:
                collection = self.lab.entity("local_collection:" + attempt["collection_id"])["data"]["binding"]
                require(collection["execution_id"] == self.execution and collection["attempt_id"] == self.attempt and
                        all(collection[k] == v for k, v in self.hashes.items()), "Different result collection")
            if self._execution()["version"] == execution["version"]:
                return dict(status=attempt["status"], execution_id=self.execution, attempt=attempt,
                            execution_version=execution["version"], ledger=execution["data"]["ledger"], collection=collection)
        raise Conflict("Execution changed during status read; read status again")

    def proof(self):
        """Read the exact collected candidate reference for the independent reader."""
        collection = self.status().get("collection")
        require(collection is not None and collection["outcome"] == "completed" and len(collection["outputs"]) == 1,
                "A completed local learning collection is required")
        slot = collection["outputs"][0]
        require(slot["slot"] == "learn_proof" and 0 < slot["size_bytes"] <= 4096, "Different result contract")
        raw = self.lab.read_artifact(slot["artifact_sha256"], expected_size_bytes=slot["size_bytes"])
        proof = json.loads(raw)
        require(proof["schema"] == "catechism-rust-learn-completion/1" and proof["attempt_id"] == self.attempt and
                proof["execution_id"] == self.execution and proof["selection_sha256"] == self.request["selection_sha256"],
                "Candidate reference belongs to a different attempt")
        require_digest(proof["manifest_sha256"])
        require_digest(proof["adapter_sha256"])
        return raw

    def decision(self):
        """Join the independent development decision to the completed run by exact artifact identity."""
        from .catechism_adoption import lookup

        raw = self.proof()
        proof = json.loads(raw)
        result = lookup(self.episode, self.handle, candidate_sha256=proof["manifest_sha256"])
        checked = result["checked"]
        require(checked["selection_sha256"] == self.request["selection_sha256"] and
                checked["adapter_sha256"] == proof["adapter_sha256"] and
                checked["parent_sha256"] == self.request["parent_sha256"],
                "The recorded decision selected different training or model files")
        return dict(execution_id=self.execution, attempt_id=self.attempt, proof_sha256=hashlib.sha256(raw).hexdigest(),
                    decision=result)

    def settle(self, version):
        self._execution()
        return self.lab.execute_operation(self._command("settle", "execution.settle_local",
            dict(execution_id=self.execution), {"execution:" + self.execution: version}))
