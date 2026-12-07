"""Accepted evaluation adoption with independent metric checks and scoped release.

No training, dispatch, schema changes, provider access or automatic confirmation
release. All writes go through Runtime; query methods never register or repair.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import math
from pathlib import Path
import sys
from typing import Protocol
import zipfile

from .contracts import (ArtifactRef, Conflict, EvaluationResult, Visibility,
                        canonical_json, digest, require, require_digest)
from .learning_catalog import LearningCatalog, TinyRevisionPolicy, _json, _provenance_value
from .runtime import Runtime


class EvaluationChecker(Protocol):
    """Installed trusted coordinator adapter, never executable request content."""
    checker_id: str
    checker_source_sha256: str
    release: TinyRevisionPolicy

    @property
    def checker_digest(self) -> str: ...

    def verify(self, request, report, summary, data_blob, predictions_blob) -> dict[str, float]: ...


@dataclass(frozen=True)
class TinyEvaluationChecker:
    release: TinyRevisionPolicy
    checker_source_sha256: str
    checker_id: str = "tiny_fp64_metrics_v1"

    def __post_init__(self):
        require(self.checker_id == "tiny_fp64_metrics_v1", "Unknown tiny evaluation checker")
        require_digest(self.checker_source_sha256)

    @property
    def checker_digest(self):
        return digest({"checker_id": self.checker_id, "source_sha256": self.checker_source_sha256,
                       "instrument_sources": dict(self.release.source_sha256),
                       "runtime_digest": self.release.expected_runtime_digest})

    @staticmethod
    def _bounded_archive(blob):
        require(len(blob) <= 32 * 1024 * 1024 and zipfile.is_zipfile(io.BytesIO(blob)), "Invalid bounded evaluation archive")
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            entries = archive.infolist()
            require(len(entries) <= 32 and sum(entry.file_size for entry in entries) <= 64 * 1024 * 1024,
                    "Evaluation archive expanded size exceeds bound")

    def verify(self, request, report, summary, data_blob, predictions_blob):
        require(hashlib.sha256(Path(__file__).read_bytes()).hexdigest() == self.checker_source_sha256,
                "Checker implementation differs from the approved source")
        helper_path = Path(__file__).with_name("backends") / "tiny_data.py"
        require(hashlib.sha256(helper_path.read_bytes()).hexdigest() == self.release.source_sha256["backends/tiny_data.py"],
                "Data checker helper differs from the approved source")
        # Optional numerical imports occur only in an explicit verification.
        import numpy as np
        from .backends.tiny_data import GROUPS, decode_split
        require(sys.version == self.release.runtime_environment["python"]
                and np.__version__ == self.release.runtime_environment["numpy"]
                and hashlib.sha256(Path(sys.executable).resolve().read_bytes()).hexdigest()
                    == self.release.runtime_environment["interpreter_sha256"],
                "Checker Python/NumPy runtime differs from the approved environment")
        self._bounded_archive(data_blob); self._bounded_archive(predictions_blob)
        params = request["parameters"]
        split = decode_split(data_blob, name=params["evaluation_name"], expected_identity=params["evaluation_identity"])
        with np.load(io.BytesIO(predictions_blob), allow_pickle=False) as archive:
            require(archive.files == ["raw_predictions"], "Unknown prediction-array layout")
            predictions = archive["raw_predictions"]
        data = split.arrays
        count, steps = data["valid"].shape
        require(predictions.dtype == np.float64 and predictions.shape == (count, steps, 16)
                and np.isfinite(predictions).all(), "Predictions must be finite FP64 with the exact evaluation shape")
        require(set(report) == {"backend", "model_tensor_digest", "data_digest", "split", "dtype", "metrics",
                               "world_count", "valid_post_edit_scalars", "limitations"}, "Unexpected evaluation report fields")
        require(report["backend"] == self.release.backend and report["split"] == split.name
                and report["data_digest"] == split.identity and report["dtype"] == "float64"
                and type(report["world_count"]) is int and report["world_count"] == count
                and type(report["valid_post_edit_scalars"]) is int
                and report["valid_post_edit_scalars"] == int(data["valid"][:, 1:].sum()) * 16,
                "Evaluation data, dtype or denominator binding mismatch")
        require(isinstance(report["limitations"], list) and report["limitations"]
                and all(isinstance(item, str) and bool(item) for item in report["limitations"]),
                "Worker evaluation must state limitations")
        errors = predictions.reshape(count, steps, 8, 2) - data["gold"]
        valid, post = data["valid"][:, 1:], errors[:, 1:]
        same = np.arange(8)[None, None, :] == data["ids"][:, :, None]
        with np.errstate(over="ignore", invalid="ignore"):
            metrics = {"post_edit_mse": float(np.mean(np.square(post[valid]))),
                       "addressed_mse": float(np.mean(np.square(post[same & valid[:, :, None]]))),
                       "unrelated_mse": float(np.mean(np.square(post[(~same) & valid[:, :, None]]))),
                       "overall_mse": float(np.mean(np.square(errors[data["valid"]])))}
            if split.name == "composition":
                for index, name in enumerate(GROUPS):
                    mask = valid & (data["groups"][:, None] == index)
                    metrics[name + "_post_edit_mse"] = float(np.mean(np.square(post[mask])))
        require(type(report["metrics"]) is dict and report["metrics"] == summary.get("metrics")
                and set(report["metrics"]) == set(metrics), "Reported metric set differs from the checker")
        for name, value in metrics.items():
            reported = report["metrics"][name]
            require(type(reported) in {int, float} and math.isfinite(reported) and math.isfinite(value)
                    and reported >= 0 and math.isclose(reported, value, rel_tol=1e-12, abs_tol=1e-15),
                    "Reported metrics do not match the bound raw predictions and oracle labels")
        return metrics


@dataclass(frozen=True)
class DirectorReleasePolicy:
    """Exact-result coordinator authorization; not a worker-supplied flag.

    The authorization artifact must be supplied through a trusted director
    channel. Possessing arbitrary JSON is not proof of human authorization.
    """
    authorization_sha256: str
    director: str
    result_sha256: str
    execution_id: str
    attempt_id: str
    outcome_id: str
    model_id: str
    data_sha256: str
    raw_outputs_sha256: str
    checker_digest: str
    metric_names: tuple[str, ...]

    def __post_init__(self):
        for value in (self.authorization_sha256, self.result_sha256, self.data_sha256,
                      self.raw_outputs_sha256, self.checker_digest):
            require_digest(value)
        require(all(isinstance(value, str) and bool(value) for value in
                    (self.director, self.execution_id, self.attempt_id, self.outcome_id, self.model_id)),
                "Director release identities required")
        require(isinstance(self.metric_names, tuple) and bool(self.metric_names)
                and len(set(self.metric_names)) == len(self.metric_names)
                and all(isinstance(name, str) and bool(name) for name in self.metric_names), "Exact metric names required")

    def authorization(self):
        return {"schema_version": 1, "kind": "director_confirmation_release", "director": self.director,
                "result_sha256": self.result_sha256, "execution_id": self.execution_id, "attempt_id": self.attempt_id,
                "outcome_id": self.outcome_id, "model_id": self.model_id, "data_sha256": self.data_sha256,
                "raw_outputs_sha256": self.raw_outputs_sha256, "checker_digest": self.checker_digest,
                "metric_names": list(self.metric_names)}


class EvaluationCatalog:
    def __init__(self, runtime: Runtime, *, checkers: tuple[EvaluationChecker, ...] = ()):
        self.runtime = runtime
        self.checkers = {checker.checker_id: checker for checker in checkers}
        require(len(self.checkers) == len(checkers), "Duplicate evaluation checker")
        self._models = LearningCatalog(runtime)

    def _prepare(self, *, execution_id, attempt_id, outcome_id, model_id, checker_id, expected_head=None):
        checker = self.checkers.get(checker_id)
        require(checker is not None, "Unknown or unapproved evaluation checker")
        release = checker.release
        with self.runtime._read() as connection:
            head = self.runtime._head(connection)
            if expected_head is not None and head != expected_head:
                raise Conflict("Expected event head is stale")
            run = self.runtime._row(connection, "executions", execution_id)
            attempt = self.runtime._row(connection, "attempts", attempt_id)
            outcome = connection.execute("SELECT * FROM outcomes WHERE id=?", (outcome_id,)).fetchone()
            require(outcome is not None and attempt["execution_id"] == execution_id and outcome["attempt_id"] == attempt_id,
                    "Execution/attempt/outcome identities disagree")
            require(run["status"] == attempt["status"] == outcome["status"] == "completed"
                    and run["accepted_result_id"] == outcome_id and outcome["accepted"] == 1 and outcome["anomaly"] == 0,
                    "Evaluation adoption requires the accepted completed outcome")
            require(attempt["settled"] == 1 and run["settled_spend_nano_usd"] == 0 and run["needs_reconciliation"] == 0
                    and run["reservation_nano_usd"] == run["original_reservation_nano_usd"] == 0 and run["resource"] == "cpu",
                    "Evaluation adoption requires settled unambiguous local work")
            spec = _json(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            require(spec.get("backend") == release.backend and spec.get("operation") == "evaluate"
                    and spec.get("local_worker") == release.worker_module and spec.get("execution_boundary") == release.execution_boundary
                    and spec.get("worker_source_sha256") == release.worker_source_sha256
                    and spec.get("source_sha256") == dict(release.source_sha256)
                    and spec.get("runtime_environment") == dict(release.runtime_environment)
                    and spec.get("expected_runtime_digest") == release.expected_runtime_digest,
                    "Evaluation does not match the approved checker/instrument release")
            receipt = _json(outcome["receipt"])
            require(receipt.get("executor") == "local-development" and receipt.get("pipeline_status") == "completed"
                    and receipt.get("request_sha256") == spec["request_sha256"], "Outcome is not a bound local worker collection")
            manifest_sha = receipt.get("manifest_sha256")
            require_digest(manifest_sha)
            for suffix, field, value in ((f"outcome:{manifest_sha}", "outcome_id", outcome_id),
                                          (f"settle:{manifest_sha}", "execution_id", execution_id)):
                command = connection.execute("SELECT response FROM commands WHERE id=?", (f"local:{attempt_id}:{suffix}",)).fetchone()
                require(command is not None and _json(command[0]).get(field) == value,
                        "Missing durable LocalExecutor collection/settlement provenance")
            artifact = self._models._artifact
            _, request_blob = artifact(connection, spec["request_sha256"], purposes={"private_continuation"}, visibility="private_continuation")
            request = _json(request_blob)
            from .local_execution import _validate_request
            files = _validate_request(request)
            require(request["operation"] == "evaluate" and request["backend"] == release.backend, "Not an evaluation request")
            model, source_binding = self._models._parent(connection, model_id)
            inspected = spec.get("input_model")
            source_role = "checkpoint" if "checkpoint" in files else "parent_checkpoint"
            require(type(inspected) is dict and inspected.get("source") == source_role
                    and inspected.get("sha256") == files[source_role]["sha"] == model["payload"]["sha256"]
                    and inspected.get("tensor_digest") == model["tensor_digest"] and model["backend"] == release.backend,
                    "Evaluation source does not match the selected registered model")
            if source_role == "checkpoint":
                require(source_binding is not None and request["parameters"]["expected_binding"] == source_binding == inspected.get("binding")
                        and str(inspected.get("completed_updates")) == _provenance_value(model, "completed_updates:"),
                        "Evaluation checkpoint lineage differs from the request")
            else:
                require("catalog:tiny-parent-import-v1" in model["provenance"]
                        and _provenance_value(model, "parent_manifest:") == files["parent_manifest"]["sha"]
                        and inspected.get("binding") is None and inspected.get("completed_updates") == 2000,
                        "Evaluation parent differs from the verified unchanged reference")
            split = request["parameters"]["evaluation_name"]
            purpose = "development" if split == "dev" else "confirmation"
            data_ref, data_blob = artifact(connection, files["evaluation_data"]["sha"], purposes={purpose}, visibility=purpose)
            _, manifest_blob = artifact(connection, manifest_sha, purposes={"private_continuation"}, visibility="private_continuation")
            manifest = _json(manifest_blob)
            require(manifest.get("schema_version") == 1 and manifest.get("complete") is True and manifest.get("error") is None
                    and manifest.get("operation") == "evaluate" and manifest.get("backend") == release.backend
                    and manifest.get("request_sha256") == spec["request_sha256"]
                    and manifest.get("worker_source_sha256") == release.worker_source_sha256,
                    "Manifest is not the accepted evaluation completion")
            accepted = set(_json(outcome["artifacts"]))
            require(manifest_sha in accepted, "Manifest is absent from the accepted outcome")
            outputs, blobs = {}, {}
            require(type(manifest.get("outputs")) is list and len(manifest["outputs"]) == 2, "Evaluation output set is incomplete")
            for item in manifest["outputs"]:
                name = item.get("name")
                require(name in {"predictions", "evaluation"} and name not in outputs, "Unknown or duplicated evaluation output")
                path, media = ("predictions.npz", "application/x-npz") if name == "predictions" else ("evaluation.json", "application/json")
                ref, blob = artifact(connection, item.get("sha256"), purposes={purpose}, visibility=purpose)
                require(ref.sha256 in accepted and ref.size_bytes == item.get("size_bytes")
                        and item.get("path") == path and ref.media_type == item.get("media_type") == media
                        and item.get("visibility") == purpose, "Evaluation raw/report reference is not bound to the accepted outcome")
                outputs[name], blobs[name] = ref, blob
            report, summary = _json(blobs["evaluation"]), manifest.get("summary")
            require(type(report) is dict and type(summary) is dict
                    and report.get("model_tensor_digest") == summary.get("model_tensor_digest") == model["tensor_digest"]
                    and report.get("data_digest") == summary.get("data_digest") == request["parameters"]["evaluation_identity"]
                    and report.get("split") == summary.get("split") == split and summary.get("dtype") == "float64",
                    "Evaluation model/data/report identity mismatch")
        # Numerical checking is outside the storage read lock; the publication
        # below still CASes against the same observed authoritative event head.
        metrics = checker.verify(request, report, summary, data_blob, blobs["predictions"])
        result = EvaluationResult(execution_id=execution_id, model_id=model_id, data=data_ref,
                checker_digest=checker.checker_digest, raw_outputs=outputs["predictions"], metrics=metrics, failures=(),
                limitations=("Synthetic bounded source-overwrite worlds; no general capability claim.",
                             "FP64 metrics were independently recomputed from accepted predictions and array-oracle labels.",
                             "The checker does not regenerate model predictions; execution provenance relies on the trusted fixed worker.",
                             "Local execution does not establish operating-system isolation or cloud qualification."))
        envelope = {"schema_version": 1, "kind": "accepted_evaluation_result", "result": result,
                    "provenance": {"attempt_id": attempt_id, "outcome_id": outcome_id, "request_sha256": spec["request_sha256"],
                                   "manifest_sha256": manifest_sha, "worker_report_sha256": outputs["evaluation"].sha256,
                                   "checker_id": checker_id, "checker_source_sha256": checker.checker_source_sha256,
                                   "worker_source_sha256": release.worker_source_sha256,
                                   "source_bundle_digest": digest(dict(release.source_sha256)),
                                   "runtime_environment_digest": digest(dict(release.runtime_environment)),
                                   "runtime_digest": release.expected_runtime_digest, "split": split}}
        # canonical_json only normalizes a top-level dataclass, so flatten the
        # scientific contract explicitly before embedding it in this envelope.
        envelope["result"] = _json(canonical_json(result))
        return envelope, purpose, head

    def adopt_result(self, *, execution_id: str, attempt_id: str, outcome_id: str, model_id: str,
                     checker_id="tiny_fp64_metrics_v1", expected_head=None, command_id=None) -> dict:
        envelope, purpose, head = self._prepare(execution_id=execution_id, attempt_id=attempt_id, outcome_id=outcome_id,
                    model_id=model_id, checker_id=checker_id, expected_head=expected_head)
        blob = canonical_json(envelope)
        result_sha = hashlib.sha256(blob).hexdigest()
        published = self.runtime.register_artifact(blob, purpose=purpose, media_type="application/json", expected_head=head,
                    command_id=command_id or "evaluation:adopt:" + result_sha)
        # Uniform metadata-only responses cannot leak confirmation metrics.
        return {**published, "result_sha256": result_sha, "execution_id": execution_id,
                "attempt_id": attempt_id, "outcome_id": outcome_id, "model_id": model_id,
                "checker_digest": envelope["result"]["checker_digest"], "restricted": purpose == "confirmation"}

    def read_result(self, result_sha256: str) -> dict:
        """Read only a previously visible result/summary; never release or repair."""
        with self.runtime._read() as connection:
            ref, blob = self._models._artifact(connection, result_sha256, purposes={"development", "evidence"})
            require(ref.visibility in {Visibility.DEVELOPMENT, Visibility.EVIDENCE}, "Result remains restricted")
            body = _json(blob)
            require(body.get("schema_version") == 1 and body.get("kind") in
                    {"accepted_evaluation_result", "released_confirmation_summary"}, "Not a catalog evaluation result")
            return {"artifact": _json(canonical_json(ref)), "body": body, "head": self.runtime._head(connection), "read_only": True}

    def release_confirmation(self, policy: DirectorReleasePolicy, *, expected_head=None, command_id=None) -> dict:
        """Explicitly publish selected metric values as a new visible summary.

        Original results, data and raw predictions retain confirmation scope.
        """
        require(isinstance(policy, DirectorReleasePolicy), "Explicit director release policy required")
        with self.runtime._read() as connection:
            head = self.runtime._head(connection)
            if expected_head is not None and head != expected_head:
                raise Conflict("Expected event head is stale")
            auth, auth_blob = self._models._artifact(connection, policy.authorization_sha256, purposes={"evidence"}, visibility="evidence")
            require(auth.media_type == "application/json" and _json(auth_blob) == policy.authorization(),
                    "Director authorization does not match this exact release policy")
            _, blob = self._models._artifact(connection, policy.result_sha256, purposes={"confirmation"}, visibility="confirmation")
            envelope = _json(blob)
            require(envelope.get("kind") == "accepted_evaluation_result" and envelope.get("schema_version") == 1,
                    "Not an adopted confirmation evaluation")
            result, provenance = envelope["result"], envelope["provenance"]
            require(result["execution_id"] == policy.execution_id and result["model_id"] == policy.model_id
                    and result["data"]["sha256"] == policy.data_sha256 and result["raw_outputs"]["sha256"] == policy.raw_outputs_sha256
                    and result["checker_digest"] == policy.checker_digest and provenance["attempt_id"] == policy.attempt_id
                    and provenance["outcome_id"] == policy.outcome_id, "Release policy names a different evaluation")
        # Recheck accepted lifecycle, model and every metric before releasing;
        # later conflicting outcomes must be resolved explicitly first.
        rebuilt, purpose, observed = self._prepare(execution_id=policy.execution_id, attempt_id=policy.attempt_id,
                    outcome_id=policy.outcome_id, model_id=policy.model_id, checker_id=provenance["checker_id"], expected_head=head)
        require(purpose == "confirmation" and hashlib.sha256(canonical_json(rebuilt)).hexdigest() == policy.result_sha256,
                "Stored confirmation result differs from its verified reconstruction")
        require(set(policy.metric_names) <= set(result["metrics"]), "Release requests unknown metric names")
        summary = {"schema_version": 1, "kind": "released_confirmation_summary", "authorization_sha256": policy.authorization_sha256,
                   "director": policy.director, "source_result_sha256": policy.result_sha256,
                   "execution_id": policy.execution_id, "model_id": policy.model_id, "checker_digest": policy.checker_digest,
                   "metrics": {name: result["metrics"][name] for name in policy.metric_names}, "limitations": result["limitations"]}
        raw = canonical_json(summary)
        published = self.runtime.register_artifact(raw, purpose="evidence", media_type="application/json", expected_head=observed,
                    command_id=command_id or "evaluation:release:" + hashlib.sha256(raw).hexdigest())
        return {**published, "source_result_sha256": policy.result_sha256, "released_metric_names": list(policy.metric_names)}
