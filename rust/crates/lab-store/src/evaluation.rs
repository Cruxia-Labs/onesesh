//! Immutable development-evaluation acceptance from an owned fixed-checker collection.
//! No scoring, execution, artifact grant or scientific finding is created here.
use crate::models::{scientific, verify_source_input};
use crate::execution::{capture_collected_tiny_archive_inputs, TinyArchiveInputs};
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    evaluation as core, execution, models::ArtifactIdentity, tiny, Envelope, LabError, StateReader,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub enum EvaluationAdmission {
    Retained(crate::Receipt),
    Pending(EvaluationSnapshot),
}
pub struct EvaluationSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    archive_inputs: TinyArchiveInputs,
    bindings: core::Bindings,
    policy: Option<lab_core::operating_policy::Consumption>,
}
/// Store-produced capability: callers cannot fabricate a checked evaluation.
pub struct VerifiedEvaluationCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
}
impl VerifiedEvaluationCommand {
    pub fn release_sha256(&self) -> &str {
        &self.evidence.evaluation.adapter_release_sha256
    }
}
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn require(condition: bool, s: &str) -> Result<(), LabError> {
    if condition {
        Ok(())
    } else {
        Err(invalid(s))
    }
}
fn string(v: &Value, k: &str) -> Result<String, LabError> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid("tiny evaluation string metadata missing"))
}
fn number(v: &Value, k: &str) -> Result<u64, LabError> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("tiny evaluation integer metadata missing"))
}
fn digest(v: &Value, k: &str) -> Result<String, LabError> {
    let s = string(v, k)?;
    lab_core::validate_digest(&s)?;
    Ok(s)
}
fn artifact(bytes: &[u8]) -> ArtifactIdentity {
    ArtifactIdentity {
        sha256: sagrada_lab::sha256(bytes),
        size_bytes: bytes.len() as u64,
    }
}
fn fields(value: &Value, expected: &[&str]) -> Result<(), LabError> {
    let keys = value
        .as_object()
        .ok_or_else(|| invalid("tiny evaluation expected object"))?
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    require(
        keys == expected.iter().copied().collect(),
        "tiny evaluation metadata fields differ",
    )
}

fn integer(bytes: &[u8]) -> Result<Value, LabError> {
    lab_core::decode_record_json(bytes)
}
fn output<'a>(outputs: &'a BTreeMap<String, Vec<u8>>, slot: &str) -> Result<&'a [u8], LabError> {
    outputs
        .get(slot)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("required collected tiny output missing"))
}

fn derive(
    command: &Envelope,
    bindings: core::Bindings,
    artifacts: &ArtifactStore,
    archive_inputs: &TinyArchiveInputs,
    policy: Option<&lab_core::operating_policy::Consumption>,
) -> Result<core::Evidence, LabError> {
    let evaluation = verify_contents(core::request(command)?, &bindings.collection,
        &bindings.execution, artifacts, archive_inputs, policy)?;
    Ok(core::Evidence { bindings, evaluation })
}

/// Recompute the accepted assessment from the original content-addressed artifacts.
/// This verifies numerical content without granting access or creating an acceptance.
pub(super) fn verify_contents(
    p: core::EvaluationRequest,
    collection_entity: &lab_core::Entity,
    execution_entity: &lab_core::Entity,
    artifacts: &ArtifactStore,
    archive_inputs: &TinyArchiveInputs,
    policy: Option<&lab_core::operating_policy::Consumption>,
) -> Result<core::AcceptedEvaluationData, LabError> {
    let c = crate::worker_gate::collection_view(collection_entity)?;
    let remote = collection_entity.kind == "remote_tiny_collection";
    let checker = if remote {
        crate::worker_gate::CHECKER_ID
    } else {
        crate::local::CHECKER_ID
    };
    let cost_profile = if remote {
        lab_core::worker_gate::COST_PROFILE
    } else {
        crate::local::COST_PROFILE
    };
    let e: execution::ExecutionData =
        serde_json::from_value(execution_entity.data.clone()).map_err(storage)?;
    let instrument =
        tiny::decode_instrument(&artifacts.read(&e.instrument_sha256).map_err(storage)?)?;
    tiny::validate_grants(&instrument, &e.grant_bindings)?;
    let raw_request = artifacts.read(&e.request_sha256).map_err(storage)?;
    let request = tiny::validate_request(&instrument, &raw_request)?;
    require(
        request.operation == "evaluate" && request.parameters["evaluation_name"] == "dev",
        "only development evaluation can be accepted",
    )?;
    let draw = if core::prospective::EXTENSION
        .iter()
        .any(|k| request.parameters.get(k).is_some())
    {
        let draw =
            core::prospective::Draw::from_request(&request.parameters, e.source_model.is_some())?;
        // The instrument names the canonical metadata preimage, without the release self-hash.
        let metadata = artifacts
            .read(&instrument.adapter_release_sha256)
            .map_err(storage)?;
        draw.check_release(&metadata, &instrument.adapter_release_sha256)?;
        Some(draw)
    } else {
        None
    };
    if let Some(source) = &e.source_model {
        verify_source_input(source, &instrument, &request, artifacts, archive_inputs)?;
    } else {
        require(
            !instrument.inputs.iter().any(|i| i.role == "checkpoint"),
            "checkpoint evaluation requires accepted model source",
        )?;
    }
    artifacts.read(&e.specification_sha256).map_err(storage)?;
    let mut inputs = BTreeMap::new();
    for input in &instrument.inputs {
        let public;
        let bytes = if let Some(archived) = archive_inputs.get(&input.role) {
            archived.as_slice()
        } else {
            public = artifacts.read(&input.artifact_sha256).map_err(storage)?;
            public.as_slice()
        };
        require(
            bytes.len() as u64 == input.size_bytes,
            "tiny model input size changed",
        )?;
        inputs.insert(input.role.clone(), artifact(bytes));
    }
    let mut outputs = BTreeMap::new();
    for item in &c.binding.outputs {
        let bytes = artifacts.read(&item.artifact_sha256).map_err(storage)?;
        require(
            bytes.len() as u64 == item.size_bytes,
            "tiny model output size changed",
        )?;
        require(
            outputs.insert(item.slot.clone(), bytes).is_none(),
            "duplicate model output",
        )?;
    }
    let local_receipt_bytes = artifacts.read(&c.binding.receipt_sha256).map_err(storage)?;
    let local_receipt = integer(&local_receipt_bytes)?;
    require(
        local_receipt["schema_version"] == 1
            && local_receipt["outcome"] == "completed"
            && local_receipt["execution_id"] == c.binding.execution_id
            && local_receipt["attempt_id"] == c.binding.attempt_id
            && local_receipt["worker_id"] == c.binding.worker_id
            && local_receipt["consumption_command_id"] == c.binding.consumption_command_id
            && local_receipt["consumption_sequence"] == c.binding.consumption_sequence
            && local_receipt["specification_sha256"] == e.specification_sha256
            && local_receipt["instrument_sha256"] == e.instrument_sha256
            && local_receipt["request_sha256"] == e.request_sha256
            && local_receipt["outputs"]
                == serde_json::to_value(&c.binding.outputs).map_err(storage)?
            && local_receipt["checker_sha256"] == sagrada_lab::sha256(checker.as_bytes())
            && c.binding.checker_sha256 == sagrada_lab::sha256(checker.as_bytes())
            && local_receipt["cost_profile"] == cost_profile,
        "collected tiny receipt attribution differs",
    )?;

    let adapter = integer(output(&outputs, "adapter_result")?)?;
    fields(
        &adapter,
        &[
            "schema_version",
            "kind",
            "execution_binding",
            "original_result_sha256",
            "request_sha256",
            "release_sha256",
            "manifest_sha256",
            "outcome",
            "diagnostic_code",
            "child_started",
            "child_reaped",
            "checker_started",
            "checker_reaped",
            "structural_load_verified",
            "output_manifest_verified",
            "model_accepted",
            "scientific_validity_established",
            "elapsed_ns",
            if remote {
                "external_cost_known"
            } else {
                "local_cost_nano_usd"
            },
            "artifacts",
        ],
    )?;
    require(
        adapter["schema_version"] == 1
            && adapter["kind"]
                == (if remote {
                    "tiny_remote_adapter_result_v1"
                } else {
                    "tiny_adapter_result_v1"
                })
            && adapter["outcome"] == "completed"
            && adapter["request_sha256"] == e.request_sha256
            && adapter["release_sha256"] == instrument.adapter_release_sha256
            && adapter["model_accepted"] == false
            && adapter["scientific_validity_established"] == false
            && (if remote {
                adapter["external_cost_known"] == false
            } else {
                adapter["local_cost_nano_usd"] == 0
            })
            && adapter["structural_load_verified"] == false,
        "tiny adapter provenance is not qualified structural completion",
    )?;
    for flag in [
        "child_started",
        "child_reaped",
        "checker_started",
        "checker_reaped",
        "output_manifest_verified",
    ] {
        require(
            adapter[flag] == true,
            "tiny completion lacks fixed structural check",
        )?;
    }
    digest(&adapter, "original_result_sha256")?;
    let mut execution_binding = json!({"schema_version":1,"authority_generation":string(&local_receipt,"authority_generation")?,
        "execution_id":c.binding.execution_id,"attempt_id":c.binding.attempt_id,"worker_id":c.binding.worker_id,
        "consumption_command_id":c.binding.consumption_command_id,"consumption_sequence":c.binding.consumption_sequence});
    if let Some(policy) = policy {
        execution_binding["operating_policy_sha256"] = json!(policy.policy_sha256);
    }
    require(
        adapter["execution_binding"] == execution_binding,
        "tiny adapter execution binding differs",
    )?;
    let manifest_bytes = output(&outputs, "manifest")?;
    let manifest = scientific(manifest_bytes)?;
    if draw.is_some() {
        fields(
            &manifest,
            &[
                "schema_version",
                "backend",
                "operation",
                "complete",
                "request_sha256",
                "outputs",
                "summary",
                "error",
                "worker_source_sha256",
                "isolation",
            ],
        )?;
        require(manifest["worker_source_sha256"] == core::prospective::PRODUCER
            && manifest["isolation"] == "The caller supplies a private workspace, OS limits and credential isolation.",
            "prospective worker manifest identity differs")?;
    }
    require(
        manifest["schema_version"] == 1
            && manifest["backend"] == tiny::BACKEND
            && manifest["complete"] == true
            && manifest["error"].is_null()
            && manifest["operation"] == request.operation
            && manifest["request_sha256"] == e.request_sha256
            && adapter["manifest_sha256"] == sagrada_lab::sha256(manifest_bytes),
        "tiny manifest does not bind completion",
    )?;

    // All collected body hashes must appear once in the provenance; each worker
    // output must also appear in its original manifest. Neither an unlisted
    // upload nor an isolated producer load-receipt can become an accepted model.
    let rows = adapter["artifacts"]
        .as_array()
        .ok_or_else(|| invalid("tiny provenance output list missing"))?;
    let mut names = BTreeSet::new();
    for row in rows {
        fields(
            row,
            &["name", "sha256", "size_bytes", "media_type", "visibility"],
        )?;
        let name = string(row, "name")?;
        require(
            name != "adapter_result" && names.insert(name.clone()),
            "tiny provenance output duplicate",
        )?;
        let bytes = output(&outputs, &name)?;
        require(
            row["sha256"] == sagrada_lab::sha256(bytes) && row["size_bytes"] == bytes.len(),
            "tiny provenance output differs",
        )?;
        if draw.is_some() && matches!(name.as_str(), "manifest" | "local_checker") {
            require(
                row["media_type"] == "application/json" && row["visibility"] == "evidence",
                "prospective evidence slot classification differs",
            )?;
        }
    }
    require(
        names
            == outputs
                .keys()
                .filter(|k| k.as_str() != "adapter_result")
                .cloned()
                .collect(),
        "tiny provenance output closure differs",
    )?;
    let mut worker_names = BTreeSet::new();
    for row in manifest["outputs"]
        .as_array()
        .ok_or_else(|| invalid("tiny manifest output list missing"))?
    {
        fields(
            row,
            &[
                "name",
                "path",
                "sha256",
                "size_bytes",
                "media_type",
                "visibility",
            ],
        )?;
        let name = string(row, "name")?;
        require(
            !matches!(
                name.as_str(),
                "manifest" | "local_checker" | "adapter_result"
            ) && worker_names.insert(name.clone()),
            "tiny worker output duplicate",
        )?;
        let bytes = output(&outputs, &name)?;
        require(
            row["sha256"] == sagrada_lab::sha256(bytes) && row["size_bytes"] == bytes.len(),
            "tiny worker manifest output differs",
        )?;
        let provenance = rows
            .iter()
            .find(|r| r["name"] == name)
            .ok_or_else(|| invalid("worker output provenance missing"))?;
        require(
            row["media_type"] == provenance["media_type"]
                && row["visibility"] == provenance["visibility"],
            "tiny output classification differs",
        )?;
    }
    let expected_worker: BTreeSet<_> = outputs
        .keys()
        .filter(|k| !matches!(k.as_str(), "manifest" | "local_checker" | "adapter_result"))
        .cloned()
        .collect();
    require(
        worker_names == expected_worker,
        "worker output closure differs",
    )?;
    let checker = integer(output(&outputs, "local_checker")?)?;
    let input_hashes: BTreeMap<_, _> = inputs
        .iter()
        .map(|(k, v)| (k.clone(), v.sha256.clone()))
        .collect();
    let output_hashes: BTreeMap<_, _> = worker_names
        .iter()
        .map(|k| (k.clone(), sagrada_lab::sha256(&outputs[k])))
        .collect();
    if let Some(draw) = &draw {
        draw.check_receipt(
            &checker,
            &e.request_sha256,
            &sagrada_lab::sha256(manifest_bytes),
            &input_hashes,
            &output_hashes,
            &digest(&request.parameters, "evaluation_identity")?,
        )?;
    } else {
        require(
            checker
                == json!({"schema_version":2,"kind":core::CHECKER_PROFILE,"request_sha256":e.request_sha256,
        "manifest_sha256":sagrada_lab::sha256(manifest_bytes),"input_sha256":input_hashes,"output_sha256":output_hashes,
        "structural_load_verified":false,"evaluation_binding_verified":true,"metrics_consistency_verified":true,"model_accepted":false,"scientific_validity_established":false}),
            "fixed numerical checker does not bind exact inputs and outputs",
        )?;
    }

    require(
        worker_names
            == ["evaluation".to_owned(), "predictions".to_owned()]
                .into_iter()
                .collect(),
        "development output slots differ",
    )?;
    for row in manifest["outputs"].as_array().unwrap() {
        let name = string(row, "name")?;
        let (path, media) = if name == "evaluation" {
            ("evaluation.json", "application/json")
        } else {
            ("predictions.npz", "application/x-npz")
        };
        require(
            row["path"] == path && row["media_type"] == media && row["visibility"] == "development",
            "development output classification differs",
        )?;
    }
    let report = scientific(output(&outputs, "evaluation")?)?;
    fields(
        &report,
        &[
            "backend",
            "model_tensor_digest",
            "data_digest",
            "split",
            "dtype",
            "metrics",
            "world_count",
            "valid_post_edit_scalars",
            "limitations",
        ],
    )?;
    let summary = &manifest["summary"];
    fields(
        summary,
        &[
            "model_tensor_digest",
            "data_digest",
            "split",
            "dtype",
            "metrics",
        ],
    )?;
    for k in [
        "model_tensor_digest",
        "data_digest",
        "split",
        "dtype",
        "metrics",
    ] {
        require(
            summary[k] == report[k],
            "evaluation report and summary differ",
        )?;
    }
    require(
        report["backend"] == tiny::BACKEND
            && report["split"] == "dev"
            && report["dtype"] == "float64"
            && report["data_digest"] == request.parameters["evaluation_identity"]
            && report["limitations"] == json!(core::PRODUCER_LIMITATIONS),
        "development report identity differs",
    )?;
    fields(&report["metrics"], &core::METRICS)?;
    let mut metrics = BTreeMap::new();
    for k in core::METRICS {
        let value = &report["metrics"][k];
        // Integer lexical forms outside exact binary64 integer range cannot be
        // normalized without losing source information. Real producer uses f64.
        if let Some(n) = value.as_u64() {
            require(
                n <= 9_007_199_254_740_992,
                "metric integer exceeds exact binary64 range",
            )?;
        }
        if let Some(n) = value.as_i64() {
            require(
                n >= 0 && n <= 9_007_199_254_740_992,
                "metric integer exceeds exact binary64 range",
            )?;
        }
        metrics.insert(
            k.into(),
            core::metric_string(
                value
                    .as_f64()
                    .ok_or_else(|| invalid("metric must be finite binary64 number"))?,
            )?,
        );
    }
    let model_tensor_digest = digest(&report, "model_tensor_digest")?;
    let source = if let Some(binding) = &e.source_model {
        require(
            binding.tensor_digest == model_tensor_digest,
            "evaluation tensor identity differs from accepted model",
        )?;
        core::EvaluationSource::AcceptedModel {
            binding: binding.clone(),
        }
    } else {
        let checkpoint = inputs
            .get("parent_checkpoint")
            .ok_or_else(|| invalid("external parent checkpoint missing"))?
            .clone();
        let manifest = inputs
            .get("parent_manifest")
            .ok_or_else(|| invalid("external parent manifest missing"))?
            .clone();
        require(
            checkpoint.sha256 == core::PARENT_CHECKPOINT_SHA
                && manifest.sha256 == core::PARENT_MANIFEST_SHA,
            "unchanged parent is not pinned external root",
        )?;
        core::EvaluationSource::UnchangedParent {
            checkpoint,
            manifest,
            tensor_digest: model_tensor_digest.clone(),
        }
    };
    let mut limitations: Vec<String> = core::LIMITATIONS.iter().map(|s| (*s).into()).collect();
    let (version, profile, checker) = if draw.is_some() {
        limitations.push(core::prospective::LIMITATION.into());
        (2, core::prospective::PROFILE, core::prospective::CHECKER)
    } else {
        (1, core::PROFILE, core::CHECKER_PROFILE)
    };
    let evaluation = core::AcceptedEvaluationData {
        schema_version: version,
        evaluation_id: p.evaluation_id,
        acceptance_profile: profile.into(),
        backend: tiny::BACKEND.into(),
        investigation_id: e.scientific_owner()?.to_owned(),
        collection_id: p.collection_id,
        execution_id: e.execution_id,
        attempt_id: c.binding.attempt_id,
        operational_plan_sha256: e.plan_sha256,
        specification_sha256: e.specification_sha256,
        instrument_sha256: e.instrument_sha256,
        request_sha256: e.request_sha256,
        adapter_release_sha256: instrument.adapter_release_sha256,
        source,
        model_tensor_digest,
        data: inputs
            .get("evaluation_data")
            .ok_or_else(|| invalid("development data input missing"))?
            .clone(),
        data_digest: digest(&report, "data_digest")?,
        split: "dev".into(),
        dtype: "float64".into(),
        report: artifact(output(&outputs, "evaluation")?),
        predictions: artifact(output(&outputs, "predictions")?),
        manifest: artifact(manifest_bytes),
        local_checker: artifact(output(&outputs, "local_checker")?),
        adapter_result: artifact(output(&outputs, "adapter_result")?),
        collection_receipt: artifact(&local_receipt_bytes),
        checker_profile: checker.into(),
        metric_profile: core::METRIC_PROFILE.into(),
        metrics,
        world_count: number(&report, "world_count")?,
        valid_post_edit_scalars: number(&report, "valid_post_edit_scalars")?,
        grant_bindings: e.grant_bindings,
        metrics_consistency_verified: true,
        scientific_validity_established: false,
        model_accepted: false,
        producer_limitations: core::PRODUCER_LIMITATIONS
            .iter()
            .map(|s| (*s).into())
            .collect(),
        limitations,
        prospective_draw: draw,
    };
    core::validate_accepted(&evaluation)?;
    Ok(evaluation)
}
impl EvaluationSnapshot {
    pub fn verify(self) -> Result<VerifiedEvaluationCommand, LabError> {
        let evidence = derive(&self.command, self.bindings, &self.artifacts,
            &self.archive_inputs, self.policy.as_ref())?;
        Ok(VerifiedEvaluationCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence,
        })
    }
}
impl Store {
    pub fn evaluation_admission(
        &self,
        command: &Envelope,
    ) -> Result<EvaluationAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(EvaluationAdmission::Retained(receipt));
        }
        let info = self.info()?;
        if command
            .expected_head
            .as_ref()
            .is_some_and(|h| h != &info.head)
        {
            return Err(LabError::Conflict("expected head changed".into()));
        }
        let bindings = core::capture(command, &SqlReader(&self.connection))?;
        crate::worker_gate::verify_accepted_collection(self, &bindings.collection)?;
        let archive_inputs = capture_collected_tiny_archive_inputs(&bindings.execution,
            &SqlReader(&self.connection), &self.artifacts, &self.private_archives)?;
        let policy = crate::models::retained_start_policy(&bindings.attempt, &SqlReader(&self.connection))?;
        Ok(EvaluationAdmission::Pending(EvaluationSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            archive_inputs,
            bindings,
            policy,
        }))
    }
    pub fn execute_evaluation(
        &mut self,
        verified: VerifiedEvaluationCommand,
    ) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "evaluation capability belongs to another store".into(),
            ));
        }
        self.execute_evaluation_bound(&verified.command, &verified.evidence)
    }
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    let bindings = core::capture(command, reader)?;
    let policy = crate::models::retained_start_policy(&bindings.attempt, reader)?;
    let archive_inputs = capture_collected_tiny_archive_inputs(&bindings.execution, reader, artifacts, archives)?;
    let evidence = derive(command, bindings, artifacts, &archive_inputs, policy.as_ref())?;
    core::decide(command, reader, &evidence)
}
