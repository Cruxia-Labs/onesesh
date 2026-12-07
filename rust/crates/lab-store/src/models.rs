//! Private qualification of exact collected tiny artifacts. This verifies a
//! retained fixed-checker result; it does not load tensors or rerun training.
use crate::{read_info, request_hash, storage, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use crate::execution::TinyArchiveInputs;
use lab_core::{execution, models as core, tiny, Envelope, LabError, StateReader};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub enum ModelAdmission {
    Retained(crate::Receipt),
    Pending(ModelSnapshot),
}
pub struct ModelSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    bindings: core::Bindings,
    archive_inputs: TinyArchiveInputs,
    operating_policy: Option<lab_core::operating_policy::Consumption>,
}
/// No public fields, deserializer or caller-supplied acceptance proof.
pub struct VerifiedModelCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    evidence: core::Evidence,
}
impl VerifiedModelCommand {
    pub fn release_sha256(&self) -> &str {
        &self.evidence.model.adapter_release_sha256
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
        .ok_or_else(|| invalid("tiny model string metadata missing"))
}
fn number(v: &Value, k: &str) -> Result<u64, LabError> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("tiny model integer metadata missing"))
}
fn digest(v: &Value, k: &str) -> Result<String, LabError> {
    let s = string(v, k)?;
    lab_core::validate_digest(&s)?;
    Ok(s)
}
fn artifact(bytes: &[u8]) -> core::ArtifactIdentity {
    core::ArtifactIdentity {
        sha256: sagrada_lab::sha256(bytes),
        size_bytes: bytes.len() as u64,
    }
}
fn fields(value: &Value, expected: &[&str]) -> Result<(), LabError> {
    let keys = value
        .as_object()
        .ok_or_else(|| invalid("tiny model expected object"))?
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    require(
        keys == expected.iter().copied().collect(),
        "tiny model metadata fields differ",
    )
}

// Original scientific bytes keep their SHA. This bounded finite/unique-key
// parser never re-encodes float-bearing bindings through the integer codec.
struct Finite(usize);
impl<'de> DeserializeSeed<'de> for Finite {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.0 > 64 {
            return Err(serde::de::Error::custom("model metadata depth"));
        }
        d.deserialize_any(FiniteVisitor(self.0))
    }
}
struct FiniteVisitor(usize);
impl<'de> Visitor<'de> for FiniteVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("bounded finite unique-key metadata")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("nonfinite metadata"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(x) = seq.next_element_seed(Finite(self.0 + 1))? {
            v.push(x);
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut v = serde_json::Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if v.contains_key(&k) {
                return Err(serde::de::Error::custom("duplicate metadata key"));
            }
            v.insert(k, map.next_value_seed(Finite(self.0 + 1))?);
        }
        Ok(Value::Object(v))
    }
}
pub(crate) fn scientific(bytes: &[u8]) -> Result<Value, LabError> {
    require(
        !bytes.is_empty() && bytes.len() <= 1024 * 1024,
        "tiny model metadata byte bound",
    )?;
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    decoder.disable_recursion_limit();
    let value = Finite(0)
        .deserialize(&mut decoder)
        .map_err(|_| invalid("tiny model metadata JSON invalid"))?;
    decoder
        .end()
        .map_err(|_| invalid("tiny model metadata trailing bytes"))?;
    Ok(value)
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
    operating_policy: Option<&lab_core::operating_policy::Consumption>,
) -> Result<core::Evidence, LabError> {
    let p = core::request(command)?;
    let c = crate::worker_gate::collection_view(&bindings.collection)?;
    let remote = bindings.collection.kind == "remote_tiny_collection";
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
        serde_json::from_value(bindings.execution.data.clone()).map_err(storage)?;
    let instrument =
        tiny::decode_instrument(&artifacts.read(&e.instrument_sha256).map_err(storage)?)?;
    tiny::validate_grants(&instrument, &e.grant_bindings)?;
    let raw_request = artifacts.read(&e.request_sha256).map_err(storage)?;
    let request = tiny::validate_request(&instrument, &raw_request)?;
    if let Some(source) = &e.source_model {
        verify_source_input(source, &instrument, &request, artifacts, archive_inputs)?;
    }
    require(
        request.operation != "evaluate",
        "evaluation cannot be adopted as a checkpoint",
    )?;
    artifacts.read(&e.specification_sha256).map_err(storage)?;
    let mut inputs = BTreeMap::new();
    for input in &instrument.inputs {
        let ordinary;
        let bytes = if let Some(archived) = archive_inputs.get(&input.role) {
            archived.as_slice()
        } else {
            ordinary = artifacts.read(&input.artifact_sha256).map_err(storage)?;
            ordinary.as_slice()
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
    let local_receipt = integer(&artifacts.read(&c.binding.receipt_sha256).map_err(storage)?)?;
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
            }),
        "tiny adapter provenance is not qualified structural completion",
    )?;
    for flag in [
        "child_started",
        "child_reaped",
        "checker_started",
        "checker_reaped",
        "structural_load_verified",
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
    if let Some(policy) = operating_policy {
        execution_binding["operating_policy_sha256"] = json!(policy.policy_sha256);
    }
    require(
        adapter["execution_binding"] == execution_binding,
        "tiny adapter execution binding differs",
    )?;
    let manifest_bytes = output(&outputs, "manifest")?;
    let manifest = scientific(manifest_bytes)?;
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
    require(
        checker
            == json!({"schema_version":1,"kind":"tiny_local_structure_v1","request_sha256":e.request_sha256,
        "manifest_sha256":sagrada_lab::sha256(manifest_bytes),"input_sha256":input_hashes,"output_sha256":output_hashes,
        "structural_load_verified":true,"evaluation_binding_verified":false,"model_accepted":false,"scientific_validity_established":false}),
        "fixed numerical checker does not bind exact inputs and outputs",
    )?;

    let binding_bytes = output(&outputs, "binding")?;
    let binding = scientific(binding_bytes)?;
    let training = scientific(output(&outputs, "training")?)?;
    let summary = &manifest["summary"];
    require(
        binding["schema_version"] == 1
            && binding["backend"] == tiny::BACKEND
            && summary["binding_digest"] == sagrada_lab::sha256(binding_bytes)
            && summary["runtime_digest"] == binding["runtime_digest"]
            && summary["optimizer_policy"] == binding["optimizer_policy"]
            && binding["training_data_digest"] == request.parameters["training_identity"],
        "tiny numerical binding identity differs",
    )?;
    let final_boundary = number(summary, "completed_updates")?;
    require(
        final_boundary <= 4096
            && summary["checkpoint_name"] == format!("checkpoint_{final_boundary}")
            && training["completed_updates"] == final_boundary
            && training["sampler_cursor"] == summary["sampler_cursor"]
            && training["updates_in_request"] == request.parameters["updates"]
            && summary["updates_in_request"] == request.parameters["updates"],
        "tiny final update summary differs",
    )?;
    let checkpoint_boundary = core::checkpoint_boundary(&p.checkpoint_slot)?;
    let sampler_start = number(&binding, "sampler_start_cursor")?;
    let sampler_cursor = sampler_start
        .checked_add(checkpoint_boundary * 64)
        .ok_or_else(|| invalid("tiny sampler bound overflow"))?;
    require(
        summary["sampler_cursor"]
            == sampler_start
                .checked_add(final_boundary * 64)
                .ok_or_else(|| invalid("tiny sampler bound overflow"))?
            && checkpoint_boundary <= final_boundary
            && number(&binding, "batch_size")? == 64,
        "tiny sampler boundary differs",
    )?;
    let checkpoint = output(&outputs, &p.checkpoint_slot)?;
    let receipt_slot = format!("load_receipt_{checkpoint_boundary}");
    let load_bytes = output(&outputs, &receipt_slot)?;
    let load = integer(load_bytes)?;
    let tensor_digest = digest(&load, "tensor_digest")?;
    require(
        load == json!({"schema_version":1,"verified":true,"backend":tiny::BACKEND,"tensor_digest":tensor_digest,
        "runtime_digest":binding["runtime_digest"],"payload_sha256":sagrada_lab::sha256(checkpoint)}),
        "checkpoint load receipt differs",
    )?;
    if checkpoint_boundary == final_boundary {
        require(
            summary["model_tensor_digest"] == tensor_digest,
            "final model tensor digest differs",
        )?;
    }

    let source_role = if request.operation == "initialize" {
        "parent_checkpoint"
    } else {
        "checkpoint"
    };
    let source_input = inputs
        .get(source_role)
        .ok_or_else(|| invalid("tiny parent input unavailable"))?;
    let relationship = match request.operation.as_str() {
        "initialize" => "initialization_asset",
        "train" => "continuation_source",
        "fork" => "reset_source",
        _ => return Err(invalid("not a tiny training operation")),
    };
    if request.operation == "train" {
        require(
            binding == request.parameters["expected_binding"],
            "tiny continuation binding differs",
        )?;
    } else {
        for field in ["plan_digest", "intervention_id", "parent_model_id"] {
            require(
                binding[field] == request.parameters[field],
                "tiny new intervention binding differs",
            )?;
        }
        require(
            binding["parent_checkpoint_sha256"] == source_input.sha256,
            "tiny parent checkpoint binding differs",
        )?;
    }
    if let Some(source) = &e.source_model {
        match request.operation.as_str() {
            "train" => require(
                checkpoint_boundary > source.completed_updates
                    && final_boundary
                        == source.completed_updates + number(&request.parameters, "updates")?,
                "accepted continuation boundary differs from frozen parent",
            )?,
            "fork" => require(
                binding["optimizer_policy"] == "reset_for_new_intervention"
                    && binding["max_updates"] == 8
                    && binding["parent_completed_updates"] == 2048
                    && binding["sampler_start_cursor"] == source.sampler_cursor
                    && binding["parent_checkpoint_sha256"] == source.checkpoint.sha256
                    && binding["parent_tensor_digest"] == source.tensor_digest
                    && binding["learning_rate"] == request.parameters["learning_rate"]
                    && final_boundary == number(&request.parameters, "updates")?,
                "accepted reset contract differs from frozen parent",
            )?,
            _ => {
                return Err(invalid(
                    "accepted registry source requires train or fork operation",
                ))
            }
        }
    }
    let model = core::AcceptedModelData {
        schema_version: if e.source_model.is_some() { 2 } else { 1 },
        model_id: p.model_id,
        acceptance_profile: if e.source_model.is_some() {
            core::LINEAGE_PROFILE
        } else {
            core::PROFILE
        }
        .into(),
        backend: tiny::BACKEND.into(),
        investigation_id: e.scientific_owner()?.to_owned(),
        collection_id: p.collection_id,
        execution_id: e.execution_id,
        attempt_id: c.binding.attempt_id,
        checkpoint_slot: p.checkpoint_slot,
        checkpoint: artifact(checkpoint),
        binding: artifact(binding_bytes),
        load_receipt: artifact(load_bytes),
        manifest: artifact(manifest_bytes),
        local_checker: artifact(output(&outputs, "local_checker")?),
        adapter_result: artifact(output(&outputs, "adapter_result")?),
        collection_receipt_sha256: c.binding.receipt_sha256,
        specification_sha256: e.specification_sha256,
        instrument_sha256: e.instrument_sha256,
        request_sha256: e.request_sha256,
        adapter_release_sha256: instrument.adapter_release_sha256,
        structural_checker_profile: "tiny_local_structure_v1".into(),
        operational_plan_sha256: e.plan_sha256,
        numerical_plan_digest: digest(&binding, "plan_digest")?,
        intervention_id: string(&binding, "intervention_id")?,
        parent_model_label: string(&binding, "parent_model_id")?,
        source: core::ParentContentReference {
            relationship: relationship.into(),
            checkpoint_sha256: source_input.sha256.clone(),
            manifest_sha256: inputs.get("parent_manifest").map(|v| v.sha256.clone()),
            registry_edge_established: e.source_model.is_some(),
        },
        source_model: e.source_model.clone(),
        ancestor_checkpoint_sha256: digest(&binding, "parent_checkpoint_sha256")?,
        ancestor_manifest_sha256: binding
            .get("parent_manifest_sha256")
            .map(|_| digest(&binding, "parent_manifest_sha256"))
            .transpose()?,
        parent_tensor_digest: digest(&binding, "parent_tensor_digest")?,
        arm: string(&binding, "arm")?,
        tensor_digest,
        layout_digest: digest(&binding, "layout_digest")?,
        frozen_representation_digest: digest(&binding, "frozen_representation_digest")?,
        runtime_digest: digest(&binding, "runtime_digest")?,
        training_data: inputs
            .get("training_data")
            .ok_or_else(|| invalid("tiny training input unavailable"))?
            .clone(),
        training_data_digest: digest(&binding, "training_data_digest")?,
        completed_updates: checkpoint_boundary,
        sampler_cursor,
        sampler_start_cursor: sampler_start,
        batch_size: 64,
        optimizer_policy: string(&binding, "optimizer_policy")?,
        optimizer_algorithm: string(&binding["optimizer"], "type")?,
        used_rngs: vec![
            "torch_cpu_head_initialization".into(),
            "torch_cpu_dedicated_sampler".into(),
        ],
        grant_bindings: e.grant_bindings,
        scientific_claim: false,
        restart_equivalence_established: false,
        limitations: core::limitations(e.source_model.is_some()),
    };
    core::validate_accepted(&model)?;
    Ok(core::Evidence { bindings, model })
}

impl ModelSnapshot {
    pub fn verify(self) -> Result<VerifiedModelCommand, LabError> {
        let evidence = derive(&self.command, self.bindings, &self.artifacts, &self.archive_inputs, self.operating_policy.as_ref())?;
        Ok(VerifiedModelCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().to_path_buf(),
            evidence,
        })
    }
}
impl Store {
    pub fn model_admission(&self, command: &Envelope) -> Result<ModelAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            if receipt.request_hash != request_hash(command)? {
                return Err(LabError::Conflict(
                    "command ID already binds a different request".into(),
                ));
            }
            return Ok(ModelAdmission::Retained(receipt));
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
        let archive_inputs = capture_archive_inputs(
            &bindings, &SqlReader(&self.connection), &self.artifacts, &self.private_archives,
        )?;
        let operating_policy = retained_start_policy(&bindings.attempt, &SqlReader(&self.connection))?;
        Ok(ModelAdmission::Pending(ModelSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            bindings,
            archive_inputs,
            operating_policy,
        }))
    }
    pub fn execute_model(
        &mut self,
        verified: VerifiedModelCommand,
    ) -> Result<crate::Receipt, LabError> {
        if read_info(&self.connection)?.generation != verified.generation
            || self.artifacts.root() != verified.artifact_root
        {
            return Err(LabError::Conflict(
                "model capability belongs to another store".into(),
            ));
        }
        self.execute_model_bound(&verified.command, &verified.evidence)
    }
}
pub(crate) fn retained_start_policy(
    attempt_entity: &lab_core::Entity,
    reader: &impl StateReader,
) -> Result<Option<lab_core::operating_policy::Consumption>, LabError> {
    let attempt: execution::AttemptData =
        serde_json::from_value(attempt_entity.data.clone()).map_err(storage)?;
    lab_core::operating_policy::consumed(reader, &attempt.attempt_id)
}

fn capture_archive_inputs(
    bindings: &core::Bindings,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<TinyArchiveInputs, LabError> {
    crate::execution::capture_collected_tiny_archive_inputs(&bindings.execution, reader, artifacts, archives)
}

pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    let bindings = core::capture(command, reader)?;
    let archive_inputs = capture_archive_inputs(&bindings, reader, artifacts, archives)?;
    let policy = retained_start_policy(&bindings.attempt, reader)?;
    let evidence = derive(command, bindings, artifacts, &archive_inputs, policy.as_ref())?;
    core::decide(command, reader, &evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scientific_metadata_retains_float_bytes_and_rejects_duplicate_keys() {
        let raw = br#"{"learning_rate":0.001,"nested":{"x":1}}"#;
        assert_eq!(scientific(raw).unwrap()["learning_rate"], 0.001);
        assert!(scientific(br#"{"learning_rate":0.001,"learning_rate":0.0005}"#).is_err());
        assert!(scientific(br#"{"value":1e999}"#).is_err());
        assert!(scientific(br#"{"value":NaN}"#).is_err());
        assert!(integer(raw).is_err());
    }
}

/// Verify exact accepted input bytes and the unchanged numerical operation
/// before any execution can reserve/start. No tensor deserialization or model
/// quality claim occurs here; the fixed numerical worker retains those duties.
pub(crate) fn verify_source_input(
    source: &core::SourceModelBinding,
    instrument: &tiny::TinyInstrument,
    request: &tiny::RequestInfo,
    artifacts: &ArtifactStore,
    archive_inputs: &TinyArchiveInputs,
) -> Result<(), LabError> {
    core::validate_source_binding(source)?;
    require(
        matches!(request.operation.as_str(), "train" | "fork" | "evaluate"),
        "accepted source model cannot label external-root initialization",
    )?;
    let input = |role: &str| {
        instrument
            .inputs
            .iter()
            .find(|input| input.role == role)
            .ok_or_else(|| invalid("accepted source input role missing"))
    };
    for (role, identity) in [
        ("checkpoint", &source.checkpoint),
        ("training_data", &source.training_data),
    ] {
        let supplied = input(role)?;
        require(
            supplied.artifact_sha256 == identity.sha256
                && supplied.size_bytes == identity.size_bytes,
            "operation changed accepted checkpoint or training data",
        )?;
        let size = if let Some(raw) = archive_inputs.get(role) {
            require(sagrada_lab::sha256(raw) == identity.sha256, "accepted archived source digest differs")?;
            raw.len()
        } else {
            artifacts.read(&identity.sha256).map_err(storage)?.len()
        };
        require(size as u64 == identity.size_bytes, "accepted source artifact size differs")?;
    }
    let binding_bytes = artifacts.read(&source.binding.sha256).map_err(storage)?;
    require(
        binding_bytes.len() as u64 == source.binding.size_bytes,
        "accepted source binding size differs",
    )?;
    let binding = scientific(&binding_bytes)?;
    require(
        binding == request.parameters["expected_binding"],
        "request does not carry complete accepted source binding",
    )?;
    require(
        binding["backend"] == source.backend
            && binding["arm"] == source.arm
            && binding["runtime_digest"] == source.runtime_digest
            && binding["layout_digest"] == source.layout_digest
            && binding["frozen_representation_digest"] == source.frozen_representation_digest
            && binding["training_data_digest"] == source.training_data_digest
            && request.parameters["training_identity"] == source.training_data_digest
            && binding["plan_digest"] == source.numerical_plan_digest
            && binding["intervention_id"] == source.intervention_id
            && binding["parent_model_id"] == source.parent_model_label
            && binding["optimizer_policy"] == source.optimizer_policy
            && binding["batch_size"] == 64
            && binding["sampler_start_cursor"] == source.sampler_start_cursor,
        "accepted source metadata disagrees with its bound artifact",
    )?;
    let max_updates = number(&binding, "max_updates")?;
    require(
        (source.optimizer_policy == "continue"
            && max_updates == 4096
            && source.sampler_start_cursor == 0)
            || (source.optimizer_policy == "reset_for_new_intervention"
                && max_updates == 8
                && source.sampler_start_cursor == 2048 * 64),
        "accepted source numerical profile differs",
    )?;
    match request.operation.as_str() {
        "train" => {
            let updates = number(&request.parameters, "updates")?;
            require(
                updates > 0
                    && source
                        .completed_updates
                        .checked_add(updates)
                        .is_some_and(|end| end <= max_updates),
                "continuation exceeds accepted source remaining updates",
            )?;
        }
        "fork" => {
            let updates = number(&request.parameters, "updates")?;
            let rate = request.parameters["learning_rate"]
                .as_f64()
                .ok_or_else(|| invalid("reset learning rate missing"))?;
            require(
                source.completed_updates == 2048
                    && source.optimizer_policy == "continue"
                    && updates <= 8
                    && (rate == 0.001 || rate == 0.0005),
                "reset requires original update2048 source and bounded eight-update intervention",
            )?;
            for field in ["plan_digest", "intervention_id", "parent_model_id"] {
                require(
                    request.parameters[field].is_string()
                        && !request.parameters[field].as_str().unwrap().is_empty()
                        && request.parameters[field] != binding[field],
                    "reset requires distinct bound plan, intervention and parent label",
                )?;
            }
            digest(&request.parameters, "plan_digest")?;
        }
        "evaluate" => require(
            request.parameters["evaluation_name"] == "dev",
            "accepted-model discovery evaluation requires fresh development data",
        )?,
        _ => unreachable!(),
    }
    Ok(())
}
