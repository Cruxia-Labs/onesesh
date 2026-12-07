//! Explicit structural acceptance of a checkpoint already collected by the
//! qualified tiny runtime. No execution, grant or scientific authority arises.
use super::*;
use crate::execution::{self, AttemptStatus, LocalOutcome, ResourceClass};
use crate::science::{self, GrantBinding};

pub const PROFILE: &str = "tiny_structural_load_v1";
pub const LINEAGE_PROFILE: &str = "tiny_structural_lineage_v2";
pub const LIMITATIONS: [&str; 6] = [
    "Structural load acceptance does not establish scientific gain.",
    "Checkpoint bytes bind complete optimizer and used RNG state; no component-state digests are asserted.",
    "Optimizer trajectory and uninterrupted/restarted equivalence are not established.",
    "Parent labels and content references do not establish an accepted-model registry edge.",
    "Operational and numerical plans are distinct retained identities.",
    "No artifact exposure grant, dispatch authority or automatic delivery is created.",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelRequest {
    pub model_id: String,
    pub collection_id: String,
    pub checkpoint_slot: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub collection: Entity,
    pub execution: Entity,
    pub attempt: Entity,
    pub grant_bindings: Vec<GrantBinding>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity {
    pub sha256: String,
    pub size_bytes: u64,
}
/// Immutable accepted-model input identity. Current input grants authorize
/// reuse independently of the historical grants used to train this model.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceModelBinding {
    pub schema_version: u32,
    pub model_id: String,
    pub model_version: u64,
    pub source_key: String,
    pub source_version: u64,
    pub backend: String,
    pub arm: String,
    pub checkpoint: ArtifactIdentity,
    pub binding: ArtifactIdentity,
    pub manifest: ArtifactIdentity,
    pub training_data: ArtifactIdentity,
    pub training_data_digest: String,
    pub tensor_digest: String,
    pub layout_digest: String,
    pub frozen_representation_digest: String,
    pub runtime_digest: String,
    pub numerical_plan_digest: String,
    pub intervention_id: String,
    pub parent_model_label: String,
    pub completed_updates: u64,
    pub sampler_cursor: u64,
    pub sampler_start_cursor: u64,
    pub optimizer_policy: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParentContentReference {
    pub relationship: String,
    pub checkpoint_sha256: String,
    pub manifest_sha256: Option<String>,
    pub registry_edge_established: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcceptedModelData {
    pub schema_version: u32,
    pub model_id: String,
    pub acceptance_profile: String,
    pub backend: String,
    pub investigation_id: String,
    pub collection_id: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub checkpoint_slot: String,
    pub checkpoint: ArtifactIdentity,
    pub binding: ArtifactIdentity,
    pub load_receipt: ArtifactIdentity,
    pub manifest: ArtifactIdentity,
    pub local_checker: ArtifactIdentity,
    pub adapter_result: ArtifactIdentity,
    pub collection_receipt_sha256: String,
    pub specification_sha256: String,
    pub instrument_sha256: String,
    pub request_sha256: String,
    pub adapter_release_sha256: String,
    pub structural_checker_profile: String,
    pub operational_plan_sha256: String,
    pub numerical_plan_digest: String,
    pub intervention_id: String,
    pub parent_model_label: String,
    pub source: ParentContentReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_model: Option<SourceModelBinding>,
    pub ancestor_checkpoint_sha256: String,
    pub ancestor_manifest_sha256: Option<String>,
    pub parent_tensor_digest: String,
    pub arm: String,
    pub tensor_digest: String,
    pub layout_digest: String,
    pub frozen_representation_digest: String,
    pub runtime_digest: String,
    pub training_data: ArtifactIdentity,
    pub training_data_digest: String,
    pub completed_updates: u64,
    pub sampler_cursor: u64,
    pub sampler_start_cursor: u64,
    pub batch_size: u64,
    pub optimizer_policy: String,
    pub optimizer_algorithm: String,
    pub used_rngs: Vec<String>,
    pub grant_bindings: Vec<GrantBinding>,
    pub scientific_claim: bool,
    pub restart_equivalence_established: bool,
    pub limitations: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelSourceData {
    pub model_id: String,
    pub collection_id: String,
    pub checkpoint_slot: String,
    pub checkpoint_sha256: String,
}
/// This is a pure-reducer input. The Store capability is opaque and derives it
/// from owned artifacts, never from a caller's serialized evidence.
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub bindings: Bindings,
    pub model: AcceptedModelData,
}

pub fn is_command(kind: &str) -> bool {
    kind == "model.accept_tiny"
}
pub fn checkpoint_boundary(slot: &str) -> Result<u64, LabError> {
    let digits = slot
        .strip_prefix("checkpoint_")
        .ok_or_else(|| invalid("expected tiny checkpoint slot"))?;
    let value = digits
        .parse::<u64>()
        .map_err(|_| invalid("invalid tiny checkpoint boundary"))?;
    if value > 4096 || value.to_string() != digits {
        return Err(invalid("invalid tiny checkpoint boundary"));
    }
    Ok(value)
}
pub fn request(command: &Envelope) -> Result<ModelRequest, LabError> {
    if !is_command(&command.command_type) {
        return Err(invalid("unsupported model command"));
    }
    let p: ModelRequest = payload(&command.payload)?;
    validate_id(&p.model_id)?;
    validate_id(&p.collection_id)?;
    checkpoint_boundary(&p.checkpoint_slot)?;
    Ok(p)
}
pub fn validate(command: &Envelope) -> Result<(), LabError> {
    request(command).map(|_| ())
}
pub fn source_key(collection_id: &str, checkpoint_slot: &str) -> String {
    key(
        "model_source",
        &format!(
            "{:x}",
            Sha256::digest(format!("{collection_id}\0{checkpoint_slot}").as_bytes())
        ),
    )
}

pub fn capture(command: &Envelope, reader: &impl StateReader) -> Result<Bindings, LabError> {
    let p = request(command)?;
    for (id, expected) in &command.preconditions {
        let actual = read(reader, id)?.map_or(0, |e| e.version);
        if actual != *expected {
            return Err(conflict("model entity version changed"));
        }
    }
    let model_key = key("accepted_model", &p.model_id);
    let source_key = source_key(&p.collection_id, &p.checkpoint_slot);
    for id in [&model_key, &source_key] {
        require_precondition(command, id)?;
        absent(reader, id)?;
    }
    let (collection, c) = execution::owned_collection(reader, &p.collection_id)?;
    let (execution, e) = execution::execution(reader, &c.binding.execution_id)?;
    let investigation_id = e.scientific_owner()?;
    let (attempt, a) = execution::attempt(reader, &c.binding.attempt_id)?;
    for entity in [&collection, &execution, &attempt] {
        require_precondition(command, &entity.key)?;
    }
    if collection.version != 1
        || c.binding.outcome != LocalOutcome::Completed
        || a.status != AttemptStatus::Completed
        || a.collection_id.as_deref() != Some(p.collection_id.as_str())
        || a.execution_id != e.execution_id
        || e.current_attempt_id != a.attempt_id
        || e.hard_conflict
        || e.resource_class != ResourceClass::Cpu
        || c.binding.specification_sha256 != e.specification_sha256
        || c.binding.instrument_sha256 != e.instrument_sha256
        || c.binding.request_sha256 != e.request_sha256
        || c.binding.worker_id != a.worker_id.clone().unwrap_or_default()
        || a.consumption_command_id.as_deref() != Some(c.binding.consumption_command_id.as_str())
        || !c
            .binding
            .outputs
            .iter()
            .any(|o| o.slot == p.checkpoint_slot)
    {
        return Err(conflict(
            "model requires an exact completed nonconflicting tiny collection",
        ));
    }
    if let Some(source) = &e.source_model {
        check_source_binding(reader, source)?;
    }
    for binding in &e.grant_bindings {
        if let Some((entity, grant)) = crate::tiny_input_grant::get(reader, &binding.grant_id)? {
            require_precondition(command, &entity.key)?;
            if entity.version != binding.version
                || !grant.active
                || grant.investigation_id != investigation_id
                || grant.instrument_sha256 != e.instrument_sha256
                || grant.input.artifact_sha256 != binding.artifact_sha256
                || read(reader, &key("scientific_grant", &binding.grant_id))?.is_some()
            {
                return Err(conflict("model adoption private input grant changed or is ambiguous"));
            }
            continue;
        }
        let (grant, data) = science::scientific_grant(reader, &binding.grant_id)?;
        require_precondition(command, &grant.key)?;
        if grant.version != binding.version
            || !data.active
            || data.investigation_id != investigation_id
            || data.artifact_sha256 != binding.artifact_sha256
        {
            return Err(conflict(
                "model adoption source grant changed or was revoked",
            ));
        }
    }
    Ok(Bindings {
        collection,
        execution,
        attempt,
        grant_bindings: e.grant_bindings,
    })
}

pub fn validate_accepted(data: &AcceptedModelData) -> Result<(), LabError> {
    validate_id(&data.model_id)?;
    validate_id(&data.investigation_id)?;
    validate_id(&data.collection_id)?;
    validate_id(&data.execution_id)?;
    validate_id(&data.attempt_id)?;
    let boundary = checkpoint_boundary(&data.checkpoint_slot)?;
    if !((data.source_model.is_none()
        && data.schema_version == 1
        && data.acceptance_profile == PROFILE)
        || (data.source_model.is_some()
            && data.schema_version == 2
            && data.acceptance_profile == LINEAGE_PROFILE))
        || data.backend != tiny::BACKEND
        || data.structural_checker_profile != "tiny_local_structure_v1"
        || data.scientific_claim
        || data.restart_equivalence_established
        || data.source.registry_edge_established != data.source_model.is_some()
        || !matches!(data.arm.as_str(), "residual" | "dense")
        || data.completed_updates != boundary
        || data.batch_size != 64
        || data.optimizer_algorithm != "Adam"
        || !matches!(
            data.optimizer_policy.as_str(),
            "continue" | "reset_for_new_intervention"
        )
        || (data.optimizer_policy == "continue" && data.sampler_start_cursor != 0)
        || (data.optimizer_policy == "reset_for_new_intervention"
            && (data.completed_updates > 8 || data.sampler_start_cursor != 2048 * 64))
        || data.sampler_start_cursor.checked_add(boundary * 64) != Some(data.sampler_cursor)
        || data.used_rngs
            != [
                "torch_cpu_head_initialization",
                "torch_cpu_dedicated_sampler",
            ]
        || data.limitations != limitations(data.source_model.is_some())
        || !matches!(
            data.source.relationship.as_str(),
            "initialization_asset" | "continuation_source" | "reset_source"
        )
    {
        return Err(invalid("accepted model exceeds its structural profile"));
    }
    if let Some(source) = &data.source_model {
        validate_source_binding(source)?;
        if source.checkpoint.sha256 != data.source.checkpoint_sha256
            || source.backend != data.backend
            || source.arm != data.arm
            || source.runtime_digest != data.runtime_digest
            || source.layout_digest != data.layout_digest
            || source.frozen_representation_digest != data.frozen_representation_digest
            || source.training_data != data.training_data
            || source.training_data_digest != data.training_data_digest
            || data.source.relationship == "initialization_asset"
        {
            return Err(invalid("accepted model registry source differs"));
        }
    }
    for object in [
        &data.checkpoint,
        &data.binding,
        &data.load_receipt,
        &data.manifest,
        &data.local_checker,
        &data.adapter_result,
        &data.training_data,
    ] {
        validate_digest(&object.sha256)?;
        if object.size_bytes == 0 || object.size_bytes > tiny::MAX_ARTIFACT_BYTES {
            return Err(invalid("model artifact byte bound"));
        }
    }
    for hash in [
        &data.collection_receipt_sha256,
        &data.specification_sha256,
        &data.instrument_sha256,
        &data.request_sha256,
        &data.adapter_release_sha256,
        &data.operational_plan_sha256,
        &data.numerical_plan_digest,
        &data.source.checkpoint_sha256,
        &data.ancestor_checkpoint_sha256,
        &data.parent_tensor_digest,
        &data.tensor_digest,
        &data.layout_digest,
        &data.frozen_representation_digest,
        &data.runtime_digest,
        &data.training_data_digest,
    ] {
        validate_digest(hash)?;
    }
    for hash in [&data.source.manifest_sha256, &data.ancestor_manifest_sha256]
        .into_iter()
        .flatten()
    {
        validate_digest(hash)?;
    }
    if data.intervention_id.is_empty()
        || data.parent_model_label.is_empty()
        || data.intervention_id.len() > 200
        || data.parent_model_label.len() > 200
        || data.grant_bindings.len() > science::MAX_GRANTS
    {
        return Err(invalid("model metadata bounds"));
    }
    let mut ids = BTreeSet::new();
    for grant in &data.grant_bindings {
        validate_id(&grant.grant_id)?;
        validate_digest(&grant.artifact_sha256)?;
        if grant.version == 0 || grant.version > i64::MAX as u64 || !ids.insert(&grant.grant_id) {
            return Err(invalid("model grant binding invalid"));
        }
    }
    Ok(())
}

pub fn limitations(bound: bool) -> Vec<String> {
    LIMITATIONS.iter().map(|line|if bound && line.starts_with("Parent labels") {
        "Registry lineage binds the accepted input model; labels alone do not establish ancestry.".into()
    }else{(*line).into()}).collect()
}
pub fn validate_source_binding(source: &SourceModelBinding) -> Result<(), LabError> {
    validate_id(&source.model_id)?;
    validate_entity_key(&source.source_key)?;
    if source.schema_version != 1
        || source.model_version != 1
        || source.source_version != 1
        || !source.source_key.starts_with("model_source:")
        || source.backend != tiny::BACKEND
        || !matches!(source.arm.as_str(), "dense" | "residual")
        || source.completed_updates > 4096
        || !matches!(
            source.optimizer_policy.as_str(),
            "continue" | "reset_for_new_intervention"
        )
    {
        return Err(invalid("invalid accepted source model binding"));
    }
    for object in [
        &source.checkpoint,
        &source.binding,
        &source.manifest,
        &source.training_data,
    ] {
        validate_digest(&object.sha256)?;
        if object.size_bytes == 0 || object.size_bytes > tiny::MAX_ARTIFACT_BYTES {
            return Err(invalid("source model artifact bounds"));
        }
    }
    for hash in [
        &source.training_data_digest,
        &source.tensor_digest,
        &source.layout_digest,
        &source.frozen_representation_digest,
        &source.runtime_digest,
        &source.numerical_plan_digest,
    ] {
        validate_digest(hash)?;
    }
    if source
        .sampler_start_cursor
        .checked_add(source.completed_updates * 64)
        != Some(source.sampler_cursor)
    {
        return Err(invalid("source model update boundary differs"));
    }
    Ok(())
}
pub fn capture_source_binding(
    reader: &impl StateReader,
    id: &str,
) -> Result<SourceModelBinding, LabError> {
    validate_id(id)?;
    let entity = required(reader, &key("accepted_model", id))?;
    let model: AcceptedModelData = parse_stored(&entity.data)?;
    validate_accepted(&model)?;
    if entity.version != 1 || model.model_id != id {
        return Err(corrupt("accepted model identity differs"));
    }
    let source_key = source_key(&model.collection_id, &model.checkpoint_slot);
    let origin = required(reader, &source_key)?;
    let source: ModelSourceData = parse_stored(&origin.data)?;
    if origin.version != 1
        || source.model_id != id
        || source.collection_id != model.collection_id
        || source.checkpoint_slot != model.checkpoint_slot
        || source.checkpoint_sha256 != model.checkpoint.sha256
    {
        return Err(corrupt("accepted source index differs"));
    }
    Ok(SourceModelBinding {
        schema_version: 1,
        model_id: id.into(),
        model_version: entity.version,
        source_key,
        source_version: origin.version,
        backend: model.backend,
        arm: model.arm,
        checkpoint: model.checkpoint,
        binding: model.binding,
        manifest: model.manifest,
        training_data: model.training_data,
        training_data_digest: model.training_data_digest,
        tensor_digest: model.tensor_digest,
        layout_digest: model.layout_digest,
        frozen_representation_digest: model.frozen_representation_digest,
        runtime_digest: model.runtime_digest,
        numerical_plan_digest: model.numerical_plan_digest,
        intervention_id: model.intervention_id,
        parent_model_label: model.parent_model_label,
        completed_updates: model.completed_updates,
        sampler_cursor: model.sampler_cursor,
        sampler_start_cursor: model.sampler_start_cursor,
        optimizer_policy: model.optimizer_policy,
    })
}
pub fn check_source_binding(
    reader: &impl StateReader,
    source: &SourceModelBinding,
) -> Result<(), LabError> {
    validate_source_binding(source)?;
    if capture_source_binding(reader, &source.model_id)? != *source {
        return Err(conflict("accepted input model binding changed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_accounting::{AttemptLedger, ExecutionLedger, Money, Status};

    #[derive(Clone, Default)]
    struct Memory(BTreeMap<String, Entity>);
    impl StateReader for Memory {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }
    fn hash(c: char) -> String { c.to_string().repeat(64) }

    // Pure reducer evidence only. Store/integration qualification must derive
    // the model through the actual retained checker/artifact/original joins.
    fn collected_model(remote: bool) -> (Memory, Envelope, Evidence) {
        let money = Money::new(100).unwrap();
        let ledger = ExecutionLedger::new("execution".into(), money, money, Money::ZERO,
            Status::Completed, vec![AttemptLedger::new("attempt".into(), money,
                Status::Completed, false, None).unwrap()], false, None).unwrap();
        let execution = execution::ExecutionData {
            execution_id: "execution".into(), investigation_id: Some("investigation".into()),
            scope_id: "scope".into(), scope_sha256: hash('a'), plan_sha256: hash('a'),
            budget_id: "budget".into(), specification_sha256: hash('a'), instrument_sha256: hash('a'),
            request_sha256: hash('a'), resource_class: ResourceClass::Cpu, reservation_nano_usd: money,
            first_attempt_id: "attempt".into(), current_attempt_id: "attempt".into(),
            first_collection_id: Some("collection".into()), hard_conflict: false, replication_of: None,
            grant_bindings: vec![], ledger, source_model: None, provisioning: None, admin_registry: None,
        };
        let binding = execution::LocalCollectionBinding {
            execution_id: "execution".into(), attempt_id: "attempt".into(), worker_id: "worker".into(),
            specification_sha256: hash('a'), instrument_sha256: hash('a'), request_sha256: hash('a'),
            consumption_command_id: "consume".into(), consumption_sequence: 1, receipt_sha256: hash('b'),
            outcome: LocalOutcome::Completed, outputs: vec![execution::OutputBinding {
                slot: "checkpoint_2".into(), artifact_sha256: hash('c'), size_bytes: 32,
            }], checker_sha256: if remote {
                format!("{:x}", Sha256::digest(crate::worker_gate::CHECKER_ID.as_bytes()))
            } else { hash('a') },
            cost_profile: if remote { crate::worker_gate::COST_PROFILE } else { execution::LOCAL_COST_PROFILE }.into(),
        };
        let collection = if remote {
            created("remote_tiny_collection", "collection", serde_json::to_value(crate::worker_gate::CollectionData {
                collection_id: "collection".into(), binding,
                preparation_id: "preparation".into(), worker_instance_id: "instance".into(),
                compute_nonce: hash('d'), qualification_profile: crate::worker_gate::FIXTURE_QUALIFICATION.into(),
                manifest: crate::remote::ObjectRef { sha256: hash('e'), size_bytes: 32 },
                numerical_report: crate::remote::ObjectRef { sha256: hash('f'), size_bytes: 32 },
            }).unwrap())
        } else {
            created("local_collection", "collection", serde_json::to_value(execution::LocalCollectionData {
                collection_id: "collection".into(), binding, model_acceptance: false, scientific_claim: false,
            }).unwrap())
        };
        let mut memory = Memory::default();
        for entity in [collection.clone(), created("execution", "execution", serde_json::to_value(execution).unwrap()),
            created("attempt", "attempt", serde_json::to_value(execution::AttemptData {
                attempt_id: "attempt".into(), execution_id: "execution".into(), status: AttemptStatus::Completed,
                worker_id: Some("worker".into()), consumption_command_id: Some("consume".into()),
                collection_id: Some("collection".into()), recovery_reason: None,
            }).unwrap())] {
            memory.0.insert(entity.key.clone(), entity);
        }
        let mut command = Envelope {
            schema_version: 2, command_id: "accept".into(), expected_head: None,
            preconditions: BTreeMap::from([(key("accepted_model", "model"), 0),
                (source_key("collection", "checkpoint_2"), 0)]),
            command_type: "model.accept_tiny".into(),
            payload: json!({"model_id":"model","collection_id":"collection","checkpoint_slot":"checkpoint_2"}),
        };
        for entity in memory.0.values() { command.preconditions.insert(entity.key.clone(), entity.version); }
        let object = json!({"sha256":hash('a'),"size_bytes":32});
        let mut model_fields = json!({
            "schema_version":1,"model_id":"model","acceptance_profile":PROFILE,"backend":tiny::BACKEND,
            "investigation_id":"investigation","collection_id":"collection","execution_id":"execution","attempt_id":"attempt",
            "checkpoint_slot":"checkpoint_2","checkpoint":{"sha256":hash('c'),"size_bytes":32},
            "binding":object,"load_receipt":object,"manifest":object,"local_checker":object,"adapter_result":object,
            "collection_receipt_sha256":hash('b'),"specification_sha256":hash('a'),"instrument_sha256":hash('a'),
            "request_sha256":hash('a'),"adapter_release_sha256":hash('a'),"structural_checker_profile":"tiny_local_structure_v1",
            "operational_plan_sha256":hash('a')
        }).as_object().unwrap().clone();
        model_fields.extend(json!({
            "numerical_plan_digest":hash('a'),"intervention_id":"generated",
            "parent_model_label":"synthetic-not-pinned-parent","source":{"relationship":"continuation_source",
                "checkpoint_sha256":hash('a'),"manifest_sha256":null,"registry_edge_established":false},
            "ancestor_checkpoint_sha256":hash('a'),"ancestor_manifest_sha256":null,"parent_tensor_digest":hash('a'),
            "arm":"residual","tensor_digest":hash('a'),"layout_digest":hash('a'),"frozen_representation_digest":hash('a'),
            "runtime_digest":hash('a')
        }).as_object().unwrap().clone());
        model_fields.extend(json!({
            "training_data":object,"training_data_digest":hash('a'),"completed_updates":2,
            "sampler_cursor":128,"sampler_start_cursor":0,"batch_size":64,"optimizer_policy":"continue","optimizer_algorithm":"Adam",
            "used_rngs":["torch_cpu_head_initialization","torch_cpu_dedicated_sampler"],"grant_bindings":[],
            "scientific_claim":false,"restart_equivalence_established":false,"limitations":limitations(false)
        }).as_object().unwrap().clone());
        let model: AcceptedModelData = serde_json::from_value(Value::Object(model_fields)).unwrap();
        validate_accepted(&model).unwrap();
        let evidence = Evidence { bindings: capture(&command, &memory).unwrap(), model };
        (memory, command, evidence)
    }

    #[test]
    fn model_decide_accepts_local_and_remote_owned_collection_shapes() {
        for remote in [false, true] {
            let (memory, command, evidence) = collected_model(remote);
            let before = memory.0.clone();
            if remote {
                assert!(serde_json::from_value::<execution::LocalCollectionData>(evidence.bindings.collection.data.clone()).is_err());
                assert_eq!(evidence.bindings.collection.kind, "remote_tiny_collection");
            }
            let transition = decide(&command, &memory, &evidence).unwrap();
            assert_eq!(transition.outcome["accepted"], true);
            let accepted = transition.writes.iter().find(|v| v.kind == "accepted_model").unwrap();
            assert_eq!(accepted.data["checkpoint"], json!({"sha256":hash('c'),"size_bytes":32}));
            assert_eq!(accepted.data["source"]["registry_edge_established"], false);
            assert!(transition.writes.iter().all(|v| !matches!(v.kind.as_str(), "execution" | "attempt" | "budget")));
            assert_eq!(memory.0, before);
        }
    }

    #[test]
    fn development_draw_checks_full_child_checkpoint_and_exact_training_request() {
        let (_, _, evidence) = collected_model(false);
        let mut model=evidence.model;
        let plan=investigator_tools::prediction::Plan{profile:investigator_tools::prediction::DRAW_PLAN_PROFILE.into(),
            parent_checkpoint_sha256:model.source.checkpoint_sha256.clone(),intervention_sha256:model.request_sha256.clone(),
            parent_execution_id:"p".into(),child_execution_id:"c".into(),metric:"post_edit_mse".into(),comparator:"child_vs_unchanged_parent".into(),
            registered_comparison:None};
        let check=|m:&AcceptedModelData| development_draw::check_child_lineage("investigation",&plan,m);
        assert!(check(&model).is_err());
        model.completed_updates=4096;
        check(&model).unwrap();
        for (field,value) in [("investigation_id","other"),("arm","dense"),("request_sha256",&hash('e')),
                              ("ancestor_checkpoint_sha256",&hash('f'))] {
            let mut wrong=to_value(&model).unwrap();wrong[field]=json!(value);
            assert!(check(&serde_json::from_value(wrong).unwrap()).is_err());
        }
        model.sampler_start_cursor=64;assert!(check(&model).is_err());
    }

    #[test]
    fn draw_accepts_registered_initial_checkpoint_and_its_direct_training_child() {
        check_registered_draw(None);
    }

    #[test]
    fn draw_v3_rechecks_both_registered_conditions_immediate_parent_release_and_request() {
        use investigator_tools::prediction::Condition;
        check_registered_draw(Some(Condition::Dense));
        check_registered_draw(Some(Condition::Residual));
    }

    fn check_registered_draw(condition: Option<investigator_tools::prediction::Condition>) {
        use investigator_tools::prediction as forecast;
        fn register(memory: &mut Memory, model: &AcceptedModelData) -> SourceModelBinding {
            let id = source_key(&model.collection_id, &model.checkpoint_slot);
            let source = ModelSourceData {
                model_id: model.model_id.clone(), collection_id: model.collection_id.clone(),
                checkpoint_slot: model.checkpoint_slot.clone(), checkpoint_sha256: model.checkpoint.sha256.clone(),
            };
            let index = Entity { key: id.clone(), kind: "model_source".into(), version: 1, data: to_value(&source).unwrap() };
            let entity = created("accepted_model", &model.model_id, to_value(model).unwrap());
            memory.0.insert(id, index);
            memory.0.insert(entity.key.clone(), entity);
            capture_source_binding(memory, &model.model_id).unwrap()
        }
        let (mut memory, _, evidence) = collected_model(false);
        let mut parent = evidence.model;
        if let Some(arm) = &condition {
            parent.arm = arm.as_str().into();
            parent.adapter_release_sha256 = activation::POLICY_TRAIN.into();
        }
        // Hosted initialization input, output checkpoint and train request are three distinct records.
        parent.source.relationship = "initialization_asset".into();
        parent.source.checkpoint_sha256 = "92ff35cb345c4655652a1bc6062669cd8e26d76a8290578346cb7d586c034ebd".into();
        parent.source.manifest_sha256 = Some("629875cdb2f82d8221af1dab396bc1600a05ad2204f58b05427590db2c6f5d74".into());
        parent.ancestor_manifest_sha256 = parent.source.manifest_sha256.clone();
        parent.ancestor_checkpoint_sha256 = parent.source.checkpoint_sha256.clone();
        parent.checkpoint.sha256 = "62cd03c1f17753af514cb639531a9116f966d31f279244343b57a479e8e36f02".into();
        parent.checkpoint_slot = "checkpoint_0".into();
        parent.completed_updates = 0;
        parent.sampler_cursor = 0;
        let parent_binding = register(&mut memory, &parent);
        let mut child = parent.clone();
        child.model_id = "trained".into();
        child.collection_id = "trained-collection".into();
        child.checkpoint_slot = "checkpoint_4096".into();
        child.completed_updates = 4096;
        child.sampler_cursor = child.completed_updates * 64;
        child.checkpoint.sha256 = hash('e');
        child.request_sha256 = "bd8bbd24ec9812ad5f0e011323cb35f06f75ddd62d5cab5131d66327b2b5cc6e".into();
        child.schema_version = 2;
        child.acceptance_profile = LINEAGE_PROFILE.into();
        child.limitations = limitations(true);
        child.source_model = Some(parent_binding.clone());
        child.source = ParentContentReference { relationship: "continuation_source".into(),
            checkpoint_sha256: parent.checkpoint.sha256.clone(), manifest_sha256: None, registry_edge_established: true };
        let mut plan = investigator_tools::prediction::Plan {
            profile: investigator_tools::prediction::DRAW_PLAN_PROFILE.into(),
            parent_checkpoint_sha256: parent.checkpoint.sha256.clone(), intervention_sha256: child.request_sha256.clone(),
            parent_execution_id: "p".into(), child_execution_id: "c".into(), metric: "post_edit_mse".into(),
            comparator: "child_vs_unchanged_parent".into(),
            registered_comparison: None,
        };
        if let Some(condition) = condition {
            plan.profile = forecast::REGISTERED_PLAN_PROFILE.into();
            plan.comparator = forecast::REGISTERED_COMPARATOR.into();
            plan.registered_comparison = Some(forecast::RegisteredComparison {
                condition, parent_model_id: parent.model_id.clone(),
                training_release_sha256: activation::POLICY_TRAIN.into(),
                evaluation_release_sha256: activation::POLICY_DRAW.into(),
            });
            let bytes = canonical_record_bytes(&to_value(&plan).unwrap()).unwrap();
            assert_eq!(forecast::Plan::from_bytes(&bytes).unwrap(), plan);
            child.operational_plan_sha256 = format!("{:x}", Sha256::digest(bytes));
        }
        let child_binding = register(&mut memory, &child);
        let check = |mem: &Memory, binding: &SourceModelBinding, is_child| {
            development_draw::check_evaluation_model(mem, "investigation", &plan, binding, is_child)
        };
        check(&memory, &parent_binding, false).unwrap();
        check(&memory, &child_binding, true).unwrap();
        assert!(check(&memory, &child_binding, false).is_err());
        assert!(check(&memory, &parent_binding, true).is_err());
        if let Some(registered) = &plan.registered_comparison {
            development_draw::check_prediction_parent(&memory, "investigation", &plan, registered).unwrap();
            assert!(development_draw::check_prediction_parent(&memory, "other", &plan, registered).is_err());
            assert!(development_draw::check_child_lineage("investigation", &plan, &child).is_err());
            for (id,field,value,is_child) in [
                (&child.model_id, "adapter_release_sha256", json!(activation::MIXED_TRAIN), true),
                (&parent.model_id, "adapter_release_sha256", json!(activation::MIXED_TRAIN), false),
                (&child.model_id, "operational_plan_sha256", json!(hash('3')), true),
                (&child.model_id, "completed_updates", json!(2048), true),
                (&child.model_id, "investigation_id", json!("elsewhere"), true),
            ] {
                let mut changed = memory.clone();
                changed.0.get_mut(&key("accepted_model", id)).unwrap().data[field] = value;
                assert!(check(&changed, if is_child { &child_binding } else { &parent_binding }, is_child).is_err(), "{field}");
            }
            let mut other = plan.clone();
            let other_registered = other.registered_comparison.as_mut().unwrap();
            other_registered.parent_model_id = "same-bytes-different-model".into();
            assert!(development_draw::check_evaluation_model(&memory, "investigation", &other, &parent_binding, false).is_err());
            let mut other = plan.clone();
            other.registered_comparison.as_mut().unwrap().condition = match registered.condition {
                forecast::Condition::Dense => forecast::Condition::Residual,
                forecast::Condition::Residual => forecast::Condition::Dense,
            };
            assert!(development_draw::check_evaluation_model(&memory, "investigation", &other, &parent_binding, false).is_err());
        }
        for field in ["ancestor_checkpoint_sha256", "ancestor_manifest_sha256", "parent_tensor_digest", "request_sha256"] {
            let mut changed = memory.clone();
            changed.0.get_mut(&key("accepted_model", "trained")).unwrap().data[field] = json!(hash('f'));
            assert!(check(&changed, &child_binding, true).is_err(), "{field}");
        }
        let mut forged = memory.clone();
        forged.0.get_mut(&key("accepted_model", "trained")).unwrap().data["ancestor_checkpoint_sha256"] =
            json!(plan.parent_checkpoint_sha256);
        assert!(check(&forged, &child_binding, true).is_err());
        memory.0.remove(&parent_binding.source_key);
        assert!(check(&memory, &child_binding, true).is_err());
    }

    #[test]
    fn remote_model_decide_keeps_current_entity_and_original_binding_guards() {
        let (memory, command, evidence) = collected_model(true);
        let key = evidence.bindings.collection.key.clone();
        let mut version = memory.clone(); version.0.get_mut(&key).unwrap().version += 1;
        assert!(matches!(decide(&command, &version, &evidence), Err(LabError::Conflict(_))));
        let mut changed = memory.clone(); changed.0.get_mut(&key).unwrap().data["manifest"]["sha256"] = json!(hash('1'));
        assert!(matches!(decide(&command, &changed, &evidence), Err(LabError::Conflict(_))));
        let mut wrong_worker = memory.clone(); wrong_worker.0.get_mut(&key).unwrap().data["binding"]["worker_id"] = json!("other");
        assert!(decide(&command, &wrong_worker, &evidence).is_err());
        let mut cost = memory.clone(); cost.0.get_mut(&key).unwrap().data["binding"]["cost_profile"] = json!(execution::LOCAL_COST_PROFILE);
        assert!(decide(&command, &cost, &evidence).is_err());
        let mut malformed = memory; malformed.0.get_mut(&key).unwrap().data["model_acceptance"] = json!(true);
        assert!(decide(&command, &malformed, &evidence).is_err());
    }

    #[test]
    fn checkpoint_slots_and_source_index_are_unambiguous() {
        assert_eq!(checkpoint_boundary("checkpoint_0").unwrap(), 0);
        assert_eq!(checkpoint_boundary("checkpoint_4096").unwrap(), 4096);
        for bad in [
            "checkpoint_00",
            "checkpoint_+1",
            "checkpoint_4097",
            "checkpoint_-1",
            "manifest",
        ] {
            assert!(checkpoint_boundary(bad).is_err());
        }
        assert_eq!(
            source_key("collection", "checkpoint_2"),
            source_key("collection", "checkpoint_2")
        );
        assert_ne!(
            source_key("collection", "checkpoint_2"),
            source_key("collection2", "checkpoint_2")
        );
        assert_ne!(
            source_key("collection", "checkpoint_2"),
            source_key("collection", "checkpoint_0")
        );
    }
    #[test]
    fn caller_cannot_add_acceptance_metadata_to_the_closed_command() {
        let mut command = Envelope {
            schema_version: 2,
            command_id: "accept".into(),
            expected_head: None,
            preconditions: BTreeMap::new(),
            command_type: "model.accept_tiny".into(),
            payload: json!({"model_id":"model","collection_id":"collection","checkpoint_slot":"checkpoint_2"}),
        };
        validate(&command).unwrap();
        command.payload["verified"] = json!(true);
        assert!(validate(&command).is_err());
        command.payload.as_object_mut().unwrap().remove("verified");
        command.payload["scientific_claim"] = json!(true);
        assert!(validate(&command).is_err());
    }
}

pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    validate_envelope(command)?;
    let p = request(command)?;
    let bindings = capture(command, reader)?;
    if bindings != evidence.bindings {
        return Err(conflict("model source snapshot changed"));
    }
    let e: execution::ExecutionData = parse_stored(&bindings.execution.data)?;
    let (collection, c) = execution::owned_collection(reader, &p.collection_id)?;
    if collection != bindings.collection {
        return Err(conflict("model collection changed after capture"));
    }
    let m = &evidence.model;
    validate_accepted(m)?;
    let output = c
        .binding
        .outputs
        .iter()
        .find(|o| o.slot == p.checkpoint_slot)
        .ok_or_else(|| invalid("checkpoint unavailable"))?;
    if m.model_id != p.model_id
        || m.collection_id != p.collection_id
        || m.checkpoint_slot != p.checkpoint_slot
        || m.execution_id != e.execution_id
        || m.attempt_id != c.binding.attempt_id
        || m.investigation_id != e.scientific_owner()?
        || m.checkpoint.sha256 != output.artifact_sha256
        || m.checkpoint.size_bytes != output.size_bytes
        || m.grant_bindings != e.grant_bindings
        || m.operational_plan_sha256 != e.plan_sha256
        || m.specification_sha256 != e.specification_sha256
        || m.instrument_sha256 != e.instrument_sha256
        || m.request_sha256 != e.request_sha256
        || m.collection_receipt_sha256 != c.binding.receipt_sha256
        || m.source_model != e.source_model
    {
        return Err(conflict(
            "verified model does not bind current collected source",
        ));
    }
    let source = ModelSourceData {
        model_id: p.model_id.clone(),
        collection_id: p.collection_id.clone(),
        checkpoint_slot: p.checkpoint_slot.clone(),
        checkpoint_sha256: m.checkpoint.sha256.clone(),
    };
    let source_id = source_key(&p.collection_id, &p.checkpoint_slot);
    let mut writes = crate::disclosure::accepted_model_restrictions(reader, m)?;
    writes.extend([
        created(
            "accepted_model",
            &p.model_id,
            serde_json::to_value(m).map_err(|_| invalid("model metadata cannot encode"))?,
        ),
        Entity {
            key: source_id,
            version: 1,
            kind: "model_source".into(),
            data: serde_json::to_value(source)
                .map_err(|_| invalid("model source cannot encode"))?,
        },
    ]);
    Ok(Transition {
        writes,
        outcome: json!({"model_id":p.model_id,"collection_id":p.collection_id,"checkpoint_slot":p.checkpoint_slot,
            "accepted":true,"acceptance_profile":PROFILE,"scientific_claim":false,"dispatch_authorized":false,"delivery":"not_attempted"}),
    })
}
