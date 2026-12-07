//! The five separately admitted effects of the supervised OLMo three-update study.
use crate::{
    activation::EffectBinding, execution::ResourceClass, invalid, validate_digest, LabError,
};
use lab_accounting::Money;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PLAN: &str = "970de8204654e52eb6d5873a200b0524b2778abf3ed8d3d8a6f6998c4f21f746";
pub const PROBE: &str = "450f3416298f79e50b66a90ae959a6898ddfabbcb8154faa36c0102ecabf7e6d";
pub const PARENT: &str = "322ad6eaa5de07557360a9cbcb57cc4cdb9be80d5f6875b7ddf143a59f4303a9";
pub const WRITER: &str = "e2d58baaba67abe89f3c73d96a76bc3bbb4abeb8c573e4a5a21b11a9b771492d";
pub const WORKER: &str = "4d5a0b40353128cdee56952b49b18a4228d7ab9c8df08d1aa5ed7c5ecefdb2ef";
pub const WORKER_IMAGE: &str = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Inspector,
    Parent,
    Writer,
    ReadUpdate2,
    ReadUpdate3,
}
impl Role {
    pub fn numerical(self) -> bool {
        matches!(self, Self::Writer | Self::ReadUpdate2 | Self::ReadUpdate3)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Inspector => "inspector",
            Self::Parent => "parent",
            Self::Writer => "writer",
            Self::ReadUpdate2 => "read_update2",
            Self::ReadUpdate3 => "read_update3",
        }
    }
}
pub const ROLES: [Role; 5] = [
    Role::Inspector,
    Role::Parent,
    Role::Writer,
    Role::ReadUpdate2,
    Role::ReadUpdate3,
];

/// Static release chosen before any scope, claim, checkpoint or result exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Campaign {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present_readiness")]
    pub workspace_readiness_sha256: Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="present_readiness")]
    pub recovery_enrollment_sha256: Option<String>,
    pub plan_sha256: String,
    pub workspace_id: String,
    pub asset_volume_id: String,
    pub scratch_volume_id: String,
    pub publication_volume_id: String,
    pub worker_release_sha256: String,
    pub worker_image_manifest_sha256: String,
    pub rate_evidence_sha256: String,
    pub stages: BTreeMap<Role, Stage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    pub sender_release_sha256: String,
    pub deployment_sha256: String,
    pub timeout_seconds: u32,
    pub maximum_billable_seconds: u32,
    pub reservation_nano_usd: Money,
}

fn present_readiness<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

impl Campaign {
    pub fn validate(&self) -> Result<(), LabError> {
        let object = |id: &str, prefix: &str| {
            id.strip_prefix(prefix).is_some_and(|body| {
                !body.is_empty()
                    && body.len() <= 96
                    && body
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            })
        };
        let storage_basis = match (self.schema.as_str(), &self.workspace_readiness_sha256) {
            ("olmo-three-update-campaign/1", None) => true,
            ("olmo-three-update-campaign/2" | "olmo-three-update-campaign/3", Some(pin)) => validate_digest(pin).is_ok(),
            _ => false,
        };
        if (self.schema == "olmo-three-update-campaign/3") != self.recovery_enrollment_sha256.is_some()
            || self.recovery_enrollment_sha256.as_ref().is_some_and(|s| validate_digest(s).is_err())
            || !storage_basis
            || self.plan_sha256 != PLAN
            || self.worker_release_sha256 != WORKER
            || self.worker_image_manifest_sha256 != WORKER_IMAGE
            || !object(&self.workspace_id, "ac-")
            || self.stages.len() != ROLES.len()
            || [
                &self.asset_volume_id,
                &self.scratch_volume_id,
                &self.publication_volume_id,
            ]
            .iter()
            .any(|v| !object(v, "vo-"))
            || self.asset_volume_id == self.scratch_volume_id
            || self.scratch_volume_id == self.publication_volume_id
            || self.asset_volume_id == self.publication_volume_id
        {
            return Err(invalid(
                "OLMo campaign workload, volume or release selection differs",
            ));
        }
        validate_digest(&self.rate_evidence_sha256)?;
        for role in ROLES {
            let stage = self
                .stages
                .get(&role)
                .ok_or_else(|| invalid("OLMo campaign is missing a stage"))?;
            validate_digest(&stage.sender_release_sha256)?;
            validate_digest(&stage.deployment_sha256)?;
            if !(1..=3600).contains(&stage.timeout_seconds)
                || !(stage.timeout_seconds..=86400).contains(&stage.maximum_billable_seconds)
                || stage.reservation_nano_usd <= Money::ZERO
            {
                return Err(invalid(
                    "OLMo stage lacks a finite reservation and lifetime",
                ));
            }
        }
        Ok(())
    }

    pub fn accepts(&self, role: Role, effect: &EffectBinding, size: u64) -> Result<bool, LabError> {
        self.validate()?;
        let stage = &self.stages[&role];
        let request = match role {
            Role::Inspector => {
                effect.request_sha256 == PROBE
                    && effect.specification_sha256 == PROBE
                    && effect.instrument_sha256 == stage.deployment_sha256
            }
            Role::Parent => {
                effect.request_sha256 == PARENT
                    && effect.specification_sha256 == effect.request_sha256
                    && effect.instrument_sha256 == stage.deployment_sha256
            }
            Role::Writer => effect.request_sha256 == WRITER && effect.specification_sha256 == PLAN,
            Role::ReadUpdate2 | Role::ReadUpdate3 => {
                effect.request_sha256 != WRITER
                    && effect.request_sha256 != PROBE
                    && effect.request_sha256 != PARENT
            }
        };
        Ok(request
            && effect.resource_class == ResourceClass::Gpu
            && (1..=crate::execution::MAX_OBJECT_BYTES).contains(&size)
            && effect.reservation_nano_usd == stage.reservation_nano_usd)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageUse {
    pub activation_id: String,
    pub campaign_sha256: String,
    pub role: Role,
    pub execution_id: String,
    pub attempt_id: String,
    pub worker_id: String,
    pub consumption_command_id: String,
    pub request_sha256: String,
}
/// Only this private original contains the cloud readings and original claim.
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleSourceUse {
    pub role:Role,
    pub activation_sha256:String,
    pub sender_release_sha256:String,
    pub claim_request_sha256:String,
    pub original:crate::handoff::PrivateArchiveIdentity,
}
pub(crate) fn record_role_source(envelope:&crate::Envelope, reader:&impl crate::StateReader,
    mut transition:crate::Transition, data:&RoleSourceUse)->Result<crate::Transition,LabError>{
    if envelope.command_type!="attempt.consume_start" || envelope.expected_head.is_none() {
        return Err(invalid("role source evidence requires an exact consume command"));
    }
    let row=transition.writes.iter().find(|e|e.kind=="olmo_stage_use")
        .ok_or_else(||invalid("role source evidence requires the actual OLMo stage use"))?;
    let stage:StageUse=crate::parse_stored(&row.data)?;
    validate_digest(&data.claim_request_sha256)?;
    validate_digest(&data.sender_release_sha256)?;
    if stage.role!=data.role || stage.activation_id!=data.activation_sha256
        || stage.consumption_command_id!=envelope.command_id || data.original.bytes==0 {
        return Err(invalid("incorrect role source attribution"));
    }
    let key=crate::key("olmo_role_source",&envelope.command_id);
    crate::absent(reader,&key)?;
    transition.writes.extend(crate::existing_host::private_marks(reader,&[&data.original])?);
    transition.writes.push(crate::created("olmo_role_source",&envelope.command_id,crate::to_value(data)?));
    Ok(transition)
}
pub fn stage_id(campaign: &str, role: Role) -> String {
    format!("{campaign}-{}", role.label())
}
pub fn stage_use(
    reader: &impl crate::StateReader,
    campaign: &str,
    role: Role,
) -> Result<Option<StageUse>, LabError> {
    let id = stage_id(campaign, role);
    let Some(entity) = crate::read(reader, &crate::key("olmo_stage_use", &id))? else {
        return Ok(None);
    };
    let used: StageUse = crate::parse_stored(&entity.data)?;
    if entity.version != 1 || used.role != role || used.campaign_sha256 != campaign {
        return Err(crate::corrupt("OLMo stage use identity differs"));
    }
    Ok(Some(used))
}

pub(crate) fn consume(
    command: &crate::Envelope,
    reader: &impl crate::StateReader,
    e: &crate::execution::ExecutionData,
    a: &crate::execution::AttemptData,
) -> Result<Option<crate::Entity>, LabError> {
    if e.resource_class != ResourceClass::Gpu || e.plan_sha256 != PLAN {
        return Ok(None);
    }
    let Some(bound) = crate::activation::execution_binding(reader, e)? else {
        return Ok(None);
    };
    let crate::activation::Effect::Olmo { role, .. } = bound.effect.effect else {
        return Ok(None);
    };
    let (_, active) = crate::activation::require_active(reader)?
        .ok_or_else(|| crate::conflict("OLMo activation unavailable"))?;
    let [crate::activation::Capability::Olmo { campaign, .. }] =
        active.document.capabilities.as_slice()
    else {
        return Err(crate::conflict("OLMo campaign unavailable"));
    };
    let resolved_campaign=crate::olmo_recovery::selected_campaign(reader,&active.activation_id,campaign,role,&a.attempt_id)?;
    let campaign=resolved_campaign.as_ref();
    let campaign_sha256 = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(crate::canonical_record_bytes(&crate::to_value(
            campaign
        )?)?)
    );
    let id = stage_id(&campaign_sha256, role);
    // The store serializes decisions and replay. An existing use (including an
    // ambiguous start) keeps this role occupied across all later attempts.
    crate::absent(reader, &crate::key("olmo_stage_use", &id))?;
    let preceding = match role {
        Role::Inspector => None,
        Role::Parent => Some(Role::Inspector),
        Role::Writer => Some(Role::Parent),
        Role::ReadUpdate2 | Role::ReadUpdate3 => Some(Role::Writer),
    };
    let original_inspector=crate::olmo_recovery::predecessor(reader,campaign,role)?;
    if campaign.recovery_enrollment_sha256.is_some() {
        let (execution,attempt)=crate::olmo_recovery::identity(campaign,role)?;
        if execution!=e.execution_id || attempt!=a.attempt_id {
            return Err(crate::conflict("Incorrect corrected OLMo stage identity"));
        }
    }
    if let Some(parent_role) = preceding.filter(|_| original_inspector.is_none()) {
        let parent = stage_use(reader, &campaign_sha256, parent_role)?
            .ok_or_else(|| crate::conflict("Prior OLMo role has no original consumption"))?;
        let row = crate::required(
            reader,
            &crate::key(
                "olmo_stage_readback",
                &stage_id(&campaign_sha256, parent_role),
            ),
        )?;
        let closed: Readback = crate::parse_stored(&row.data)?;
        if row.version != 1
            || closed.stage != parent
            || closed.stage.activation_id != bound.activation.activation_id
            || matches!(role, Role::ReadUpdate2 | Role::ReadUpdate3)
                && !e
                    .grant_bindings
                    .iter()
                    .any(|g| g.artifact_sha256 == closed.result.sha256)
            || parent.execution_id == e.execution_id
            || parent.attempt_id == a.attempt_id
        {
            return Err(crate::conflict(
                "Prior OLMo role lacks its independent physical readback",
            ));
        }
    }
    let stage = StageUse {
        activation_id: bound.activation.activation_id,
        campaign_sha256,
        role,
        execution_id: e.execution_id.clone(),
        attempt_id: a.attempt_id.clone(),
        worker_id: a
            .worker_id
            .clone()
            .ok_or_else(|| invalid("OLMo worker missing"))?,
        consumption_command_id: command.command_id.clone(),
        request_sha256: e.request_sha256.clone(),
    };
    Ok(Some(crate::created(
        "olmo_stage_use",
        &id,
        crate::to_value(stage)?,
    )))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readback {
    pub stage: StageUse,
    pub consumption_sequence: u64,
    pub sandbox_id: String,
    pub task_id: String,
    pub result: crate::remote::ObjectRef,
    pub witness: crate::remote::ObjectRef,
    pub journal: crate::remote::ObjectRef,
    pub query: crate::remote::ObjectRef,
    pub response_frame: crate::remote::ObjectRef,
}

/// A completed GPU attempt can reference a physically verified OLMo readback.
/// Read the original stage directly so reopening an execution cannot recurse
/// through its attempt or depend on the campaign still being active.
pub(crate) fn collected_stage(
    reader: &impl crate::StateReader,
    id: &str,
    execution: &crate::execution::ExecutionData,
) -> Result<Option<StageUse>, LabError> {
    if execution.resource_class != ResourceClass::Gpu {
        return Ok(None);
    }
    let Some(row) = crate::read(reader, &crate::key("olmo_stage_readback", id))? else {
        return Ok(None);
    };
    let receipt: Readback = crate::parse_stored(&row.data)?;
    let stage = &receipt.stage;
    if row.kind != "olmo_stage_readback" || row.version != 1
        || id != stage_id(&stage.campaign_sha256, stage.role)
        || stage.execution_id != execution.execution_id
        || stage.request_sha256 != execution.request_sha256
        || receipt.consumption_sequence == 0
        || receipt.result.size_bytes == 0 || receipt.witness.size_bytes == 0
        || stage_use(reader, &stage.campaign_sha256, stage.role)?.as_ref() != Some(stage)
    {
        return Err(crate::corrupt("OLMo collection and original GPU stage differ"));
    }
    Ok(Some(receipt.stage))
}

/// A successful, physically attributed terminal process frees its GPU slot.
/// The standard remote projection keeps the original outstanding charge.
pub(crate) fn collect(
    r: &impl crate::StateReader,
    stage: &StageUse,
    id: &str,
) -> Result<Vec<crate::Entity>, LabError> {
    collect_terminal(r, stage, id, crate::execution::AttemptStatus::Completed)
}

pub(crate) fn collect_terminal(r: &impl crate::StateReader, stage: &StageUse, id: &str,
    terminal: crate::execution::AttemptStatus) -> Result<Vec<crate::Entity>, LabError>
{
    use crate::{execution as ex, *};
    let status = match terminal {
        ex::AttemptStatus::Completed => lab_accounting::Status::Completed,
        ex::AttemptStatus::Failed => lab_accounting::Status::Failed,
        _ => return Err(invalid("Unsupported OLMo terminal disposition")),
    };
    let (ae, mut a) = ex::attempt(r, &stage.attempt_id)?;
    let (ee, mut e) = ex::execution(r, &stage.execution_id)?;
    let we = required(r, &key("worker", &stage.worker_id))?;
    let ce = required(r, "resource_capacity:gpu")?;
    let mut w: ex::WorkerData = parse_stored(&we.data)?;
    let mut cap: ex::CapacityData = parse_stored(&ce.data)?;
    if e.hard_conflict
        || e.resource_class != ResourceClass::Gpu
        || e.current_attempt_id != a.attempt_id
        || a.status != ex::AttemptStatus::StartConsumed
        || a.collection_id.is_some()
        || e.first_collection_id.is_some()
        || a.worker_id.as_ref() != Some(&stage.worker_id)
        || a.consumption_command_id.as_ref() != Some(&stage.consumption_command_id)
        || w.active_attempt_id.as_ref() != Some(&stage.attempt_id)
        || !cap.active_attempt_ids.contains(&stage.attempt_id)
    {
        return Err(conflict(
            "OLMo terminal collection lost the original GPU slot or worker",
        ));
    }
    let original = e.clone();
    e.ledger = lab_accounting::project_remote_collection(
        &e.ledger,
        &a.attempt_id,
        status,
        false,
    )
    .map_err(|_| conflict("OLMo remote completion does not match the consumed ledger"))?;
    if e.ledger.nominal_reservation() != original.ledger.nominal_reservation() {
        return Err(corrupt("Unexpected OLMo hold change"));
    }
    a.status = terminal;
    a.collection_id = Some(id.into());
    e.first_collection_id = Some(id.into());
    w.active_attempt_id = None;
    cap.active_attempt_ids.retain(|a| a != &stage.attempt_id);
    Ok(vec![
        ex::budget_delta(r, &original, &e)?,
        changed(ee, to_value(e)?)?,
        changed(ae, to_value(a)?)?,
        changed(we, to_value(w)?)?,
        changed(ce, to_value(cap)?)?,
    ])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTask {
    pub stage: StageUse,
    pub consumption_sequence: u64,
    pub sandbox_id: String,
    pub task_id: String,
    pub create_reply_sha256: String,
    pub task_reply_sha256: String,
    pub journal: crate::remote::ObjectRef,
    pub query: crate::remote::ObjectRef,
    pub response_frame: crate::remote::ObjectRef,
}

/// Authenticated director projection required by the numerical stdin sender.
/// The publisher owns issuance and separately retains the secret-bearing packet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationGrant {
    pub schema: String,
    pub task: NativeTask,
    pub packet: crate::remote::ObjectRef,
}

/// Reports retained by the attempt-scoped, authenticated TLS receiver.
/// Native completion requires exactly one original and an independent provider read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationReports {
    pub schema: String,
    pub attempt_id: String,
    pub sandbox_id: String,
    pub task_id: String,
    pub binding_id: String,
    pub request_sha256: String,
    pub reports: Vec<crate::remote::ObjectRef>,
}


#[cfg(test)]
mod campaign_lineage_tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn readiness_is_a_versioned_part_of_campaign_identity() {
        let pin = "c".repeat(64);
        let stages: BTreeMap<_, _> = ROLES.into_iter().map(|role| (role, json!({
            "sender_release_sha256":pin,"deployment_sha256":pin,"timeout_seconds":60,
            "maximum_billable_seconds":65,"reservation_nano_usd":1000
        }))).collect();
        let legacy = json!({"schema":"olmo-three-update-campaign/1","plan_sha256":PLAN,
            "workspace_id":"ac-test","asset_volume_id":"vo-asset","scratch_volume_id":"vo-scratch",
            "publication_volume_id":"vo-public","worker_release_sha256":WORKER,
            "worker_image_manifest_sha256":WORKER_IMAGE,"rate_evidence_sha256":pin,"stages":stages});
        let decode = |v: &Value| serde_json::from_value::<Campaign>(v.clone());
        let old = decode(&legacy).unwrap();
        old.validate().unwrap();
        assert_eq!(serde_json::to_value(&old).unwrap(), legacy);
        let mut value = legacy.clone();
        value["workspace_readiness_sha256"] = Value::Null;
        assert!(decode(&value).is_err());
        value["workspace_readiness_sha256"] = json!(pin);
        assert!(decode(&value).unwrap().validate().is_err());
        value["schema"] = json!("olmo-three-update-campaign/2");
        let forward = decode(&value).unwrap();
        forward.validate().unwrap();
        assert_ne!(crate::reserved_paid::digest(&old).unwrap(),crate::reserved_paid::digest(&forward).unwrap());
        value["workspace_readiness_sha256"] = json!("invalid");
        assert!(decode(&value).unwrap().validate().is_err());
        value.as_object_mut().unwrap().remove("workspace_readiness_sha256");
        assert!(decode(&value).unwrap().validate().is_err());
    }
}
