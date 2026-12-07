//! Static provenance of a replacement Linux role-start. A stored transcript
//! cannot construct a live source permit.
use crate::{
    activation,
    replacement_fence_wire::{self as wire, Window},
    storage, Receipt,
};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    activation::{ActivationData, AdmittedEffect, Capability, Effect},
    execution::Evidence,
    olmo::{Role, RoleSourceUse},
    request_hash, Entity, Envelope, LabError, StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Original {
    pub schema: String,
    pub role: Role,
    pub sender_release_sha256: String,
    pub claim: Envelope,
    pub claim_receipt: Receipt,
    pub window: Value,
    pub challenge: Value,
    pub observation: Value,
}

/// The private input bytes stay in their existing custodian. The exact
/// bootstrap command already binds both the packet digest and its wire digest.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootstrapOriginal {
    pub schema: String,
    pub start_original: lab_core::handoff::PrivateArchiveIdentity,
    pub window: Value,
    pub challenge: Value,
    pub observation: Value,
}

pub(crate) fn bootstrap_context(
    r: &impl StateReader,
    attempt: &str,
) -> Result<
    (
        lab_core::olmo::NativeTask,
        AdmittedEffect,
        ActivationData,
        Option<RoleSourceUse>,
    ),
    LabError,
> {
    let task: lab_core::olmo::NativeTask = serde_json::from_value(
        r.entity(&format!("olmo_native_task:{attempt}"))?
            .ok_or_else(|| storage("original numerical task required"))?
            .data,
    )
    .map_err(storage)?;
    let (_, e) = lab_core::execution::execution(r, &task.stage.execution_id)?;
    let (_, active) = lab_core::activation::require_active(r)?
        .ok_or_else(|| storage("active bootstrap scope missing"))?;
    let bound = lab_core::activation::execution_binding(r, &e)?
        .ok_or_else(|| storage("original bootstrap role missing"))?;
    let start = r
        .entity(&format!(
            "olmo_role_source:{}",
            task.stage.consumption_command_id
        ))?
        .map(|e| serde_json::from_value(e.data).map_err(storage))
        .transpose()?;
    need(
        task.stage.attempt_id == attempt
            && task.stage.role.numerical()
            && active.activation_id == task.stage.activation_id
            && bound.activation.activation_id == active.activation_id,
        "incorrect original numerical role",
    )?;
    Ok((task, bound, active, start))
}

pub(crate) fn verify_bootstrap(
    c: &Envelope,
    archive: &ArchiveStore,
    start: &RoleSourceUse,
    data: &RoleSourceUse,
    prior: &Window,
    active: &ActivationData,
    binding: &AdmittedEffect,
    role: Role,
) -> Result<(), LabError> {
    verify_bootstrap_selected(c,archive,start,data,prior,active,binding,role,None)
}
pub(crate) fn verify_bootstrap_selected(
    c: &Envelope,
    archive: &ArchiveStore,
    start: &RoleSourceUse,
    data: &RoleSourceUse,
    prior: &Window,
    active: &ActivationData,
    binding: &AdmittedEffect,
    role: Role,
    resolved:Option<&lab_core::olmo::Campaign>,
) -> Result<(), LabError> {
    let attempt = c.payload["attempt_id"]
        .as_str()
        .ok_or_else(|| storage("missing stdin attempt"))?;
    let raw = archive.read(&data.original.sha256).map_err(storage)?;
    let o: BootstrapOriginal = wire::parsed(&raw, 64 * 1024)?;
    need(
        role.numerical()
            && data.role == role
            && start.role == role
            && o.schema == "olmo-replacement-stdin-source/1"
            && o.start_original == start.original
            && data.original.bytes == raw.len() as u64
            && data.original != start.original
            && data.activation_sha256 == active.activation_id
            && start.activation_sha256 == active.activation_id
            && start.sender_release_sha256 == data.sender_release_sha256
            && start.claim_request_sha256 == data.claim_request_sha256
            && c.command_type == "remote_sandbox.bootstrap_consume"
            && c.command_id == format!("olmo-stdin-{attempt}"),
        "retained replacement stdin source differs from the original role",
    )?;
    let win = wire::wire(&o.window)?;
    wire::verify_retained(
        &win,
        &wire::wire(&o.challenge)?,
        &wire::wire(&o.observation)?,
        &request_hash(c)?,
        c.expected_head
            .as_deref()
            .ok_or_else(|| storage("replacement stdin head missing"))?,
    )?;
    let w: Window = wire::parsed(&win, wire::MAX_WINDOW)?;
    select_selected(
        &w,
        prior,
        active,
        binding,
        role,
        &data.sender_release_sha256,
        resolved,
    )
}
fn need(ok: bool, msg: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(msg.into()))
    }
}
pub(crate) fn pair(
    c: &Envelope,
    claim: &Envelope,
    receipt: &Receipt,
    role: Role,
) -> Result<(), LabError> {
    let attempt = c.payload["attempt_id"]
        .as_str()
        .ok_or_else(|| storage("role attempt missing"))?;
    let label = if role == Role::Inspector {
        "probe"
    } else {
        role.label()
    };
    need(
        c.command_type == "attempt.consume_start"
            && c.expected_head.is_some()
            && c.command_id == format!("olmo-{label}-start-{attempt}")
            && claim.command_type == "attempt.claim"
            && claim.command_id == format!("{attempt}-claim")
            && claim.payload == c.payload
            && receipt.command_id == claim.command_id
            && receipt.sequence > 0
            && receipt.outcome["attempt_id"] == c.payload["attempt_id"]
            && receipt.outcome["worker_id"] == c.payload["worker_id"]
            && receipt.outcome["status"] == "dispatching"
            && receipt.outcome["dispatch_authorized"] == false
            && receipt.request_hash == request_hash(claim)?,
        "role, original claim or start command differs",
    )
}
pub(crate) fn campaign_for_command<'a>(
    r:&impl StateReader, c:&Envelope, a:&'a ActivationData, role:Role,
) -> Result<std::borrow::Cow<'a,lab_core::olmo::Campaign>,LabError>{
    let [Capability::Olmo{campaign,..}]=a.document.capabilities.as_slice() else{return Err(storage("Original OLMo activation missing"));};
    let attempt=c.payload["attempt_id"].as_str().ok_or_else(||storage("Missing OLMo role attempt"))?;
    lab_core::olmo_recovery::selected_campaign(r,&a.activation_id,campaign,role,attempt)
}

pub(crate) fn select(
    w: &Window,
    prior: &Window,
    a: &ActivationData,
    b: &AdmittedEffect,
    role: Role,
    sender: &str,
) -> Result<(), LabError> {
    select_selected(w,prior,a,b,role,sender,None)
}
pub(crate) fn select_selected(
    w: &Window,
    prior: &Window,
    a: &ActivationData,
    b: &AdmittedEffect,
    role: Role,
    sender: &str,
    resolved:Option<&lab_core::olmo::Campaign>,
) -> Result<(), LabError> {
    w.validate()?;
    let [Capability::Olmo {
        capability_id,
        target_enrollment_sha256,
        campaign,
    }] = a.document.capabilities.as_slice()
    else {
        return Err(storage("single active OLMo campaign required"));
    };
    need(
        w.schema == "olmo-replacement-role-window/1"
            && prior.schema == "olmo-replacement-fence-window/1"
            && w.generation == a.document.target_generation
            && w.original_fence == a.fence
            && w.activation_sha256 == a.activation_id
            && w.activation_sha256 == prior.activation_sha256
            && w.original_fence == prior.original_fence
            && w.retirement_receipt_sha256 == prior.retirement_receipt_sha256
            && w.retirement_receipt_sha256 == a.document.retirement_receipt_sha256
            && w.setup_snapshot_sha256 == prior.setup_snapshot_sha256
            && w.capture_enrollment_sha256 == prior.capture_enrollment_sha256
            && w.machine_id == prior.machine_id
            && w.ebs_serial == prior.ebs_serial
            && w.region == prior.region
            && w.resource_set_sha256 == prior.resource_set_sha256
            && a.document.profile == lab_core::activation::OLMO_PROFILE
            && b.activation.activation_id == a.activation_id
            && b.activation.capability_id == *capability_id
            && b.activation.target_enrollment_sha256 == *target_enrollment_sha256
            && matches!(&b.effect.effect,Effect::Olmo{role:r,..} if *r==role)
            && resolved.unwrap_or(campaign)
                .stages
                .get(&role)
                .is_some_and(|stage| stage.sender_release_sha256 == sender),
        "role observation does not match the original activation, target or sender",
    )
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    writes: &[Entity],
    private: &ArtifactStore,
    archive: &ArchiveStore,
    generation: &str,
    base: Evidence,
) -> Result<Evidence, LabError> {
    if c.command_type != "attempt.consume_start" {
        return Ok(base);
    }
    let row = writes
        .iter()
        .find(|e| e.key == format!("olmo_role_source:{}", c.command_id));
    if row.is_none() && !c.command_id.starts_with("olmo-") {
        return Ok(base);
    }
    let Some((binding, active)) = crate::execution::capture_operational_start(c, r)? else {
        need(row.is_none(), "unexpected replacement role evidence")?;
        return Ok(base);
    };
    let Effect::Olmo { role, .. } = &binding.effect.effect else {
        need(
            row.is_none(),
            "unexpected replacement evidence for another effect",
        )?;
        return Ok(base);
    };
    let Some(prior) = activation::prior_role_source_window(private, archive, &active)? else {
        need(
            row.is_none(),
            "role evidence did not use a replacement activation",
        )?;
        return Ok(base);
    };
    let row = row.ok_or_else(|| {
        storage("replacement role start is missing its private source observation")
    })?;
    let data: RoleSourceUse = serde_json::from_value(row.data.clone()).map_err(storage)?;
    let campaign=campaign_for_command(r,c,&active,*role)?;
    verify_original_selected(
        c, archive, generation, &data, &prior, &active, &binding, *role,Some(campaign.as_ref()),
    )?;
    Ok(Evidence::OlmoReplacementSource {
        base: Box::new(base),
        data,
    })
}
pub(crate) fn verify_original(
    c: &Envelope,
    archive: &ArchiveStore,
    generation: &str,
    data: &RoleSourceUse,
    prior: &Window,
    active: &ActivationData,
    binding: &AdmittedEffect,
    role: Role,
) -> Result<(), LabError> {
    verify_original_selected(c,archive,generation,data,prior,active,binding,role,None)
}
pub(crate) fn verify_original_selected(
    c: &Envelope,
    archive: &ArchiveStore,
    generation: &str,
    data: &RoleSourceUse,
    prior: &Window,
    active: &ActivationData,
    binding: &AdmittedEffect,
    role: Role,
    resolved:Option<&lab_core::olmo::Campaign>,
) -> Result<(), LabError> {
    let raw = archive.read(&data.original.sha256).map_err(storage)?;
    need(
        data.original.bytes == raw.len() as u64
            && data.role == role
            && data.activation_sha256 == active.activation_id,
        "retained original role source attribution differs",
    )?;
    let o: Original = wire::parsed(&raw, 64 * 1024)?;
    let win = wire::wire(&o.window)?;
    wire::verify_retained(
        &win,
        &wire::wire(&o.challenge)?,
        &wire::wire(&o.observation)?,
        &request_hash(c)?,
        c.expected_head
            .as_deref()
            .ok_or_else(|| storage("missing role-start head"))?,
    )?;
    let w: Window = wire::parsed(&win, wire::MAX_WINDOW)?;
    pair(c, &o.claim, &o.claim_receipt, role)?;
    need(
        o.schema == "olmo-replacement-role-source/1"
            && o.role == role
            && o.sender_release_sha256 == data.sender_release_sha256
            && data.claim_request_sha256 == o.claim_receipt.request_hash
            && generation == w.generation,
        "retained role source differs",
    )?;
    select_selected(
        &w,
        prior,
        active,
        binding,
        role,
        &data.sender_release_sha256,
        resolved,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpu_role_source_and_stdin_kinds_survive_sqlite_projection_and_rebuild() {
        use crate::{
            episode_progress, project, read_entity, verify_projections, MemoryState, SCHEMA,
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut db = rusqlite::Connection::open(file.path()).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let mut state = MemoryState::default();
        let tx = db.transaction().unwrap();
        for (index, kind) in ["olmo_role_source", "olmo_stdin_source"].iter().enumerate() {
            let n = (index + 1) as i64;
            let entity = Entity {
                key: format!("{kind}:original"),
                kind: kind.to_string(),
                version: 1,
                data: serde_json::json!({"fixture":true}),
            };
            lab_core::validate_entity_key(&entity.key).unwrap();
            // Supply only SQLite parent rows for this projection-level test.
            tx.execute("INSERT INTO events(sequence,command_id,request_hash,previous_head,event_json,head) VALUES(?1,?2,'','','{}',printf('%064x',?1))",
                rusqlite::params![n,entity.key]).unwrap();
            tx.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,?4)",
                rusqlite::params![entity.key,kind,entity.data.to_string(),n]).unwrap();
            project(&tx, &entity, n as u64).unwrap();
            episode_progress::project_index(&tx, &entity, n as u64).unwrap();
            state.created.insert(entity.key.clone(), n as u64);
            state.updated.insert(entity.key.clone(), n as u64);
            state.entities.insert(entity.key.clone(), entity);
        }
        tx.commit().unwrap();
        drop(db);
        let db = rusqlite::Connection::open(file.path()).unwrap();
        for (k, row) in &state.entities {
            assert_eq!(read_entity(&db, k).unwrap().as_ref(), Some(row));
        }
        verify_projections(&db, &state).unwrap();
        assert!(lab_core::validate_entity_key("olmo_stdin_source_extra:original").is_err());
    }
}
