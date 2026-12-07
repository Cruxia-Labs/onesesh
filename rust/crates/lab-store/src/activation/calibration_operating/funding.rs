//! The canonical projection is computed from immutable activation evidence at
//! private startup and when replay reaches that activation. No new event or
//! additional allowance is installed.
use super::*;
use lab_core::calibration_funding::FundingBasis;

pub(crate) fn retained(
    active: &core::ActivationData,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<FundingBasis, LabError> {
    let raw = private.read(&active.origin_sha256).map_err(storage)?;
    let origin: Origin = parse(&raw)?;
    let core::Evidence::Activate {
        document, fence, ..
    } = &origin.evidence
    else {
        return Err(invalid("funding requires the original activation"));
    };
    need(
        origin.schema_version == 1
            && origin.profile == PROFILE
            && hash(&raw) == active.origin_sha256
            && origin.command.command_type == "authority.handoff_activate"
            && origin.command.payload["activation_sha256"] == active.activation_id
            && document == &active.document
            && fence == &active.fence
            && origin.generation == active.document.target_generation,
        "different calibration activation funding origin",
    )?;
    let p: Preparation = parse(&member(&origin, archives, "preparation")?)?;
    let w: wire::Window = wire::parsed(&member(&origin, archives, "window")?, wire::MAX_WINDOW)?;
    w.validate_for(Purpose::Calibration)?;
    let ticket = member(&origin, archives, "calibration_ticket")?;
    need(
        p.activation == active.document
            && w.activation_sha256 == active.activation_id
            && w.original_fence == *fence
            && w.generation == origin.generation
            && hash(&ticket) == p.ticket.digest()?
            && ticket
                == lab_core::canonical_bytes(
                    &json!({"schema":"supervised-cpu-calibration-ticket/1","ticket":p.ticket}),
                )?,
        "different retained financial selection",
    )?;
    let mut scopes = p
        .commands
        .iter()
        .filter(|e| e.command_type == "execution.scope_admit");
    let scope = scopes
        .next()
        .ok_or_else(|| invalid("missing original funded scope"))?
        .clone();
    need(scopes.next().is_none(), "ambiguous original funded scope")?;
    FundingBasis::from_retained(
        p.ticket,
        scope,
        p.policy,
        active,
        &w.exclusive_control_scope_sha256,
        w.valid_from_unix_seconds,
        w.valid_until_unix_seconds,
    )
}

pub(crate) fn replacement_preparation(active:&core::ActivationData,private:&ArtifactStore,archives:&ArchiveStore)->Result<Preparation,LabError>{
    let raw=private.read(&active.origin_sha256).map_err(storage)?;
    let origin:Origin=parse(&raw)?;
    let core::Evidence::Activate{document,fence,..}=&origin.evidence else{return Err(invalid("replacement needs original activation"));};
    need(hash(&raw)==active.origin_sha256 && origin.schema_version==1 && origin.profile==PROFILE
        && origin.command.command_type=="authority.handoff_activate" && origin.command.payload["activation_sha256"]==active.activation_id
        && origin.generation==active.document.target_generation && document==&active.document && fence==&active.fence,
        "replacement activation origin differs")?;
    let p:Preparation=parse(&member(&origin,archives,"preparation")?)?;
    need(p.replacement.is_some() && p.activation==active.document && p.policy.activation_sha256==active.activation_id,
        "replacement preparation was not activated")?;
    Ok(p)
}
