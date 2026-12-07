//! Rebind an unused calibration to a corrected executable on the same host.
//! Both the old ticket and the source window remain available for replay.
use super::*;

fn original(active: &core::ActivationData, private: &ArtifactStore) -> Result<Origin, LabError> {
    let raw = private.read(&active.origin_sha256).map_err(storage)?;
    let origin: Origin = parse(&raw)?;
    need(
        origin.profile == PROFILE
            && origin.command.command_type == "authority.handoff_activate"
            && origin.command.payload["activation_sha256"] == active.activation_id
            && core::document_id(&active.document)? == active.activation_id,
        "previous calibration activation source differs",
    )?;
    Ok(origin)
}

pub(crate) fn prior_window(
    private: &ArtifactStore,
    archives: &ArchiveStore,
    active: &core::ActivationData,
) -> Result<ReplacementWindow, LabError> {
    if active.document.profile != core::CALIBRATION_PROFILE {
        return prior_role_source_window(private, archives, active)?
            .ok_or_else(|| invalid("original OLMo replacement window is unavailable"));
    }
    let origin = original(active, private)?;
    let prior: ReplacementWindow =
        wire::parsed(&member(&origin, archives, "window")?, wire::MAX_WINDOW)?;
    prior.validate_for(Purpose::Calibration)?;
    need(
        prior.activation_sha256 == active.activation_id,
        "previous calibration window differs",
    )?;
    Ok(prior)
}

pub(crate) fn check_interval(
    prior: &ReplacementWindow,
    next: &ReplacementWindow,
) -> Result<(), LabError> {
    if prior.schema == "olmo-replacement-fence-window/1" {
        return prior.validate();
    }
    prior.validate_for(Purpose::Calibration)?;
    next.validate_for(Purpose::Calibration)?;
    let mut comparable = prior.clone();
    comparable.release_sha256 = next.release_sha256.clone();
    comparable.activation_sha256 = next.activation_sha256.clone();
    need(
        record(&comparable)? == record(next)?,
        "replacing a calibration release cannot change its host, observer, bounds or deadline",
    )
}

pub(super) fn check_unused(
    reader: &impl StateReader,
    old: &core::ActivationData,
    new: &Preparation,
    target: &TargetEnrollment,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<(), LabError> {
    if old.document.profile != core::CALIBRATION_PROFILE {
        return Ok(());
    }
    let origin = original(old, private)?;
    let prior: Preparation = parse(&member(&origin, archives, "preparation")?)?;
    if let Some(retry)=&new.replacement {
        let previous=retry.selection.previous_ticket(&retry.original_ticket);
        let chain_matches=match (&retry.selection.predecessor,&prior.replacement) {
            (None,None)=>true,
            (Some(_),Some(v))=>v.selection.predecessor.is_none()
                && v.original_ticket.digest()?==retry.original_ticket.digest()?
                && v.selection.original_consumption_head==retry.selection.original_consumption_head,
            _=>false,
        };
        need(old.activation_id==new.prior_activation_id && chain_matches
            && prior.activation==old.document && prior.ticket.digest()?==previous.digest()?
            && new.ticket.policy_pointer_version==prior.ticket.policy_pointer_version.checked_add(1).ok_or_else(||invalid("policy version exhausted"))?,
            "replacement selection differs from consumed operating authority")?;
        lab_core::calibration_replacement::reconciled_predecessor(reader,&retry.selection,&retry.original_ticket,&new.ticket)?;
    }
    let mut ticket = prior.ticket.clone();
    ticket.policy_pointer_version = ticket
        .policy_pointer_version
        .checked_add(1)
        .ok_or_else(|| invalid("policy version exhausted"))?;
    ticket.policy_id = new.ticket.policy_id.clone();
    need(
        prior.activation == old.document
            && prior.policy.policy_id != new.policy.policy_id
            && (new.replacement.is_some() || ticket.digest()? == new.ticket.digest()?),
        "replacement changes the original CPU decision or attempt",
    )?;
    let mut policy = prior.policy.clone();
    policy.activation_sha256 = new.policy.activation_sha256.clone();
    policy.host_enrollment_sha256 = new.policy.host_enrollment_sha256.clone();
    policy.policy_id = new.policy.policy_id.clone();
    need(
        record(&policy)? == record(&new.policy)?,
        "replacement changes resources or released authority",
    )?;
    let control = reader
        .entity("lab:control")?
        .ok_or_else(|| invalid("lab pause unavailable"))?;
    let pointer = reader
        .entity("operating_policy_current:active")?
        .ok_or_else(|| invalid("current policy unavailable"))?;
    need(
        control.data["paused"] == true
            && pointer.data["policy_id"] == prior.policy.policy_id
            && pointer.version == prior.ticket.policy_pointer_version,
        "previous policy or pause changed",
    )?;
    let installed = lab_core::operating_policy::retained(reader)?
        .ok_or_else(|| invalid("prior operating policy unavailable"))?;
    need(
        record(&installed)? == record(&prior.policy)?,
        "previous installed policy differs",
    )?;
    if new.replacement.is_none() { for (kind, id) in [
        ("execution_scope", &ticket.scope_id),
        ("operational_scope", &ticket.scope_id),
        ("execution", &ticket.execution_id),
        ("attempt", &ticket.attempt_id),
    ] {
        need(
            reader.entity(&format!("{kind}:{id}"))?.is_none(),
            "previous calibration already admitted work",
        )?;
    }
    }
    let old_target: TargetEnrollment = parse(&member(&origin, archives, "target_enrollment")?)?;
    let [enrolled] = new.activation.capabilities.as_slice() else { return Err(invalid("missing selected calibration target")); };
    let old_cap = old
        .document
        .capabilities
        .first()
        .ok_or_else(|| invalid("previous capability missing"))?;
    need(
        old_target.capability_id == target.capability_id
            && old_cap.target() == target_sha256(&old_target)?
            && enrolled.id() == target.capability_id
            && enrolled.target() == target_sha256(target)?
            && selected_journal(&old_target.work_root, &target.work_root, new.replacement.is_some()),
        "previous target enrollment differs",
    )?;
    Ok(())
}

/// A correction before first admission must retain its original directory.
/// A settled replacement enrolls a fresh directory under the same guest
/// path and filesystem, leaving the original directory as independent evidence.
fn selected_journal(old: &DirectoryIdentity, new: &DirectoryIdentity, settled_replacement: bool) -> bool {
    if !settled_replacement {
        return old == new;
    }
    old.path == new.path && old.path.is_absolute()
        && old.device != 0 && old.device == new.device
        && old.inode != 0 && new.inode != 0 && old.inode != new.inode
}

#[cfg(test)]
mod journal_tests {
    use super::{selected_journal, DirectoryIdentity};

    #[test]
    fn settled_replacement_selects_its_own_journal_on_the_same_mount() {
        let old = DirectoryIdentity { path: "/private/sender-journal".into(), device: 17, inode: 41 };
        let successor = DirectoryIdentity { inode: 42, ..old.clone() };
        assert!(selected_journal(&old, &old, false));
        assert!(!selected_journal(&old, &successor, false));
        assert!(!selected_journal(&old, &old, true));
        assert!(selected_journal(&old, &successor, true));
        for wrong in [
            DirectoryIdentity { inode: 0, ..successor.clone() },
            DirectoryIdentity { device: 18, ..successor.clone() },
            DirectoryIdentity { path: "/other/journal".into(), ..successor.clone() },
        ] {
            assert!(!selected_journal(&old, &wrong, true));
        }
    }
}

/// Historical evidence only. A referenced preparation cannot authorize a new command.
pub(crate) fn historical_preparation(
    active: &core::ActivationData, activated: &Envelope, private: &ArtifactStore, archives: &ArchiveStore,
) -> Result<Preparation, LabError> {
    let origin = original(active, private)?;
    let core::Evidence::Activate { document, fence, .. } = &origin.evidence else {
        return Err(invalid("missing original calibration activation evidence"));
    };
    need(origin.schema_version == 1 && &origin.command == activated && document == &active.document
        && fence == &active.fence && origin.generation == active.document.target_generation,
        "original calibration activation and receipt differ")?;
    let prep: Preparation = parse(&member(&origin, archives, "preparation")?)?;
    need(prep.activation == *document && prep.policy.activation_sha256 == active.activation_id,
        "original calibration preparation differs from committed activation")?;
    Ok(prep)
}
