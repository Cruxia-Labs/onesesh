//! The setup condition shared by probe, parent, writer and both independent readers.
//! An accepted data-plane receipt carries no GPU start or settlement authority.
use super::*;
use crate::olmo_storage_readiness::Readiness;
use lab_core::olmo::{Campaign, Role};

pub(super) fn require_deployment(
    data: &core::Data,
    generation: &str,
    campaign: &Campaign,
    role: Role,
    sender: &[u8],
    now: u64,
    forward: Option<(&str, Readiness)>,
) -> Result<(), LabError> {
    let refuse = || {
        LabError::Conflict("Fresh GPU start requires all six observed setup steps and matching held volume selection".into())
    };
    let stage = campaign.stages.get(&role).ok_or_else(refuse)?;
    let source = lab_core::decode_record_json(sender)?;
    let deployment = &source["deployment"];
    let steps_observed = match (campaign.schema.as_str(), forward) {
        ("olmo-three-update-campaign/1", None) => {
            data.actions.len() == core::STAGES.len()
                && data
                    .actions
                    .iter()
                    .zip(core::STAGES)
                    .all(|(a, s)| a.step == s && data.observed(a))
        }
        ("olmo-three-update-campaign/2" | "olmo-three-update-campaign/3", Some((enrolled, ready))) => {
            let pin = lab_core::reserved_paid::digest(&ready.reference)?;
            campaign.workspace_readiness_sha256.as_deref() == Some(pin.as_str())
                && enrolled == pin
                && ready.reference.source == "bound_workspace"
                && ready.reference.generation == generation
                && ready.app_id == data.allocation.app_id
                && ready.image_id == data.allocation.image_id
                && ready.app_observation_id == data.allocation.app_observation_id
                && ready.image_observation_id == data.allocation.image_observation_id
                && ready.volume_ids == data.volume_ids
                && ready.volume_ids.get("assets") == Some(&campaign.asset_volume_id)
                && ready.volume_ids.get("scratch") == Some(&campaign.scratch_volume_id)
                && ready.volume_ids.get("publication") == Some(&campaign.publication_volume_id)
        }
        _ => false,
    };
    if !steps_observed
        || lab_accounting::execution_contribution(&data.storage)
            .map_err(storage)?
            .reserved_nano_usd
            .get()
            != i128::from(core::STORAGE)
        || data.allocation.generation != generation
        || now
            >= data
                .allocation
                .valid_from_unix_seconds
                .checked_add(core::RETENTION_SECONDS)
                .ok_or_else(refuse)?
        || sagrada_lab::sha256(sender) != stage.sender_release_sha256
        || lab_core::reserved_paid::digest(deployment)? != stage.deployment_sha256
        || deployment["app_id"] != data.allocation.app_id
        || deployment["image_id"] != data.allocation.image_id
        || deployment["volumes"] != serde_json::to_value(&data.volume_ids).map_err(storage)?
        || deployment["image_manifest_sha256"] != lab_core::olmo::WORKER_IMAGE
        || deployment["workspace_id"] != campaign.workspace_id
        || sagrada_lab::sha256(campaign.workspace_id.as_bytes())
            != lab_core::olmo_setup_effect::WORKSPACE_SHA
    {
        return Err(refuse());
    }
    Ok(())
}
