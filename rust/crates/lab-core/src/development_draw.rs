//! One prospective Tiny development draw. Seed selection is reproducible, not secret.
use super::*;
use crate::evaluation::prospective::{Descriptor, Draw};
use crate::investigator_tools::prediction::Plan;

pub const COMMAND: &str = "episode.allocate_development_draw";
pub const RELEASE: &str = "76dede7c0f35d2b12ce93bf3ea4fee92ba537777deab6512c39e32e7871b9692";
pub const NUMPY: &str = "1.26.4";
const DOMAIN: &[u8] = b"research-lab/tiny-development-draw/receipt-seed/v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub session_id: String,
    pub investigation_id: String,
    #[serde(default, deserialize_with = "activation::present_digest")]
    pub operating_policy_id: Option<String>,
}

pub fn request(command: &Envelope) -> Result<Request, LabError> {
    let r: Request = payload(&command.payload)?;
    validate_id(&r.session_id)?;
    validate_id(&r.investigation_id)?;
    if let Some(id) = &r.operating_policy_id {
        validate_id(id)?;
    }
    Ok(r)
}

/// Legacy commands replay with their original release, even after a policy installation.
/// Explicit policy selection binds a new allocation to one currently admitted Tiny worker.
pub fn allocation_release(
    command: &Envelope, reader: &impl StateReader, selection: Option<&str>,
) -> Result<&'static str, LabError> {
    let Some(id) = selection else { return Ok(RELEASE); };
    let policy = operating_policy::retained(reader)?.ok_or_else(|| conflict("draw policy missing"))?;
    let (pointer, active) = activation::require_active(reader)?
        .ok_or_else(|| conflict("draw activation missing"))?;
    policy.validate_activation(&active.document)?;
    if id != policy.policy_id {
        return Err(conflict("draw policy differs from current selection"));
    }
    for k in ["operating_policy_current:active".to_owned(), key("operating_policy", id),
              pointer.key, key("authority_activation", &active.activation_id)] {
        let entity = required(reader, &k)?;
        if command.preconditions.get(&k) != Some(&entity.version) {
            return Err(conflict("draw policy or activation precondition missing or stale"));
        }
    }
    let selected = active.document.capabilities.iter().any(|cap| matches!(cap,
        activation::Capability::Tiny { capability_id, evaluation_release_sha256: Some(release), .. }
            if release == activation::POLICY_DRAW && policy.capabilities.contains(capability_id)));
    if !selected {
        return Err(conflict("current policy does not select the qualified hosted draw worker"));
    }
    Ok(activation::POLICY_DRAW)
}

pub fn qualified_release(release: &str) -> bool {
    matches!(release, RELEASE | activation::POLICY_DRAW)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub schema_version: u32,
    pub session_id: String,
    pub investigation_id: String,
    pub investigator_id: String,
    pub prediction_command_id: String,
    pub prediction_sequence: u64,
    pub prediction_head: String,
    pub prediction_request_hash: String,
    pub plan_sha256: String,
    pub comparison: Plan,
    pub source_collection_id: String,
    pub transport_profile: String,
    pub numerical_release_sha256: String,
    pub draw: Draw,
}

impl Allocation {
    pub fn has_qualified_release(&self) -> bool {
        matches!((self.schema_version, self.numerical_release_sha256.as_str()),
            (1, RELEASE) | (2, activation::POLICY_DRAW))
            && self.comparison.registered_comparison.as_ref().is_none_or(|r| {
                r.evaluation_release_sha256 == self.numerical_release_sha256
            })
    }
}

fn available_seed(seed: u32) -> bool {
    !matches!(seed, 26100801..=26100804 | 940000001 | 940000002)
}

pub fn derive(
    generation: &str,
    head: &str,
    request_hash: &str,
    fixture: bool,
) -> Result<Draw, LabError> {
    validate_id(generation)?;
    validate_digest(head)?;
    validate_digest(request_hash)?;
    let basis = canonical_record_bytes(&json!([generation, head, request_hash]))?;
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(basis);
    let mut seed = None;
    for counter in 0u32..128 {
        let mut sample = hasher.clone();
        sample.update(counter.to_be_bytes());
        let bytes = sample.finalize();
        let candidate = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if available_seed(candidate) {
            seed = Some(candidate);
            break;
        }
    }
    let seed = seed.ok_or_else(|| conflict("no eligible deterministic draw seed"))?;
    let descriptor = Descriptor {
        profile: evaluation::prospective::DRAW.into(),
        purpose: if fixture { "fixture" } else { "episode" }.into(),
        seed: if fixture { 940000001 + seed % 2 } else { seed },
        boundary_sha256: head.into(),
        generator_sha256: evaluation::prospective::GENERATOR.into(),
        numpy_version: NUMPY.into(),
        world_count: 256,
        primary_metric: "post_edit_mse".into(),
    };
    let descriptor_sha256 = format!(
        "{:x}",
        Sha256::digest(canonical_record_bytes(&to_value(&descriptor)?)?)
    );
    let draw = Draw {
        descriptor,
        descriptor_sha256,
        confirmation_comparison: "unknown".into(),
        other_prior_draws_comparison: "unknown".into(),
    };
    draw.validate_purpose(if fixture { "fixture" } else { "episode" })?;
    Ok(draw)
}

/// The model has already passed accepted-model and source-index verification.
pub fn check_child_lineage(
    investigation: &str,
    plan: &Plan,
    model: &models::AcceptedModelData,
) -> Result<(), LabError> {
    check_child_request(investigation, plan, model)?;
    if plan.profile != investigator_tools::prediction::DRAW_PLAN_PROFILE
        || model.ancestor_checkpoint_sha256 != plan.parent_checkpoint_sha256 {
        return Err(conflict("child ancestor differs from original forecast parent"));
    }
    Ok(())
}

fn check_child_request(
    investigation: &str,
    plan: &Plan,
    model: &models::AcceptedModelData,
) -> Result<(), LabError> {
    if !matches_condition(plan, model)
        || model.investigation_id != investigation
        || model.completed_updates != 4096
        || model.sampler_start_cursor != 0
        || model.source.checkpoint_sha256 != plan.parent_checkpoint_sha256
        || model.request_sha256 != plan.intervention_sha256
    {
        return Err(conflict("child differs from forecast intervention or immediate parent"));
    }
    Ok(())
}

fn matches_condition(plan: &Plan, model: &models::AcceptedModelData) -> bool {
    use investigator_tools::prediction::{DRAW_PLAN_PROFILE, REGISTERED_PLAN_PROFILE};
    match (plan.profile.as_str(), &plan.registered_comparison) {
        (DRAW_PLAN_PROFILE, None) => model.arm == "residual",
        (REGISTERED_PLAN_PROFILE, Some(r)) => model.arm == r.condition.as_str()
            && model.adapter_release_sha256 == r.training_release_sha256,
        _ => false,
    }
}

/// Verify the frozen, already registered comparator in the forecast's own investigation.
pub(crate) fn check_prediction_parent(
    reader: &impl StateReader, investigation: &str, plan: &Plan,
    registered: &investigator_tools::prediction::RegisteredComparison,
) -> Result<(), LabError> {
    let parent = models::capture_source_binding(reader, &registered.parent_model_id)?;
    check_evaluation_model(reader, investigation, plan, &parent, false)
}

fn registered(
    reader: &impl StateReader,
    binding: &models::SourceModelBinding,
) -> Result<models::AcceptedModelData, LabError> {
    models::check_source_binding(reader, binding)?;
    let entity = required(reader, &key("accepted_model", &binding.model_id))?;
    if entity.kind != "accepted_model" {
        return Err(corrupt("registered draw model record differs"));
    }
    parse_stored(&entity.data)
}

fn check_initial_checkpoint(
    investigation: &str,
    plan: &Plan,
    parent: &models::AcceptedModelData,
) -> Result<(), LabError> {
    if !matches_condition(plan, parent)
        || parent.investigation_id != investigation
        || parent.checkpoint.sha256 != plan.parent_checkpoint_sha256
        || plan.registered_comparison.as_ref().is_some_and(|r| r.parent_model_id != parent.model_id)
        || parent.completed_updates != 0
        || parent.sampler_cursor != 0
        || parent.source.relationship != "initialization_asset"
        || parent.source_model.is_some()
        || parent.ancestor_checkpoint_sha256 != parent.source.checkpoint_sha256
        || parent.ancestor_manifest_sha256 != parent.source.manifest_sha256
    {
        return Err(conflict("comparator differs from the forecast initialization checkpoint"));
    }
    Ok(())
}

/// Resolve each registered evaluation source through its immutable collection index.
/// In a split initialize/train run, the parent that makes predictions is the
/// update-zero checkpoint. The training binding still names the original asset.
pub fn check_evaluation_model(
    reader: &impl StateReader,
    investigation: &str,
    plan: &Plan,
    binding: &models::SourceModelBinding,
    child: bool,
) -> Result<(), LabError> {
    let model = registered(reader, binding)?;
    if !child {
        return check_initial_checkpoint(investigation, plan, &model);
    }
    let Some(source) = &model.source_model else {
        return check_child_lineage(investigation, plan, &model);
    };
    check_child_request(investigation, plan, &model)?;
    let parent = registered(reader, source)?;
    check_initial_checkpoint(investigation, plan, &parent)?;
    if model.source.relationship != "continuation_source"
        || (plan.registered_comparison.is_some() && model.operational_plan_sha256 != format!(
            "{:x}", Sha256::digest(canonical_record_bytes(&to_value(plan)?)?)))
        || model.binding != parent.binding
        || model.ancestor_checkpoint_sha256 != parent.ancestor_checkpoint_sha256
        || model.ancestor_manifest_sha256 != parent.ancestor_manifest_sha256
        || model.parent_tensor_digest != parent.parent_tensor_digest
    {
        return Err(conflict("child continuation does not preserve its parent's training binding"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn episode_is_domain_separated_reproducible_and_fixture_is_ineligible() {
        let h = "1".repeat(64);
        let r = "2".repeat(64);
        let d = derive("generation", &h, &r, false).unwrap();
        d.validate().unwrap();
        assert_eq!(d.descriptor.seed, 2545183762);
        assert_eq!(d, derive("generation", &h, &r, false).unwrap());
        assert_ne!(
            d.descriptor.seed,
            derive("other", &h, &r, false).unwrap().descriptor.seed
        );
        assert_ne!(
            d.descriptor.seed,
            derive("generation", &r, &h, false).unwrap().descriptor.seed
        );
        assert!(derive("generation", &h, &r, true)
            .unwrap()
            .validate()
            .is_err());
        for seed in [26100801, 26100802, 26100803, 26100804, 940000001, 940000002] {
            assert!(!available_seed(seed));
        }
    }
}
