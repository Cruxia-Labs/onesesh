//! Explicit staged installed-worker contracts. These codecs confer no authority.
//! Legacy ResourceProof/PolicyDocument bytes and command paths are unchanged.
use crate::{validate_digest, LabError};
pub mod runtime;
pub mod scope;
use serde::{Deserialize, Serialize};
pub const PROOF_PROFILE: &str = "fixed_existing_host_staged_effects_v1";
pub const MEMORY_PROOF_PROFILE: &str = "fixed_existing_host_staged_effects_v2";
pub const POLICY_PROFILE: &str = "existing_host_staged_window_effects_v5";
pub const ENROLL_COMMAND: &str = "authority.existing_host_enroll_staged";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstalledWorkerContractV1 {
    pub schema_version: u32,
    pub profile: String,
    pub worker_release_sha256: String,
    pub sender_configuration_sha256: String,
    pub image_id: String,
    pub create_inspect_start_contract_sha256: String,
    pub maximum_memory_bytes: u64,
    pub maximum_scratch_bytes: u64,
    pub maximum_pids: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LifecycleBoundsV1 {
    pub maximum_new_worker_starts: u32,
    pub primary_volume_growth_bytes: u64,
    pub primary_volume_growth_inodes: u64,
    pub journal_growth_bytes: u64,
    pub journal_growth_inodes: u64,
    pub retained_collection_bytes: u64,
    pub retained_collection_inodes: u64,
    pub mechanism_sources_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EngineVolumeBoundsV1 {
    pub volume_identity_sha256: String,
    pub measured_free_bytes: u64,
    pub measured_free_inodes: u64,
    pub maximum_growth_bytes: u64,
    pub maximum_growth_inodes: u64,
    pub minimum_headroom_bytes: u64,
    pub minimum_headroom_inodes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemoryCapacityV1 {
 pub runtime_volume_identity_sha256:String,
 pub runtime_journal_capacity_bytes:u64,
 pub runtime_journal_capacity_inodes:u64,
 pub worker_memory_bytes:u64,
 pub supervisor_memory_bytes:u64,
 pub engineering_reserve_bytes:u64,
 pub scratch_allowance_bytes:u64,
 pub minimum_mem_available_bytes:u64,
 pub swap_credit_bytes:u64,
 pub engineering_reserve_is_hard_cap:bool,
}
impl MemoryCapacityV1 {
 pub fn validate_shape(&self)->Result<(),LabError>{
  validate_digest(&self.runtime_volume_identity_sha256)?;
  let bad=||LabError::Invalid("staged memory capacity differs".into());
  if self.runtime_journal_capacity_bytes==0 || self.runtime_journal_capacity_inodes==0 || self.worker_memory_bytes!=2147483648 || self.supervisor_memory_bytes!=536870912 || self.engineering_reserve_bytes!=2147483648 || self.scratch_allowance_bytes!=83886080 || self.swap_credit_bytes!=0 || self.engineering_reserve_is_hard_cap {return Err(bad());}
  let total=[self.runtime_journal_capacity_bytes,self.worker_memory_bytes,self.supervisor_memory_bytes,self.engineering_reserve_bytes,self.scratch_allowance_bytes].into_iter().try_fold(0u64,|a,b|a.checked_add(b)).ok_or_else(bad)?;
  if total>self.minimum_mem_available_bytes{return Err(bad());} Ok(())
 }
}
fn nonnull_memory<'de,D:serde::Deserializer<'de>>(d:D)->Result<Option<MemoryCapacityV1>,D::Error>{MemoryCapacityV1::deserialize(d).map(Some)}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceProofV1 {
    pub schema_version: u32,
    pub profile: String,
    pub host_identity_sha256: String,
    pub allocated_volume_sha256: String,
    pub publication_guard_identity_sha256: String,
    pub original_evidence_sha256: String,
    pub installed_worker: InstalledWorkerContractV1,
    pub engine_volume: EngineVolumeBoundsV1,
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="nonnull_memory")]
    pub memory_capacity:Option<MemoryCapacityV1>,
    pub supervised_engine_boundary_sha256: String,
    pub finite_scope_source_sha256: String,
    pub selected_authority_provenance_sha256: String,
    pub retention_backup_closure_sha256: String,
    pub lifecycle: LifecycleBoundsV1,
    pub measured_free_bytes: u64,
    pub minimum_headroom_bytes: u64,
    pub observed_at_unix_seconds: u64,
}
impl ResourceProofV1 {
    /// Structural consistency only. Only an owned Store assembly may admit it.
    pub fn validate_shape(&self) -> Result<(), LabError> {
        let bad = || LabError::Invalid("staged resource proof shape differs".into());
        let e = &self.engine_volume;
        validate_digest(&e.volume_identity_sha256)?;
        if [
            e.maximum_growth_bytes,
            e.maximum_growth_inodes,
            e.minimum_headroom_bytes,
            e.minimum_headroom_inodes,
        ]
        .contains(&0)
            || e.maximum_growth_bytes
                .checked_add(e.minimum_headroom_bytes)
                .is_none_or(|v| v > e.measured_free_bytes)
            || e.maximum_growth_inodes
                .checked_add(e.minimum_headroom_inodes)
                .is_none_or(|v| v > e.measured_free_inodes)
        {
            return Err(bad());
        }
        let w = &self.installed_worker;
        let b = &self.lifecycle;
        match (self.schema_version,self.profile.as_str(),self.memory_capacity.as_ref()){
 (1,PROOF_PROFILE,None)=>{},(2,MEMORY_PROOF_PROFILE,Some(m))=>{m.validate_shape()?;if m.worker_memory_bytes!=w.maximum_memory_bytes{return Err(bad());}},_=>return Err(bad()),
 }
        if w.schema_version != 1
            || w.profile != "installed_tiny_create_inspect_start_v1"
            || !(1..=16).contains(&b.maximum_new_worker_starts)
            || self.observed_at_unix_seconds == 0
        {
            return Err(bad());
        }
        for hash in [
            &self.host_identity_sha256,
            &self.allocated_volume_sha256,
            &self.publication_guard_identity_sha256,
            &self.original_evidence_sha256,
            &self.supervised_engine_boundary_sha256,
            &self.finite_scope_source_sha256,
            &self.selected_authority_provenance_sha256,
            &self.retention_backup_closure_sha256,
            &b.mechanism_sources_sha256,
            &w.worker_release_sha256,
            &w.sender_configuration_sha256,
            &w.create_inspect_start_contract_sha256,
        ] {
            validate_digest(hash)?;
        }
        validate_digest(w.image_id.strip_prefix("sha256:").ok_or_else(bad)?)?;
        if [
            w.maximum_memory_bytes,
            w.maximum_scratch_bytes,
            b.primary_volume_growth_bytes,
            b.primary_volume_growth_inodes,
            b.journal_growth_bytes,
            b.journal_growth_inodes,
            b.retained_collection_bytes,
            b.retained_collection_inodes,
            self.minimum_headroom_bytes,
        ]
        .contains(&0)
            || w.maximum_pids == 0
        {
            return Err(bad());
        }
        let required = b
            .primary_volume_growth_bytes
            .checked_add(b.retained_collection_bytes)
            .and_then(|v| v.checked_add(self.minimum_headroom_bytes))
            .ok_or_else(bad)?;
        if self.measured_free_bytes < required {
            return Err(bad());
        }
        Ok(())
    }
}
/// Version5 selects a different proof representation; it does not reinterpret
/// the legacy process_namespace/protected_path_network/tmpfs measurement fields.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyEnvelopeV5 {
    pub schema_version: u32,
    pub profile: String,
    pub window_policy: super::PolicyDocument,
    pub resource_profile: String,
}
impl PolicyEnvelopeV5 {
    pub fn validate_shape(&self) -> Result<(), LabError> {
        if self.schema_version != 5
            || self.profile != POLICY_PROFILE
            || self.window_policy.schema_version != 4
            || !self.window_policy.valid_release_roles()
        {
            return Err(LabError::Invalid("staged policy envelope differs".into()));
        }
        if self.resource_profile != PROOF_PROFILE && self.resource_profile != MEMORY_PROOF_PROFILE {
            return Err(LabError::Invalid(
                "staged policy proof selector differs".into(),
            ));
        }
        Ok(())
    }
}
/// Enrollment binds fresh evidence separately from stable policy identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentEvidenceV1 {
    pub schema_version: u32,
    pub profile: String,
    pub policy: PolicyEnvelopeV5,
    pub resource: ResourceProofV1,
}
impl EnrollmentEvidenceV1 {
    pub fn validate_shape(&self) -> Result<(), LabError> {
        self.policy.validate_shape()?;
        self.resource.validate_shape()?;
        let d = &self.policy.window_policy;
        let p = &self.resource;
        if self.schema_version != 1
            || self.profile != "existing_host_staged_enrollment_evidence_v1"
            || self.policy.resource_profile != p.profile
            || p.installed_worker.sender_configuration_sha256 != d.sender_config_sha256
            || p.installed_worker.maximum_scratch_bytes != d.scratch_limit_bytes
            || p.original_evidence_sha256 != d.resource_evidence_sha256
            || d.operating_window
                .as_ref()
                .map(|w| w.maximum_new_worker_starts)
                != Some(p.lifecycle.maximum_new_worker_starts)
        {
            return Err(LabError::Invalid(
                "staged enrollment evidence selection differs".into(),
            ));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn proof() -> ResourceProofV1 {
        let h = "a".repeat(64);
        serde_json::from_value(json!({"schema_version":1,"profile":PROOF_PROFILE,"host_identity_sha256":h,"allocated_volume_sha256":h,"publication_guard_identity_sha256":h,"original_evidence_sha256":h,"engine_volume":{"volume_identity_sha256":h,"measured_free_bytes":1000,"measured_free_inodes":100,"maximum_growth_bytes":100,"maximum_growth_inodes":2,"minimum_headroom_bytes":100,"minimum_headroom_inodes":2},"installed_worker":{"schema_version":1,"profile":"installed_tiny_create_inspect_start_v1","worker_release_sha256":h,"sender_configuration_sha256":h,"image_id":format!("sha256:{h}"),"create_inspect_start_contract_sha256":h,"maximum_memory_bytes":2147483648u64,"maximum_scratch_bytes":1024,"maximum_pids":64},"supervised_engine_boundary_sha256":h,"finite_scope_source_sha256":h,"selected_authority_provenance_sha256":h,"retention_backup_closure_sha256":h,"lifecycle":{"maximum_new_worker_starts":2,"primary_volume_growth_bytes":100,"primary_volume_growth_inodes":2,"journal_growth_bytes":100,"journal_growth_inodes":2,"retained_collection_bytes":100,"retained_collection_inodes":2,"mechanism_sources_sha256":h},"measured_free_bytes":1000,"minimum_headroom_bytes":100,"observed_at_unix_seconds":1})).unwrap()
    }
    #[test]
    fn staged_codec_has_no_legacy_measured_namespace_substitution() {
        let p = proof();
        p.validate_shape().unwrap();
        let v = serde_json::to_value(p).unwrap();
        assert!(v.get("process_namespace_sha256").is_none());
        assert!(serde_json::from_value::<super::super::ResourceProof>(v.clone()).is_err());
        let mut wrong = v;
        wrong["process_namespace_sha256"] = json!("a".repeat(64));
        assert!(serde_json::from_value::<ResourceProofV1>(wrong).is_err());
    }
    #[test]
    fn staged_bounds_reject_overflow_missing_retention_and_insufficient_free() {
        let mut p = proof();
        p.lifecycle.primary_volume_growth_bytes = u64::MAX;
        assert!(p.validate_shape().is_err());
        let mut p = proof();
        p.lifecycle.retained_collection_bytes = 0;
        assert!(p.validate_shape().is_err());
        let mut p = proof();
        p.measured_free_bytes = 299;
        assert!(p.validate_shape().is_err());
    }
    #[test]
    fn staged_enrollment_requires_exact_scratch_and_package_identity() {
        let p = proof();
        let h = "a".repeat(64);
        let d=serde_json::from_value(serde_json::json!({"schema_version":4,"profile":super::super::PROFILE_V4,"handoff_id":"h","source_inventory_sha256":h,"budget_id":"b","activation_id":"a","activation_current_version":1,"capability_id":"c","target_enrollment_sha256":h,"adapter_release_sha256":crate::activation::MIXED_TRAIN,"evaluation_release_sha256":crate::activation::MIXED_DRAW,"sender_config_sha256":h,"standing_authority_sha256":h,"collector_release_sha256":h,"resource_evidence_sha256":h,"maximum_timeout_seconds":1,"maximum_input_bytes":1,"maximum_output_bytes":1,"maximum_scope_entries":1,"scratch_limit_bytes":1024,"retention_allocation_bytes":100,"proof_publication_partition_bytes":1,"retained_bytes_per_execution":2,"command_metadata_bytes":1,"valid_from_unix_seconds":1,"valid_until_unix_seconds":2,"authorized_host_until_unix_seconds":3,"operating_window":{"schema_version":1,"profile":super::super::operating_window::PROFILE,"generation":"g","window_id":"w","manifest_sha256":h,"maximum_new_worker_starts":2,"valid_from_unix_seconds":1,"valid_until_unix_seconds":2}})).unwrap();
        let e = EnrollmentEvidenceV1 {
            schema_version: 1,
            profile: "existing_host_staged_enrollment_evidence_v1".into(),
            policy: PolicyEnvelopeV5 {
                schema_version: 5,
                profile: POLICY_PROFILE.into(),
                window_policy: d,
                resource_profile: PROOF_PROFILE.into(),
            },
            resource: p,
        };
        e.validate_shape().unwrap();
        let mut changed = e.clone();
        changed.resource.installed_worker.maximum_scratch_bytes += 1;
        assert!(changed.validate_shape().is_err());
        let mut changed = e.clone();
        changed.resource.original_evidence_sha256 = "b".repeat(64);
        assert!(changed.validate_shape().is_err());
        let mut changed = e;
        changed.resource.engine_volume.measured_free_inodes = 1;
        assert!(changed.validate_shape().is_err());
    }
}

#[cfg(test)]
mod memory_tests {
 use super::*;
 #[test]
 fn staged_memory_capacity_is_finite_no_swap_and_not_a_quota(){
 let m=MemoryCapacityV1{runtime_volume_identity_sha256:"a".repeat(64),runtime_journal_capacity_bytes:1<<30,runtime_journal_capacity_inodes:100,worker_memory_bytes:2147483648,supervisor_memory_bytes:536870912,engineering_reserve_bytes:2147483648,scratch_allowance_bytes:83886080,minimum_mem_available_bytes:8<<30,swap_credit_bytes:0,engineering_reserve_is_hard_cap:false};m.validate_shape().unwrap();
 let mut bad=m.clone();bad.minimum_mem_available_bytes=1;assert!(bad.validate_shape().is_err());let mut bad=m.clone();bad.engineering_reserve_is_hard_cap=true;assert!(bad.validate_shape().is_err());let mut bad=m.clone();bad.swap_credit_bytes=1;assert!(bad.validate_shape().is_err());let mut bad=m;bad.runtime_journal_capacity_bytes=u64::MAX;assert!(bad.validate_shape().is_err());
 }
}
