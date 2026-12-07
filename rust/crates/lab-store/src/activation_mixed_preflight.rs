//! Inspection of a prospective paired target from Store::activation_admission.
//! No verifier is minted, no owned target path is opened and no archive is published.
use super::*;
use crate::tiny_release;

pub(super) fn validate_declared_mixed_profile(doc:&core::ActivationDocument)->Result<(),LabError> {
    core::validate_document(doc)?;
    need(doc.provenance_profile==LINUX && matches!((doc.schema_version,doc.profile.as_str()),
        (2,core::PAIRED_TINY_PROFILE)|(3,core::STAGED_TINY_PROFILE)|(4,core::COMPOSITE_PROFILE)
        |(5,core::POLICY_COMPOSITE_PROFILE)|(6,core::KIMI_SESSION_COMPOSITE_PROFILE)),
        "requested mixed activation profile differs")
}

fn sender_path(doc: &core::ActivationDocument) -> &'static str {
    if production::staged_mixed::uses_policy_sender(doc) {
        tiny_release::POLICY_SENDER_PATH
    } else {
        tiny_release::MIXED_SENDER_PATH
    }
}


#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MixedTargetCheck {
    Matched,
    Mismatch,
    EvidenceUnavailable,
}

#[derive(Debug, Serialize)]
pub struct MixedTargetPreflight {
    pub profile: &'static str,
    pub activation_sha256: String,
    pub sender_sha256: String,
    pub archive_selection_sha256: String,
    pub archives: MixedTargetCheck,
    pub requested_target: MixedTargetCheck,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CollectorInspection {
    Unavailable { code: &'static str },
    Observed { response_sha256: String, original_response_json: String },
}

#[derive(Debug, Serialize)]
pub struct MixedHostInspection {
    pub schema_version: u32,
    pub profile: &'static str,
    pub generation: String,
    pub command_request_sha256: String,
    pub target: MixedTargetPreflight,
    pub collector: CollectorInspection,
}

fn report(check: Result<(), LabError>) -> MixedTargetCheck {
    match check {
        Ok(()) => MixedTargetCheck::Matched,
        Err(LabError::NotFound(_) | LabError::Storage(_)) => MixedTargetCheck::EvidenceUnavailable,
        Err(_) => MixedTargetCheck::Mismatch,
    }
}

impl ActivationSnapshot {
    /// Read the selected root-protected configuration and retained originals,
    /// then explicitly request a current observation outside the Store lock.
    /// This method does not publish, commit, recover or mint a verifier.
    pub fn inspect_mixed_host(
        &self,
        verifier: &FixedOperationalVerifier,
    ) -> Result<MixedHostInspection, LabError> {
        let controls = verifier.controls()?;
        let document = &controls["document"];
        let enrollment_bytes = &controls["enrollment"];
        let enrollment: Enrollment = parse(enrollment_bytes)?;
        let doc:core::ActivationDocument=parse(document)?;
        let (_,selected)=Self::paired_member(&doc,&enrollment)?;
        need(selected.adapter_config.path.as_os_str() == sender_path(&doc),
            "mixed inspection sender path differs")?;
        let (sender, config) = if production::staged_mixed::uses_policy_sender(&doc) {
            let (bytes, config) = tiny_release::MixedSenderConfig::load(&selected.adapter_config.path)?;
            need(hash(&bytes) == selected.adapter_config.sha256,
                "mixed inspection sender digest differs")?;
            (bytes, config)
        } else {
            let bytes = pinned(&selected.adapter_config, 128 * 1024)?;
            let config = tiny_release::MixedSenderConfig::parse(&bytes)?;
            (bytes, config)
        };
        let selection = self.archives.read(&config.target_evidence_sha256).map_err(storage)?;
        let target = self.preflight_archived_mixed_tiny(document, enrollment_bytes, &sender,
            &selection, verifier.expected_uid_for_inspection()?)?;
        let collector = if target.archives != MixedTargetCheck::Matched
            || target.requested_target != MixedTargetCheck::Matched {
            CollectorInspection::Unavailable { code: "selected_source_checks_incomplete" }
        } else if let Some(collector) = &verifier.host_collector {
            let observed = collector.observe(&self.command, &self.generation,
                &target.activation_sha256, &target_sha256(selected)?)?;
            need(observed.is_fresh(), "mixed collector inspection expired")?;
            CollectorInspection::Observed {
                response_sha256: hash(observed.original_bytes()),
                original_response_json: String::from_utf8(observed.original_bytes().to_vec())
                    .map_err(|_| invalid("collector response text differs"))?,
            }
        } else {
            CollectorInspection::Unavailable { code: "collector_not_enrolled" }
        };
        Ok(MixedHostInspection {
            schema_version: 1,
            profile: "mixed_tiny_host_inspection_v1",
            generation: self.generation.clone(),
            command_request_sha256: request_hash(&self.command)?,
            target,
            collector,
        })
    }
    /// Compare frozen candidate inputs to the requested activation and imported
    /// opening. `requested_target` describes the document's selection, not service
    /// installation or directory observation. A fresh peer, host, resources and
    /// custody/fence proof remain the responsibility of the production verifier.
    ///
    /// The archive check is independent. A sound archive can accompany the wrong
    /// request, and an exactly selected target can have missing archive originals.
    /// Neither outcome creates a command, receipt or permission.
    pub fn preflight_archived_mixed_tiny(
        &self,
        document: &[u8],
        enrollment: &[u8],
        sender: &[u8],
        selection: &[u8],
        expected_uid: u32,
    ) -> Result<MixedTargetPreflight, LabError> {
        let core::Command::Activate(request) = core::request(&self.command)? else {
            return Err(invalid(
                "mixed target inspection requires an activation request",
            ));
        };
        need(
            document.len() <= MAX_CONTROL
                && enrollment.len() <= MAX_CONTROL
                && sender.len() <= 128 * 1024
                && selection.len() <= 16 * 1024,
            "mixed preflight inputs exceed bounds",
        )?;
        Ok(MixedTargetPreflight {
            profile: "requested_mixed_tiny_target_preflight_v1",
            sender_sha256: hash(sender),
            archive_selection_sha256: hash(selection),
            requested_target: report(self.declared_mixed_target(
                &request.activation_sha256,
                document,
                enrollment,
                sender,
                selection,
            )),
            activation_sha256: request.activation_sha256,
            archives: report(verify_archived_mixed_tiny_sources(
                &self.archives,
                sender,
                selection,
                expected_uid,
            )),
        })
    }

    fn paired_member<'a>(doc:&'a core::ActivationDocument,enrollment:&'a Enrollment)->Result<(&'a core::Capability,&'a TargetEnrollment),LabError>{
 validate_declared_mixed_profile(doc)?;
 need(enrollment.targets.len()==doc.capabilities.len(),"mixed target count differs")?;
 let cap=doc.capabilities.iter().find(|c|matches!(c,core::Capability::Tiny{..})).ok_or_else(||invalid("mixed capability missing"))?;
 let mut targets=enrollment.targets.iter().filter(|t|t.capability_id==cap.id());
 let target=targets.next().ok_or_else(||invalid("mixed target missing"))?;
 need(targets.next().is_none(),"duplicate mixed target")?;
 Ok((cap,target))
}
pub(super) fn declared_mixed_target(
        &self,
        requested: &str,
        document: &[u8],
        enrollment: &[u8],
        sender: &[u8],
        selection: &[u8],
    ) -> Result<(), LabError> {
        declared_mixed_target(&self.opening, &self.generation,
            &source_records_sha256(&self.source_records)?, requested, document, enrollment, sender, selection)
    }
}

impl FixedOperationalVerifier {
    fn expected_uid_for_inspection(&self) -> Result<u32, LabError> {
        // Immutable image/source ownership is checked against the daemon's
        // actual identity, as in ordinary target acquisition.
        #[cfg(target_os = "linux")]
        { Ok(unsafe { libc::geteuid() }) }
        #[cfg(not(target_os = "linux"))]
        { Err(invalid("mixed host inspection requires Linux")) }
    }
}


pub(super) fn opening_matches(opening:&lab_core::handoff::HandoffData,generation:&str,source_sha256:&str,doc:&core::ActivationDocument)->bool {
 doc.handoff_id==opening.handoff_id && doc.source_authority_sha256==opening.document.source_authority_sha256
 && doc.target_generation==generation && doc.target_generation==opening.document.target_generation
 && doc.target_store_identity_sha256==opening.document.target_store_identity_sha256
 && doc.target_release_sha256==opening.document.target_release_sha256
 && doc.budget_id==opening.document.budget_id && doc.obligation_mapping_sha256==source_sha256
}
pub(super) fn declared_mixed_target(opening:&lab_core::handoff::HandoffData,generation:&str,source_sha256:&str,requested:&str,document:&[u8],enrollment:&[u8],sender:&[u8],selection:&[u8])->Result<(),LabError>{
        let doc: core::ActivationDocument = parse(document)?;
        validate_declared_mixed_profile(&doc)?;
        need(
            hash(document) == requested
                && core::document_id(&doc)? == requested
                && doc.provenance_profile == LINUX
                && doc.enrollment_sha256 == hash(enrollment)
                && opening_matches(opening,generation,source_sha256,&doc),
            "requested mixed activation or opening differs",
        )?;
        let enrollment: Enrollment = parse(enrollment)?;
        let (cap,target)=ActivationSnapshot::paired_member(&doc,&enrollment)?;
        let core::Capability::Tiny{adapter_release_sha256,evaluation_release_sha256:Some(eval),..}=cap else {return Err(invalid("paired Tiny capability missing"));};
        let cfg = tiny_release::MixedSenderConfig::parse(sender)?;
        crate::activation_targets::normalized(&target.work_root.path)?;
        need(
            enrollment.schema_version == 1
                && enrollment.profile == "linux_operational_enrollment_v1"
                && enrollment.handoff_id == doc.handoff_id
                && enrollment.source_records_sha256 == doc.obligation_mapping_sha256
                && target.capability_id == cap.id()
                && target_sha256(target)? == cap.target()
                && target.adapter_config.path.as_os_str() == sender_path(&doc)
                && target.adapter_config.sha256 == hash(sender)
                && (cfg.profile == tiny_release::POLICY_SENDER_PROFILE)
                    == production::staged_mixed::uses_policy_sender(&doc)
                && cfg.training_release.release_sha256 == *adapter_release_sha256
                && cfg.draw_release.release_sha256 == *eval
                && cfg.target_evidence_sha256 == hash(selection)
                && target.work_root.path.as_os_str() == cfg.work_root.as_os_str()
                && target.work_root.path.parent().is_some()
                && target.work_root.device > 0
                && target.work_root.inode > 0,
            "requested mixed target enrollment differs",
        )
}
