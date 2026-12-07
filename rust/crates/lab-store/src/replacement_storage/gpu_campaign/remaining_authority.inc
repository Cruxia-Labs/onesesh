/// Private capability constructed from immutable, root-owned administrative
/// input. It has no network representation in the command API.
pub struct RemainingAuthority(Opening);

impl RemainingAuthority {
    fn checked(opening: Opening, raw: &[u8], role: &super::cloud_fence::Window, role_sha: &str)
        -> Result<Self,LabError>
    {
        let source = opening.validate_remaining()?;
        lab_core::validate_digest(role_sha)?;
        let value = lab_core::decode_record_json(raw)?;
        require(canonical_record_bytes(&value)? == raw && hash(raw) == opening.owner_grant_sha256,
                "different or noncanonical owner authorization")?;
        role.validate()?;
        if source.carried_parent.is_some() {
            Self::check_claim_authorization(&opening,&value,role,role_sha)?;
            return Ok(Self(opening));
        }
        let deadline=value["recovery_host_deadline_unix"].as_u64().ok_or_else(||storage("missing host retention deadline"))?;
        let approval=value["decision_reference"].as_str().ok_or_else(||storage("missing original owner decision"))?;
        lab_core::validate_id(approval)?;
        let use_id = record_hash(&json!({"campaign_sha256":opening.campaign_sha256,"role":"inspector"}))?;
        let expected = json!({"authorized":true,"conditions":["original-modal-reply-verifier-pass","stopped-ledger-copy-rehearsal-pass"],
            "decision_reference":approval,"gpu_stage_ceiling_nano_usd":30_000_000_000u64,
            "host":"research-lab-alpha-003","includes_explicit_recovery":true,"original_attempt":format!("attempt_{}",&use_id[32..]),
            "original_sequence":source.closed.sequence,"preserve_inspector_hold_nano_usd_until_verified_billing":1_728_000_000u64,
            "private_collection":{"admissions_paused":true,"operations":1,"original_attempt_only":true,"reporting_port_closed":true},
            "recovery_host_ceiling_nano_usd":25_000_000_000u64,"recovery_host_deadline_unix":deadline,
            "remaining_window":{"attempts_per_role":1,"automatic_retries":0,"coordinator_starts":1,"count":1,"maximum_seconds":7200,
                "restore_ssh_only_on_completion_or_abort":true,"serial_roles":["parent","writer","read_update2","read_update3"],"starts_after_canonical_inspector_receipt":true},
            "schema":"owner-olmo-paused-collection-and-four/1"});
        require(value == expected && source.closed.sequence.checked_add(1) == Some(source.inspector.sequence)
            && role.generation == "rust-paused-authority-2881"
            && role.schema == "olmo-replacement-role-window/1" && role.activation_sha256 == opening.activation_sha256
            && role_sha == opening.role_window_sha256 && role.valid_from_unix_seconds == opening.start_unix_seconds
            && role.valid_until_unix_seconds == opening.end_unix_seconds && role.valid_until_unix_seconds <= deadline,
            "original owner grant or selected role window differs")?;
        Ok(Self(opening))
    }
    #[cfg(target_os="linux")]
    pub fn load(opening: Opening, grant: &crate::activation::FilePin, window: &crate::activation::FilePin) -> Result<Self,LabError> {
        let read = |pin: &crate::activation::FilePin, max| {
            lab_core::validate_digest(&pin.sha256)?;
            let (raw,_) = crate::root_observation::protected_config(&pin.path,max)?;
            require(hash(&raw) == pin.sha256,"changed manager input")?;
            Ok::<Vec<u8>,LabError>(raw)
        };
        let owner = read(grant,8192)?;
        let raw = read(window,16384)?;
        let value = lab_core::decode_record_json(&raw)?;
        require(canonical_record_bytes(&value)? == raw,"noncanonical manager role window")?;
        let role = serde_json::from_value(value).map_err(storage)?;
        Self::checked(opening,&owner,&role,&window.sha256)
    }
}
impl RemainingAuthority {
    fn check_claim_authorization(opening: &Opening, value: &Value, role: &super::cloud_fence::Window,
                                 role_sha: &str) -> Result<(),LabError> {
        let source=opening.validate_remaining()?;
        let carry=source.carried_parent.as_ref().ok_or_else(||storage("missing carried parent"))?;
        let decision=value["decision_reference"].as_str().ok_or_else(||storage("missing owner decision"))?;
        lab_core::validate_id(decision)?;
        let attempt=carry.claim.command_id.strip_suffix("-claim").ok_or_else(||storage("different parent claim"))?;
        let expected=json!({"schema":"owner-olmo-claimed-parent-continuation/1","authorized":true,
            "decision_reference":decision,"host":"research-lab-alpha-003","source_head":source.closed.head,
            "source_sequence":source.closed.sequence,"predecessor_epoch_sha256":source.predecessor_epoch_sha256,
            "original_attempt":attempt,"original_claim_sequence":carry.claim.sequence,"original_claim_request_hash":carry.claim.request_hash,
            "gpu_stage_ceiling_nano_usd":30_000_000_000u64,"recovery_host_ceiling_nano_usd":25_000_000_000u64,
            "recovery_host_deadline_unix":1_796_251_320u64,
            "remaining_window":{"coordinator_starts":1,"count":1,"maximum_seconds":7200,"attempts_per_role":1,
                "automatic_retries":0,"serial_roles":["parent","writer","read_update2","read_update3"],
                "carry_original_parent_reservation":true,"restore_ssh_only_on_completion_or_abort":true}});
        require(value==&expected && role.generation=="rust-paused-authority-2881"
            && role.schema=="olmo-replacement-role-window/1" && role.activation_sha256==opening.activation_sha256
            && role_sha==opening.role_window_sha256 && role.valid_from_unix_seconds==opening.start_unix_seconds
            && role.valid_until_unix_seconds==opening.end_unix_seconds && role.valid_until_unix_seconds<=1_796_251_320,
            "different owner limits or claimed-parent role window")
    }
}
