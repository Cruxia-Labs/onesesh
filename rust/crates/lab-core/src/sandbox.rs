//! Reserved paid Sandbox authority over the unchanged Tiny numerical contract.
//! Enrollment is produced by a fixed Store source; JSON is not issuer evidence.
use crate::{execution as ex, remote, *};
use lab_accounting::Money;

pub const PROFILE: &str = "reserved_modal_sandbox_enrollment_v1";
pub const ASSURANCE: &str = "reserved_paid_effect_v1";
pub const QUALIFICATION: &str = "qualified_modal_sandbox_channel_v1";
pub const SOURCE_PROFILE: &str = "qualified_fixed_sdk_sandbox_v1";
pub const SYSTEMD_SOURCE_PROFILE: &str = "qualified_fixed_sdk_sandbox_systemd_v2";
pub const FIXTURE_SOURCE_PROFILE: &str = "sandbox_test_fixture_source_v1";

/// Closed source-profile selection only. The Store must still acquire and
/// verify the matching sealed origin; a profile string is not issuer evidence.
pub fn is_production_source(profile: &str) -> bool {
    matches!(profile, SOURCE_PROFILE | SYSTEMD_SOURCE_PROFILE)
}

#[cfg(test)]
mod source_profile_tests {
    #[test]
    fn production_profile_selection_is_closed_and_is_not_issuer_evidence() {
        assert!(super::is_production_source(super::SOURCE_PROFILE));
        assert!(super::is_production_source(super::SYSTEMD_SOURCE_PROFILE));
        for profile in [super::FIXTURE_SOURCE_PROFILE, "qualified_fixed_sdk_sandbox_systemd_v3", "", "accepted"] {
            assert!(!super::is_production_source(profile));
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentDocument {
    pub schema_version: u32,
    pub profile: String,
    pub generation: String,
    pub handoff_id: Option<String>,
    pub activation_id: Option<String>,
    pub source_inventory_sha256: String,
    pub budget_id: String,
    pub released_authority_nano_usd: Money,
    pub retained_spent_floor_nano_usd: lab_accounting::Total,
    pub retained_hold_floor_nano_usd: lab_accounting::Total,
    pub maximum_reservation_nano_usd: Money,
    pub aggregate_reservation_nano_usd: Money,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub numerical_release_sha256: String,
    pub target: remote::Target,
    pub installed_config_sha256: String,
    pub account_workspace_id: String,
    pub client_reference_sha256: String,
    pub ingress_binding_sha256: String,
    pub allocation_record_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentData {
    pub enrollment_id: String,
    pub document: EnrollmentDocument,
    pub identity_original: remote::ObjectRef,
    pub source_original: remote::ObjectRef,
    pub assurance: String,
    pub producer_profile: String,
    pub legacy_finality_established: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PhaseIntent {
    pub attempt_id: String,
    pub phase: String,
    pub prepared: remote::ObjectRef,
    pub payload: remote::ObjectRef,
    pub consumption_command_id: String,
}
pub const NATIVE_BOOTSTRAP_PREPARE: &str = "native_checkpoint.bootstrap_prepare";
pub const NATIVE_CREATE_CUSTODY: &str = "native_checkpoint.create_custody";
#[cfg(feature="olmo-probe-rehearsal")]
pub const OLMO_FIXTURE_SCOPE:&str="olmo_fixture.report_scope";
pub const OLMO_SCOPE: &str = "olmo_gpu.scope_issue";
pub const OLMO_REPORT: &str = "olmo_gpu.report_retain";
pub const OLMO_STDIN_OBSERVE: &str = "olmo_gpu.stdin_observe";
pub const OLMO_TASK: &str = "olmo_gpu.task";
pub const OLMO_READBACK: &str = "olmo_gpu.readback";
pub const NATIVE_CREATE_OBSERVE: &str = "native_checkpoint.create_observe";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeCreateObservation {
    pub attempt_id: String,
    pub consumption_sequence: u64,
    pub request: remote::ObjectRef,
    pub journal: remote::ObjectRef,
    pub response_frame: Option<remote::ObjectRef>,
    pub response_bound: bool,
}

/// Bounds the exact selected inspector's nested, base64-framed create envelope.
pub const PUBLIC_INSPECTOR_CREATE_CUSTODY_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum NativeCreateProfile {
    #[serde(rename = "olmo-public-inspector-receipt-selection/1")]
    OlmoPublicInspector,
    #[serde(rename="olmo-staged-role-custody/1")]
    OlmoStagedRole,
}

fn native_create_custody_limit(
    profile: Option<NativeCreateProfile>, role: Option<crate::olmo::Role>, request: &str,
) -> Result<u64, LabError> {
    if profile == Some(NativeCreateProfile::OlmoStagedRole) {
        if !role.is_some_and(|r| r.numerical() || (r==crate::olmo::Role::Parent && request==crate::olmo::PARENT)) {
            return Err(invalid("Staged custody requires its owned parent or numerical execution"));
        }
        return Ok(64*1024);
    }
    if profile == Some(NativeCreateProfile::OlmoPublicInspector) {
        if request != crate::olmo::PROBE || role != Some(crate::olmo::Role::Inspector) {
            return Err(invalid("Public inspector custody requires its bound inspector execution"));
        }
        Ok(PUBLIC_INSPECTOR_CREATE_CUSTODY_BYTES as u64)
    } else if role.is_some_and(crate::olmo::Role::numerical) {
        Ok(64 * 1024)
    } else {
        Ok(16 * 1024)
    }
}

#[cfg(test)]
#[test]
fn public_inspector_custody_limit_requires_an_inspector_stage_and_its_request() {
    use crate::olmo::{Role, PARENT, PROBE};
    let successor = Some(NativeCreateProfile::OlmoPublicInspector);
    assert_eq!(native_create_custody_limit(successor, Some(Role::Inspector), PROBE).unwrap(), 32 * 1024);
    for other in [None, Some(Role::Parent), Some(Role::Writer), Some(Role::ReadUpdate2), Some(Role::ReadUpdate3)] {
        assert!(native_create_custody_limit(successor, other, PROBE).is_err());
    }
    assert!(native_create_custody_limit(successor, Some(Role::Inspector), PARENT).is_err());
    assert_eq!(native_create_custody_limit(None, Some(Role::Inspector), PROBE).unwrap(), 16 * 1024);
    assert_eq!(native_create_custody_limit(None, None, PROBE).unwrap(), 16 * 1024);
    assert_eq!(native_create_custody_limit(None, Some(Role::Writer), crate::olmo::WRITER).unwrap(), 64 * 1024);
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeCreateCustody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_profile: Option<NativeCreateProfile>,
    pub attempt_id: String,
    pub claim_command_id: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub request: remote::ObjectRef,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeBootstrapPreparation {
    pub attempt_id: String,
    pub claim_command_id: String,
    pub prepared: remote::ObjectRef,
    pub payload: remote::ObjectRef,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PhaseObservation {
    pub attempt_id: String,
    pub observation_id: String,
    pub phase: String,
    pub state: String,
    pub sandbox_id: Option<String>,
    pub task_id: Option<String>,
    pub prepared: remote::ObjectRef,
    pub source_original: remote::ObjectRef,
    pub raw_response: Option<remote::ObjectRef>,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub on_time: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UsageData {
    pub recipe_sha256: String,
    pub allocated_nano_usd: lab_accounting::Total,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Evidence {
    Enroll { enrollment: EnrollmentData },
    Bootstrap { intent: PhaseIntent },
    Observe { observation: PhaseObservation },
    NativeBootstrap { preparation: NativeBootstrapPreparation },
    NativeCreateCustody { custody: NativeCreateCustody },
    NativeCreateObservation { observation: NativeCreateObservation },
    OlmoReadback { readback: crate::olmo::Readback },
    OlmoTask {task:crate::olmo::NativeTask},
    #[cfg(feature="olmo-probe-rehearsal")]
    OlmoGeneratedReportScope {grant:crate::olmo::PublicationGrant,binding_id:String,source:remote::ObjectRef},
    OlmoGrant {grant:crate::olmo::PublicationGrant,binding_id:String},
    OlmoReport {binding_id:String,request_sha256:String,report:remote::ObjectRef},
    OlmoStdin {observation:NativeCreateObservation},
    OlmoBootstrap {intent:PhaseIntent},
    OlmoReplacementBootstrap { intent: PhaseIntent, source: crate::olmo::RoleSourceUse },
}

fn object(r: &remote::ObjectRef, max: u64) -> Result<(), LabError> {
    validate_digest(&r.sha256)?;
    if r.size_bytes > max {
        return Err(invalid("Sandbox private object bound"));
    }
    Ok(())
}
fn private(
    reader: &impl StateReader,
    refs: &[&remote::ObjectRef],
) -> Result<Vec<Entity>, LabError> {
    let mut found = BTreeMap::new();
    for r in refs {
        object(r, 16 * 1024 * 1024)?;
        found.insert(r.sha256.clone(), r.size_bytes);
    }
    let mut writes = Vec::new();
    for (hash, size) in found {
        let k = key("private_artifact", &hash);
        let d = crate::provider::PrivateArtifactData {
            artifact_sha256: hash.clone(),
            size_bytes: size,
            classification: crate::provider::PRIVATE_CLASS.into(),
        };
        if let Some(e) = read(reader, &k)? {
            let old: crate::provider::PrivateArtifactData = parse_stored(&e.data)?;
            if old != d {
                return Err(conflict("Sandbox private classification differs"));
            }
        } else {
            writes.push(created("private_artifact", &hash, to_value(d)?));
        }
    }
    Ok(writes)
}
pub fn is_command(kind: &str) -> bool {
    #[cfg(feature="olmo-probe-rehearsal")]
    if kind==OLMO_FIXTURE_SCOPE{return true;}
    matches!(
        kind,
        "remote_sandbox.enroll" | "remote_sandbox.bootstrap_consume" | "remote_sandbox.observe"
            | NATIVE_BOOTSTRAP_PREPARE | NATIVE_CREATE_CUSTODY | NATIVE_CREATE_OBSERVE | OLMO_READBACK | OLMO_TASK | OLMO_STDIN_OBSERVE | OLMO_REPORT | OLMO_SCOPE
    )
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    let fields: BTreeSet<&str> = c
        .payload
        .as_object()
        .ok_or_else(|| invalid("Sandbox payload"))?
        .keys()
        .map(String::as_str)
        .collect();
    let expected: BTreeSet<&str> = match c.command_type.as_str() {
        #[cfg(feature="olmo-probe-rehearsal")]
        OLMO_FIXTURE_SCOPE=>["attempt_id","original_sha256"].into_iter().collect(),
        OLMO_SCOPE=>["attempt_id","packet_sha256"].into_iter().collect(),
        OLMO_REPORT => ["attempt_id","report_sha256"].into_iter().collect(),
        OLMO_STDIN_OBSERVE | OLMO_TASK | OLMO_READBACK | NATIVE_CREATE_OBSERVE => ["attempt_id", "journal_sha256"].into_iter().collect(),
        NATIVE_CREATE_CUSTODY => ["attempt_id", "claim_command_id", "request_sha256"].into_iter().collect(),
        NATIVE_BOOTSTRAP_PREPARE => ["attempt_id", "claim_command_id", "prepared_sha256", "payload_sha256"]
            .into_iter().collect(),
        "remote_sandbox.enroll" => ["recipe_sha256"].into_iter().collect(),
        "remote_sandbox.bootstrap_consume" => ["attempt_id", "prepared_sha256", "payload_sha256"]
            .into_iter()
            .collect(),
        "remote_sandbox.observe" => ["attempt_id", "observation_id", "phase"]
            .into_iter()
            .collect(),
        _ => return Err(invalid("unsupported Sandbox command")),
    };
    if fields != expected {
        return Err(invalid("Sandbox payload fields"));
    }
    for name in expected {
        let v = c.payload[name]
            .as_str()
            .ok_or_else(|| invalid("Sandbox payload types"))?;
        if name.ends_with("sha256") {
            validate_digest(v)?;
        } else {
            validate_id(v)?;
        }
    }
    Ok(())
}
fn text<'a>(c: &'a Envelope, name: &str) -> Result<&'a str, LabError> {
    c.payload[name]
        .as_str()
        .ok_or_else(|| invalid("Sandbox payload field"))
}
pub fn capture(c: &Envelope, r: &impl StateReader) -> Result<(), LabError> {
    validate(c)?;
    for (k, v) in &c.preconditions {
        if read(r, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("Sandbox precondition changed"));
        }
    }
    Ok(())
}
pub fn enrollment(
    r: &impl StateReader,
    target: &remote::Target,
) -> Result<(Entity, EnrollmentData), LabError> {
    let e = required(r, &key("sandbox_enrollment", &target.deployment_sha256))?;
    let d: EnrollmentData = parse_stored(&e.data)?;
    if e.version != 1
        || d.enrollment_id != target.deployment_sha256
        || d.document.target != *target
        || d.assurance != ASSURANCE
        || d.legacy_finality_established
    {
        return Err(corrupt("Sandbox enrollment binding differs"));
    }
    validate_document(&d.document)?;
    Ok((e, d))
}
pub fn validate_document(d: &EnrollmentDocument) -> Result<(), LabError> {
    if d.schema_version != 1
        || d.profile != PROFILE
        || d.target.sandbox.is_none()
        || !d.target.function_id.is_empty()
        || d.target.resource_class != ex::ResourceClass::Cpu
        || d.valid_from_unix_seconds >= d.valid_until_unix_seconds
        || d.maximum_reservation_nano_usd == Money::ZERO
        || d.maximum_reservation_nano_usd > d.aggregate_reservation_nano_usd
        || d.retained_spent_floor_nano_usd.get() < 0
        || d.retained_hold_floor_nano_usd.get() < 0
    {
        return Err(invalid("Sandbox enrollment bounds"));
    }
    for x in [
        &d.source_inventory_sha256,
        &d.numerical_release_sha256,
        &d.installed_config_sha256,
        &d.client_reference_sha256,
        &d.ingress_binding_sha256,
        &d.allocation_record_sha256,
        &d.target.deployment_sha256,
    ] {
        validate_digest(x)?;
    }
    validate_id(&d.generation)?;
    validate_id(&d.budget_id)?;
    validate_id(&d.account_workspace_id)?;
    for id in [&d.handoff_id, &d.activation_id] {
        if let Some(x) = id {
            validate_id(x)?;
        }
    }
    Ok(())
}
pub fn recheck(
    r: &impl StateReader,
    c: &Envelope,
    target: &remote::Target,
) -> Result<EnrollmentData, LabError> {
    let (e, d) = enrollment(r, target)?;
    require_precondition(c, &e.key)?;
    let (be, b) = ex::budget(r, &d.document.budget_id)?;
    require_precondition(c, &be.key)?;
    if b.authority.released() != d.document.released_authority_nano_usd
        || b.totals.spent_nano_usd < d.document.retained_spent_floor_nano_usd
        || b.totals.reserved_nano_usd < d.document.retained_hold_floor_nano_usd
    {
        return Err(conflict(
            "Sandbox released authority or retained obligations changed",
        ));
    }
    lab_accounting::indexed_budget_totals(&b.authority, &b.totals)
        .map_err(|_| conflict("Sandbox budget totals invalid"))?;
    if let Some((_, h)) = crate::handoff::current(r)? {
        if !is_production_source(&d.producer_profile) {
            return Err(conflict(
                "Sandbox fixture cannot qualify inherited production",
            ));
        }
        if d.document.handoff_id.as_deref() != Some(h.handoff_id.as_str())
            || d.document.budget_id != h.document.budget_id
        {
            return Err(conflict("Sandbox opening changed"));
        }
        let (a, active) = crate::activation::require_active(r)?
            .ok_or_else(|| conflict("Sandbox source activation absent"))?;
        require_precondition(c, &a.key)?;
        if d.document.activation_id.as_deref() != Some(active.activation_id.as_str()) {
            return Err(conflict("Sandbox source activation changed"));
        }
    } else if d.document.handoff_id.is_some() || d.document.activation_id.is_some() {
        return Err(conflict("Sandbox enrollment belongs to another opening"));
    }
    Ok(d)
}
pub fn selected(c: &Envelope, r: &impl StateReader) -> Result<Option<EnrollmentData>, LabError> {
    let targets = match c.command_type.as_str() {
        "execution.scope_admit" => {
            let Some(recipe) = c
                .payload
                .get("sandbox_enrollment_sha256")
                .and_then(Value::as_str)
            else {
                return Ok(None);
            };
            validate_digest(recipe)?;
            let e = required(r, &key("sandbox_enrollment", recipe))?;
            let d: EnrollmentData = parse_stored(&e.data)?;
            return Ok(Some(recheck(r, c, &d.document.target)?));
        }
        "execution.submit" => {
            // Selection is not validation of a legacy command's payload. A
            // financial-window query may intentionally have no job fields.
            // Only an actually selected existing scope can opt into Sandbox.
            let Some(scope_id) = c.payload.get("scope_id").and_then(Value::as_str) else {
                return Ok(None);
            };
            let Some(spec) = c
                .payload
                .get("specification_sha256")
                .and_then(Value::as_str)
            else {
                return Ok(None);
            };
            if validate_id(scope_id).is_err()
                || read(r, &key("execution_scope", scope_id))?.is_none()
            {
                return Ok(None);
            }
            let (_, s) = ex::scope(r, scope_id)?;
            s.document
                .entries
                .into_iter()
                .find(|e| e.specification_sha256 == spec)
                .and_then(|e| e.remote_tiny_transport)
                .into_iter()
                .collect::<Vec<_>>()
        }
        "attempt.claim"
        | "attempt.consume_start"
        | "remote_tiny.prepare_worker"
        | "remote_tiny.compute_start"
        | "remote_sandbox.bootstrap_consume" => {
            let attempt = if c.command_type == "remote_tiny.prepare_worker" {
                c.payload["identity"]["attempt_id"].as_str()
            } else {
                c.payload.get("attempt_id").and_then(Value::as_str)
            };
            let Some(attempt) = attempt else {
                return Ok(None);
            };
            if validate_id(attempt).is_err() || read(r, &key("attempt", attempt))?.is_none() {
                return Ok(None);
            }
            let (_, a) = ex::attempt(r, attempt)?;
            let (_, e) = ex::execution(r, &a.execution_id)?;
            if e.admin_registry.is_some() {
                crate::admin_registry::validate_execution(&e)?;
                return Ok(None);
            }
            let (_, s) = ex::scope(r, &e.scope_id)?;
            s.document
                .entries
                .into_iter()
                .find(|x| x.specification_sha256 == e.specification_sha256)
                .and_then(|x| x.remote_tiny_transport)
                .into_iter()
                .collect()
        }
        _ => return Ok(None),
    };
    match targets.first() {
        Some(t) if t.schema_version == 2 => Ok(Some(recheck(r, c, &t.target)?)),
        _ => Ok(None),
    }
}
pub fn check_scope(
    c: &Envelope,
    r: &impl StateReader,
    document: &ex::ScopeDocument,
) -> Result<Option<EnrollmentData>, LabError> {
    let entries = &document.entries;
    let mut selected = None;
    for e in entries {
        if let Some(t) = &e.remote_tiny_transport {
            if t.schema_version == 2 {
                remote::validate_sandbox_instrument(t)?;
                let d = recheck(r, c, &t.target)?;
                if d.document.budget_id != document.budget_id {
                    return Err(conflict("Sandbox scope cannot borrow a different budget"));
                }
                if e.maximum_reservation_nano_usd != d.document.maximum_reservation_nano_usd
                    || t.reservation_nano_usd != d.document.maximum_reservation_nano_usd
                {
                    return Err(conflict(
                        "Sandbox scope must reserve the exact qualified lifecycle maximum",
                    ));
                }
                if let Some(old) = &selected {
                    if old != &d {
                        return Err(invalid("Sandbox scope mixes enrollments"));
                    }
                } else {
                    selected = Some(d);
                }
            }
        }
    }
    if selected.is_some()
        && entries.iter().any(|e| {
            e.remote_tiny_transport
                .as_ref()
                .is_none_or(|t| t.schema_version != 2)
        })
    {
        return Err(invalid(
            "reserved Sandbox scope cannot admit unrelated work",
        ));
    }
    Ok(selected)
}
pub fn charge_new_execution(
    c: &Envelope,
    r: &impl StateReader,
    proposed: &[Entity],
) -> Result<Vec<Entity>, LabError> {
    if c.command_type != "execution.submit" {
        return Ok(Vec::new());
    }
    let Some(e) = proposed.iter().find(|e| e.kind == "execution") else {
        // Semantic resubmission may reuse an existing execution and create no
        // execution row. Its ordinary/current scope admission already ran;
        // no new effect, reservation or finite-allocation charge is created.
        return Ok(Vec::new());
    };
    let x: ex::ExecutionData = parse_stored(&e.data)?;
    // Administrative publication owns its distinct scope and paid allocation.
    // It cannot be charged as Sandbox or require a scientific scope row.
    if x.admin_registry.is_some() {
        crate::admin_registry::validate_execution(&x)?;
        return Ok(Vec::new());
    }
    let (_, scope) = ex::scope(r, &x.scope_id)?;
    let Some(t) = scope
        .document
        .entries
        .iter()
        .find(|s| s.specification_sha256 == x.specification_sha256)
        .and_then(|s| s.remote_tiny_transport.as_ref())
        .filter(|t| t.schema_version == 2)
    else {
        return Ok(Vec::new());
    };
    let d = recheck(r, c, &t.target)?;
    if x.budget_id != d.document.budget_id || scope.document.budget_id != d.document.budget_id {
        return Err(conflict(
            "Sandbox execution must reserve its enrolled budget",
        ));
    }
    if x.reservation_nano_usd != d.document.maximum_reservation_nano_usd {
        return Err(conflict("Sandbox execution is not fully reserved"));
    }
    let k = key("sandbox_usage", &d.enrollment_id);
    require_precondition(c, &k)?;
    let old = read(r, &k)?;
    let amount = if let Some(e) = &old {
        let u: UsageData = parse_stored(&e.data)?;
        if u.recipe_sha256 != d.enrollment_id {
            return Err(corrupt("Sandbox allocation owner differs"));
        }
        u.allocated_nano_usd.get()
    } else {
        0
    };
    let next = amount
        .checked_add(x.reservation_nano_usd.get() as i128)
        .ok_or_else(|| invalid("Sandbox allocation overflow"))?;
    if next > d.document.aggregate_reservation_nano_usd.get() as i128 {
        return Err(conflict("Sandbox finite aggregate allocation exhausted"));
    }
    let value = to_value(UsageData {
        recipe_sha256: d.enrollment_id,
        allocated_nano_usd: lab_accounting::Total::try_from(next.to_string())
            .map_err(|_| invalid("Sandbox aggregate amount"))?,
    })?;
    Ok(vec![if let Some(e) = old {
        changed(e, value)?
    } else {
        Entity {
            key: k,
            kind: "sandbox_usage".into(),
            version: 1,
            data: value,
        }
    }])
}
pub fn phase(
    r: &impl StateReader,
    attempt: &str,
    name: &str,
) -> Result<Option<(Entity, PhaseObservation)>, LabError> {
    let k = phase_key(attempt, name)?;
    let Some(e) = read(r, &k)? else {
        return Ok(None);
    };
    let d: PhaseObservation = parse_stored(&e.data)?;
    if e.version != 1 || d.attempt_id != attempt || d.phase != name {
        return Err(corrupt("Sandbox phase ownership differs"));
    }
    Ok(Some((e, d)))
}
pub fn phase_key(attempt: &str, name: &str) -> Result<String, LabError> {
    validate_id(attempt)?;
    validate_id(name)?;
    Ok(key(
        "sandbox_phase",
        &format!(
            "{:x}",
            Sha256::digest(canonical_record_bytes(
                &json!({"attempt_id":attempt,"phase":name})
            )?)
        ),
    ))
}
pub fn ready_identity(
    r: &impl StateReader,
    attempt: &str,
) -> Result<Option<crate::worker_gate::SandboxIdentityV1>, LabError> {
    let Some(i) = created_task_identity(r, attempt)? else {
        return Ok(None);
    };
    let Some((_, boot)) = phase(r, attempt, "bootstrap")? else {
        return Ok(None);
    };
    if boot.state != "bootstrapped"
        || !boot.on_time
        || boot.sandbox_id.as_deref() != Some(i.sandbox_id.as_str())
    {
        return Ok(None);
    }
    Ok(Some(i))
}
pub fn created_task_identity(
    r: &impl StateReader,
    attempt: &str,
) -> Result<Option<crate::worker_gate::SandboxIdentityV1>, LabError> {
    let Some((_, create)) = phase(r, attempt, "create")? else {
        return Ok(None);
    };
    let Some((_, task)) = phase(r, attempt, "task")? else {
        return Ok(None);
    };
    if create.state != "created"
        || task.state != "task_observed"
        || !create.on_time
        || !task.on_time
        || create.sandbox_id != task.sandbox_id
    {
        return Ok(None);
    }
    let i = crate::worker_gate::SandboxIdentityV1 {
        sandbox_id: create
            .sandbox_id
            .ok_or_else(|| corrupt("Sandbox create ID missing"))?,
        task_id: task
            .task_id
            .ok_or_else(|| corrupt("Sandbox task ID missing"))?,
    };
    crate::worker_gate::validate_sandbox_identity(&i)?;
    Ok(Some(i))
}
pub fn decide(
    c: &Envelope,
    r: &impl StateReader,
    evidence: Option<&Evidence>,
) -> Result<Transition, LabError> {
    if let Some(Evidence::OlmoReplacementBootstrap { intent, source }) = evidence {
        if c.command_type != "remote_sandbox.bootstrap_consume" || c.expected_head.is_none() {
            return Err(invalid("replacement stdin requires the exact bootstrap command and head"));
        }
        let task: crate::olmo::NativeTask = parse_stored(&required(r, &key("olmo_native_task", &intent.attempt_id))?.data)?;
        let start: crate::olmo::RoleSourceUse = parse_stored(&required(r, &key("olmo_role_source", &task.stage.consumption_command_id))?.data)?;
        if !task.stage.role.numerical() || task.stage.role != source.role || task.stage.activation_id != source.activation_sha256
            || start.role != source.role || start.activation_sha256 != source.activation_sha256
            || start.sender_release_sha256 != source.sender_release_sha256 || start.claim_request_sha256 != source.claim_request_sha256
            || start.original == source.original || !(1..=65536).contains(&source.original.bytes) {
            return Err(invalid("replacement stdin differs from the original role or source"));
        }
        absent(r, &key("olmo_stdin_source", &c.command_id))?;
        let mut transition = decide(c, r, Some(&Evidence::OlmoBootstrap { intent: intent.clone() }))?;
        transition.writes.extend(crate::existing_host::private_marks(r, &[&source.original])?);
        transition.writes.push(created("olmo_stdin_source", &c.command_id, to_value(source)?));
        return Ok(transition);
    }
    capture(c, r)?;
    match (c.command_type.as_str(), evidence) {
        ("remote_sandbox.enroll", Some(Evidence::Enroll { enrollment: d })) => {
            validate_document(&d.document)?;
            if d.enrollment_id != text(c, "recipe_sha256")?
                || d.enrollment_id != d.document.target.deployment_sha256
                || d.assurance != ASSURANCE
                || d.legacy_finality_established
                || !matches!(
                    d.producer_profile.as_str(),
                    SOURCE_PROFILE | SYSTEMD_SOURCE_PROFILE | FIXTURE_SOURCE_PROFILE
                )
            {
                return Err(invalid("Sandbox enrollment identity"));
            }
            if let Some((opening, h)) = crate::handoff::current(r)? {
                require_precondition(c, &opening.key)?;
                let (a, active) = crate::activation::require_active(r)?
                    .ok_or_else(|| conflict("Sandbox source activation absent"))?;
                require_precondition(c, &a.key)?;
                let (_, _, exposure) = crate::exposure::current(r)?
                    .ok_or_else(|| conflict("Sandbox original exposure inventory required"))?;
                if !is_production_source(&d.producer_profile)
                    || d.document.handoff_id.as_deref() != Some(h.handoff_id.as_str())
                    || d.document.activation_id.as_deref() != Some(active.activation_id.as_str())
                    || d.document.budget_id != h.document.budget_id
                    || crate::exposure::digest(&exposure.source)?
                        != d.document.source_inventory_sha256
                {
                    return Err(conflict(
                        "Sandbox complete original source/activation binding differs",
                    ));
                }
            } else if d.document.handoff_id.is_some() || d.document.activation_id.is_some() {
                return Err(invalid("Sandbox unexpected inherited authority"));
            }
            let k = key("sandbox_enrollment", &d.enrollment_id);
            require_precondition(c, &k)?;
            absent(r, &k)?;
            let (be, b) = ex::budget(r, &d.document.budget_id)?;
            require_precondition(c, &be.key)?;
            if b.authority.released() != d.document.released_authority_nano_usd
                || b.totals.spent_nano_usd != d.document.retained_spent_floor_nano_usd
                || b.totals.reserved_nano_usd != d.document.retained_hold_floor_nano_usd
            {
                return Err(conflict("Sandbox enrollment budget snapshot changed"));
            }
            lab_accounting::indexed_budget_totals(&b.authority, &b.totals)
                .map_err(|_| conflict("Sandbox budget invalid"))?
                .check_reservation(d.document.maximum_reservation_nano_usd)
                .map_err(|_| conflict("Sandbox new reservation exceeds released funds"))?;
            let mut writes = vec![created(
                "sandbox_enrollment",
                &d.enrollment_id,
                to_value(d)?,
            )];
            writes.extend(private(r, &[&d.identity_original, &d.source_original])?);
            Ok(Transition {
                writes,
                outcome: json!({"enrollment_id":d.enrollment_id,"assurance":ASSURANCE,"legacy_finality_established":false,"dispatch_authorized":false}),
            })
        }
        (OLMO_STDIN_OBSERVE,Some(Evidence::OlmoStdin{observation:o}))=>{
            let attempt=text(c,"attempt_id")?;
            let intent=key("sandbox_bootstrap_intent",attempt);let row=key("olmo_stdin_observation",attempt);
            for k in [&intent,&row]{require_precondition(c,k)?;} absent(r,&row)?;
            let owned:PhaseIntent=parse_stored(&required(r,&intent)?.data)?;
            if o.attempt_id!=attempt || o.consumption_sequence==0 || owned.consumption_command_id!=format!("olmo-stdin-{attempt}") ||
                o.journal.sha256!=text(c,"journal_sha256")? || o.response_bound && o.response_frame.is_none() {return Err(conflict("OLMo stdin journal differs"));}
            let mut refs=vec![&o.request,&o.journal]; if let Some(ack)=&o.response_frame{refs.push(ack);}
            let mut writes=private(r,&refs)?;
            writes.push(created("olmo_stdin_observation",attempt,to_value(o)?));
            Ok(Transition{writes,outcome:json!({"attempt_id":attempt,"stdin_acknowledged":o.response_bound,"resend_permitted":false,"external_outcome":"unresolved"})})
        }
        (OLMO_TASK,Some(Evidence::OlmoTask{task:t}))=>{
            let st=&t.stage;
            let attempt=&st.attempt_id;
            let id=crate::olmo::stage_id(&st.campaign_sha256,st.role);
            let use_key=key("olmo_stage_use",&id);let create=key("native_checkpoint_create_observation",attempt);
            let row=key("olmo_native_task",attempt);
            for k in [&use_key,&create,&row] {require_precondition(c,k)?;}
            absent(r,&row)?;
            let native:NativeCreateObservation=parse_stored(&required(r,&create)?.data)?;
            let (_,a)=ex::attempt(r,attempt)?;
            if !matches!(st.role,crate::olmo::Role::Writer|crate::olmo::Role::ReadUpdate2|crate::olmo::Role::ReadUpdate3) ||
                crate::olmo::stage_use(r,&st.campaign_sha256,st.role)?.as_ref()!=Some(st) || a.status!=ex::AttemptStatus::StartConsumed ||
                a.consumption_command_id.as_ref()!=Some(&st.consumption_command_id) || !native.response_bound ||
                t.consumption_sequence!=native.consumption_sequence || text(c,"attempt_id")?!=attempt ||
                text(c,"journal_sha256")?!=t.journal.sha256 {return Err(conflict("OLMo numerical task origin differs"));}
            validate_digest(&t.create_reply_sha256)?;validate_digest(&t.task_reply_sha256)?;
            crate::worker_gate::validate_sandbox_identity(&crate::worker_gate::SandboxIdentityV1{sandbox_id:t.sandbox_id.clone(),task_id:t.task_id.clone()})?;
            let mut writes=private(r,&[&t.query,&t.response_frame,&t.journal])?;
            writes.push(created("olmo_native_task",attempt,to_value(t)?));
            Ok(Transition{writes,outcome:json!({"attempt_id":attempt,"task_observed":true,"bootstrap_consumed":false,"dispatch_authorized":false})})
        }
        #[cfg(feature="olmo-probe-rehearsal")]
        (OLMO_FIXTURE_SCOPE,Some(Evidence::OlmoGeneratedReportScope{grant:g,binding_id,source}))=>{
            let st=&g.task.stage;let a=text(c,"attempt_id")?;
            if st.activation_id!="local-olmo-report-fixture" || st.attempt_id!=a || !st.role.numerical() ||
                g.task.consumption_sequence!=0 || g.task.journal!=*source || source.sha256!=text(c,"original_sha256")? ||
                crate::activation::current(r)?.is_some() {return Err(conflict("Isolated CPU report fixture required"));}
            let mut writes=private(r,&[source,&g.packet])?;
            let payload=to_value(PhaseIntent{attempt_id:a.into(),phase:"bootstrap".into(),prepared:source.clone(),payload:g.packet.clone(),consumption_command_id:format!("generated-cpu-{a}")})?;
            for (kind,id,data) in [("olmo_native_task",a,to_value(&g.task)?),("olmo_publication_grant",a,to_value(g)?),
                ("olmo_publication_binding",binding_id.as_str(),json!({"attempt_id":a})),("sandbox_bootstrap_intent",a,payload),
                ("olmo_fixture_stage",st.role.label(),json!({"attempt_id":a,"execution_id":st.execution_id,"generated_cpu":true}))]{
                let k=key(kind,id);require_precondition(c,&k)?;absent(r,&k)?;writes.push(created(kind,id,data));
            }
            Ok(Transition{writes,outcome:json!({"original_sha256":source.sha256,"generated_cpu":true,"dispatch_authorized":false})})
        }
        (OLMO_SCOPE,Some(Evidence::OlmoGrant{grant:g,binding_id}))=>{
            let attempt=text(c,"attempt_id")?;
            let tk=key("olmo_native_task",attempt);
            let scope=key("olmo_publication_grant",attempt);
            let index=key("olmo_publication_binding",binding_id);
            for k in [&tk,&scope,&index]{require_precondition(c,k)?;}
            absent(r,&scope)?;absent(r,&index)?;
            let t:crate::olmo::NativeTask=parse_stored(&required(r,&tk)?.data)?;
            let st=&t.stage;ex::recheck_consumed_start(r,c,attempt,&st.worker_id)?;
            let (_,active)=crate::activation::current(r)?.ok_or_else(||conflict("OLMo scope requires current activation"))?;
            let policy=crate::operating_policy::current(r)?.ok_or_else(||conflict("OLMo scope requires operating authority"))?;
            let used=crate::operating_policy::consumed(r,attempt)?.ok_or_else(||conflict("OLMo scope lacks its original start policy"))?;
            let prefix=if st.role==crate::olmo::Role::Writer{"ladm_"}else{"lrdr_"};
            validate_digest(binding_id.strip_prefix(prefix).ok_or_else(||invalid("OLMo scope has wrong worker role"))?)?;
            object(&g.packet,768*1024)?;
            if !st.role.numerical() || g.task!=t || g.schema!="olmo-rust-publication-grant/1" ||
                used.policy_id!=policy.policy_id || used.policy_sha256!=format!("{:x}",<sha2::Sha256 as sha2::Digest>::digest(canonical_record_bytes(&to_value(&policy)?)?)) ||
                active.activation_id!=st.activation_id || st.attempt_id!=attempt || g.packet.sha256!=text(c,"packet_sha256")? {
                    return Err(conflict("The current OLMo activation, consumed task and publication scope differ"));
            }
            let mut writes=private(r,&[&g.packet])?;
            writes.push(created("olmo_publication_grant",attempt,to_value(g)?));
            writes.push(created("olmo_publication_binding",binding_id,json!({"attempt_id":attempt})));
            Ok(Transition{writes,outcome:json!({"attempt_id":attempt,"scope_issued":true,"dispatch_authorized":false})})
        }
        (OLMO_REPORT,Some(Evidence::OlmoReport{binding_id,request_sha256,report})) => {
            let attempt=text(c,"attempt_id")?;
            let tk=key("olmo_native_task",attempt);
            let scope=key("olmo_publication_grant",attempt);
            let row=key("olmo_publication_receipt",attempt);
            let intent=key("sandbox_bootstrap_intent",attempt);
            for k in [&tk,&scope,&row,&intent] {require_precondition(c,k)?;}
            let t:crate::olmo::NativeTask=parse_stored(&required(r,&tk)?.data)?;
            let g:crate::olmo::PublicationGrant=parse_stored(&required(r,&scope)?.data)?;
            let i:PhaseIntent=parse_stored(&required(r,&intent)?.data)?;
            let prefix=if t.stage.role==crate::olmo::Role::Writer {"ladm_"} else {"lrdr_"};
            validate_digest(request_sha256)?;
            validate_digest(binding_id.strip_prefix(prefix).ok_or_else(||invalid("OLMo report binding family differs"))?)?;
            object(report,1024*1024)?;
            if t.stage.attempt_id!=attempt || !t.stage.role.numerical() || g.task!=t || i.attempt_id!=attempt ||
                i.payload!=g.packet || i.phase!="bootstrap" || report.sha256!=text(c,"report_sha256")? {
                return Err(conflict("OLMo report lacks its originating task and stdin"));
            }
            let mut original=crate::olmo::PublicationReports{schema:"olmo-rust-publication-reports/1".into(),
                attempt_id:attempt.into(),sandbox_id:t.sandbox_id,task_id:t.task_id,binding_id:binding_id.clone(),
                request_sha256:request_sha256.clone(),reports:vec![]};
            let old=read(r,&row)?;
            if let Some(prior)=&old {
                let previous:crate::olmo::PublicationReports=parse_stored(&prior.data)?;
                original.reports=previous.reports.clone();
                if original!=previous {return Err(conflict("OLMo report origins conflict"));}
            }
            if original.reports.len()>=8 || original.reports.contains(report) {return Err(conflict("OLMo report already retained or conflict bound reached"));}
            original.reports.push(report.clone());
            let mut writes=private(r,&[report])?;
            writes.push(if let Some(prior)=old {changed(prior,to_value(&original)?)?}else{created("olmo_publication_receipt",attempt,to_value(&original)?)});
            if original.reports.len()>1 {
                let (row,mut execution)=ex::execution(r,&t.stage.execution_id)?;
                if !execution.hard_conflict {execution.hard_conflict=true;writes.push(changed(row,to_value(execution)?)?);}
            }
            Ok(Transition{writes,outcome:json!({"binding_id":binding_id,"report_sha256":report.sha256,
                "retained_reports":original.reports.len(),"needs_reconciliation":original.reports.len()>1,
                "accepted":false,"start_authorized":false,"provider_authenticated":false,
                "settlement_authorized":false,"reservation_released":false})})
        }
        (OLMO_READBACK,Some(Evidence::OlmoReadback{readback:b}))=>{
            let stage=&b.stage;
            let id=crate::olmo::stage_id(&stage.campaign_sha256,stage.role);
            let observation_key=key("native_checkpoint_create_observation",&stage.attempt_id);
            let use_key=key("olmo_stage_use",&id);
            let row=key("olmo_stage_readback",&id);
            for k in [&observation_key,&use_key,&row] {require_precondition(c,k)?;}
            absent(r,&row)?;
            let o:NativeCreateObservation=parse_stored(&required(r,&observation_key)?.data)?;
            let used=crate::olmo::stage_use(r,&stage.campaign_sha256,stage.role)?;
            if used.as_ref()!=Some(stage) || stage.attempt_id!=text(c,"attempt_id")? ||
                b.journal.sha256!=text(c,"journal_sha256")? || !o.response_bound ||
                o.consumption_sequence!=b.consumption_sequence || !b.sandbox_id.starts_with("sb-") ||
                !b.task_id.starts_with("ta-") || b.result.size_bytes==0 || b.witness.size_bytes==0 {
                return Err(conflict("OLMo readback lacks its own physical start"));
            }
            for other in crate::olmo::ROLES {
                if other==stage.role {continue;}
                if let Some(other)=read(r,&key("olmo_stage_readback",&crate::olmo::stage_id(&stage.campaign_sha256,other)))? {
                    let other:crate::olmo::Readback=parse_stored(&other.data)?;
                    if other.sandbox_id==b.sandbox_id || other.task_id==b.task_id ||
                        other.stage.attempt_id==stage.attempt_id || other.stage.execution_id==stage.execution_id {
                        return Err(conflict("OLMo roles reused a physical execution"));
                    }
                }
            }
            let mut writes=crate::olmo::collect(r,stage,&id)?;
            if stage.role.numerical() {
                crate::disclosure::require_disclosable(r,&b.result.sha256)?;
                let task:crate::olmo::NativeTask=parse_stored(&required(r,&key("olmo_native_task",&stage.attempt_id))?.data)?;
                let reports:crate::olmo::PublicationReports=parse_stored(&required(r,&key("olmo_publication_receipt",&stage.attempt_id))?.data)?;
                if task.stage!=*stage || task.sandbox_id!=b.sandbox_id || task.task_id!=b.task_id ||
                    reports.reports.len()!=1 || reports.task_id!=b.task_id || reports.sandbox_id!=b.sandbox_id {
                    return Err(conflict("OLMo numerical collection lacks its sole task-bound TLS report"));
                }
                let (_,e)=ex::execution(r,&stage.execution_id)?;
                writes.extend(crate::disclosure::derived_requirements(r,&b.result.sha256,b.result.size_bytes,&e.grant_bindings,&[e.request_sha256.clone(),e.instrument_sha256.clone()])?);
                writes.extend(private(r,&[&b.witness,&b.journal,&b.query,&b.response_frame])?);
            } else {
                writes.extend(private(r,&[&b.result,&b.witness,&b.journal,&b.query,&b.response_frame])?);
            }
            writes.push(created("olmo_stage_readback",&id,to_value(b)?));
            Ok(Transition{writes,outcome:json!({"attempt_id":stage.attempt_id,"role":stage.role,
                "result_sha256":b.result.sha256,"physical_readback":true,"capacity_released":true,
                "holds_released":false,"settled":false,"dispatch_authorized":false})})
        }
        (NATIVE_CREATE_OBSERVE, Some(Evidence::NativeCreateObservation { observation: o })) => {
            let custody_key = key("native_checkpoint_create_custody", &o.attempt_id);
            let row = key("native_checkpoint_create_observation", &o.attempt_id);
            require_precondition(c, &custody_key)?;
            require_precondition(c, &row)?;
            absent(r, &row)?;
            let custody: NativeCreateCustody = parse_stored(&required(r, &custody_key)?.data)?;
            if o.attempt_id != text(c, "attempt_id")?
                || o.journal.sha256 != text(c, "journal_sha256")?
                || o.request != custody.request || o.consumption_sequence != custody.consumption_sequence
                || o.journal.size_bytes == 0 || (o.response_bound && o.response_frame.is_none())
            {
                return Err(invalid("Native create observation differs from custody"));
            }
            object(&o.journal, 16 * 1024)?;
            let mut refs = vec![&o.journal];
            if let Some(response) = &o.response_frame {
                object(response, 3 * 1024 * 1024 + 5)?;
                refs.push(response);
            }
            let mut writes = vec![created("native_checkpoint_create_observation", &o.attempt_id, to_value(o)?)];
            writes.extend(private(r, &refs)?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":o.attempt_id,"response_bound":o.response_bound,
                    "external_outcome":"unresolved","dispatch_authorized":false}),
            })
        }
        (NATIVE_CREATE_CUSTODY, Some(Evidence::NativeCreateCustody { custody })) => {
            if custody.attempt_id != text(c, "attempt_id")?
                || custody.claim_command_id != text(c, "claim_command_id")?
                || custody.request.sha256 != text(c, "request_sha256")?
                || custody.consumption_sequence == 0 || custody.request.size_bytes == 0
            {
                return Err(invalid("Native create custody differs"));
            }
            let (attempt, a) = ex::attempt(r, &custody.attempt_id)?;
            let (execution, e) = ex::execution(r, &a.execution_id)?;
            let row = key("native_checkpoint_create_custody", &custody.attempt_id);
            for name in [&row, &attempt.key, &execution.key] {
                require_precondition(c, name)?;
            }
            absent(r, &row)?;
            if a.status != ex::AttemptStatus::StartConsumed
                || a.consumption_command_id.as_ref() != Some(&custody.consumption_command_id)
                || e.current_attempt_id != custody.attempt_id || e.hard_conflict
                || !(e.resource_class == ex::ResourceClass::Cpu || (e.resource_class == ex::ResourceClass::Gpu
                    && e.plan_sha256 == "970de8204654e52eb6d5873a200b0524b2778abf3ed8d3d8a6f6998c4f21f746"
                    && (matches!(e.request_sha256.as_str(),crate::olmo::PROBE|crate::olmo::PARENT) && e.specification_sha256 == e.request_sha256
                        || crate::activation::execution_binding(r,&e)?.is_some_and(|b|matches!(b.effect.effect,crate::activation::Effect::Olmo{role:crate::olmo::Role::Writer|crate::olmo::Role::ReadUpdate2|crate::olmo::Role::ReadUpdate3,..})))))
                || e.reservation_nano_usd == Money::ZERO
                || e.ledger.nominal_reservation() != e.reservation_nano_usd
            {
                return Err(conflict("Native create ownership or reservation changed"));
            }
            let olmo_role = if e.resource_class == ex::ResourceClass::Gpu && e.plan_sha256 == crate::olmo::PLAN {
                crate::activation::execution_binding(r, &e)?.and_then(|binding| match binding.effect.effect {
                    crate::activation::Effect::Olmo { role, .. } => Some(role),
                    _ => None,
                })
            } else { None };
            object(&custody.request, native_create_custody_limit(custody.receipt_profile, olmo_role, &e.request_sha256)?)?;
            let mut writes = vec![created("native_checkpoint_create_custody", &custody.attempt_id, to_value(custody)?)];
            writes.extend(private(r, &[&custody.request])?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":custody.attempt_id,"request_retained":true,
                    "external_outcome":"unresolved","dispatch_authorized":false}),
            })
        }
        (NATIVE_BOOTSTRAP_PREPARE, Some(Evidence::NativeBootstrap { preparation: p })) => {
            if p.attempt_id != text(c, "attempt_id")? || p.claim_command_id != text(c, "claim_command_id")?
                || p.prepared.sha256 != text(c, "prepared_sha256")?
                || p.payload.sha256 != text(c, "payload_sha256")?
            {
                return Err(invalid("Native bootstrap preparation differs"));
            }
            let (attempt, a) = ex::attempt(r, &p.attempt_id)?;
            let (execution, e) = ex::execution(r, &a.execution_id)?;
            let prep = key("native_checkpoint_bootstrap", &p.attempt_id);
            let effect = key("sandbox_bootstrap_intent", &p.attempt_id);
            for name in [&prep, &effect, &attempt.key, &execution.key,
                &phase_key(&p.attempt_id, "create")?, &phase_key(&p.attempt_id, "task")?]
            {
                require_precondition(c, name)?;
            }
            absent(r, &prep)?;
            absent(r, &effect)?;
            if a.status != ex::AttemptStatus::StartConsumed || e.current_attempt_id != p.attempt_id
                || e.hard_conflict || e.resource_class != ex::ResourceClass::Cpu
                || e.reservation_nano_usd == lab_accounting::Money::ZERO
                || e.ledger.nominal_reservation() != e.reservation_nano_usd
                || created_task_identity(r, &p.attempt_id)?.is_none()
            {
                return Err(conflict("Native bootstrap ownership or phases changed"));
            }
            object(&p.prepared, 4 * 1024)?;
            object(&p.payload, 2 * 1024)?;
            let mut writes = vec![created("native_checkpoint_bootstrap", &p.attempt_id, to_value(p)?)];
            writes.extend(private(r, &[&p.prepared, &p.payload])?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":p.attempt_id,"phase":"bootstrap",
                    "prepared":true,"consumed":false,"dispatch_authorized":false}),
            })
        }
        ("remote_sandbox.bootstrap_consume",Some(Evidence::OlmoBootstrap{intent:i}))=>{
            let attempt=text(c,"attempt_id")?;
            let task_key=key("olmo_native_task",attempt);
            let scope_key=key("olmo_publication_grant",attempt);
            let intent=key("sandbox_bootstrap_intent",attempt);
            for k in [&task_key,&scope_key,&intent]{require_precondition(c,k)?;}
            absent(r,&intent)?;
            let task:crate::olmo::NativeTask=parse_stored(&required(r,&task_key)?.data)?;
            let grant:crate::olmo::PublicationGrant=parse_stored(&required(r,&scope_key)?.data)?;
            let stage=&task.stage;
            ex::recheck_consumed_start(r,c,attempt,&stage.worker_id)?;
            let policy=crate::operating_policy::current(r)?.ok_or_else(||conflict("Current OLMo operating authority missing"))?;
            let used=crate::operating_policy::consumed(r,attempt)?.ok_or_else(||conflict("Original OLMo operating authority missing"))?;
            if task.stage.attempt_id!=attempt || grant.schema!="olmo-rust-publication-grant/1" || grant.task!=task || grant.packet!=i.payload ||
                used.policy_id!=policy.policy_id || used.policy_sha256!=format!("{:x}",<sha2::Sha256 as sha2::Digest>::digest(canonical_record_bytes(&to_value(&policy)?)?)) ||
                i.phase!="bootstrap" || i.attempt_id!=attempt || i.consumption_command_id!=c.command_id || c.command_id!=format!("olmo-stdin-{attempt}") ||
                i.prepared.sha256!=text(c,"prepared_sha256")? || i.payload.sha256!=text(c,"payload_sha256")? ||
                i.payload.size_bytes==0 || i.payload.size_bytes>768*1024 || i.prepared.size_bytes<=i.payload.size_bytes ||
                i.prepared.size_bytes>i.payload.size_bytes+256 {return Err(conflict("OLMo task, publication scope or original bootstrap differs"));}
            let mut writes=private(r,&[&i.prepared,&i.payload])?;
            writes.push(created("sandbox_bootstrap_intent",attempt,to_value(i)?));
            Ok(Transition{writes,outcome:json!({"attempt_id":attempt,"phase":"bootstrap","consumed":true,"resend_permitted":false})})
        }
        ("remote_sandbox.bootstrap_consume", Some(Evidence::Bootstrap { intent: i })) => {
            if i.phase != "bootstrap"
                || i.attempt_id != text(c, "attempt_id")?
                || i.prepared.sha256 != text(c, "prepared_sha256")?
                || i.payload.sha256 != text(c, "payload_sha256")?
                || i.consumption_command_id != c.command_id
            {
                return Err(invalid("Sandbox bootstrap intent"));
            }
            let (_, d) = crate::worker_gate::dispatch(r, &i.attempt_id)?;
            recheck(r, c, &d.transport.target)?;
            ex::recheck_consumed_start(r, c, &i.attempt_id, &d.worker_id)?;
            if created_task_identity(r, &i.attempt_id)?.is_none() {
                return Err(conflict("Sandbox qualified create/task pending"));
            }
            let k = key("sandbox_bootstrap_intent", &i.attempt_id);
            require_precondition(c, &k)?;
            absent(r, &k)?;
            object(&i.prepared, 1024 * 1024 + 1024)?;
            object(&i.payload, 1024 * 1024)?;
            let mut writes = vec![created(
                "sandbox_bootstrap_intent",
                &i.attempt_id,
                to_value(i)?,
            )];
            writes.extend(private(r, &[&i.prepared, &i.payload])?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":i.attempt_id,"phase":"bootstrap","consumed":true,"resend_permitted":false}),
            })
        }
        ("remote_sandbox.observe", Some(Evidence::Observe { observation: o })) => {
            if o.attempt_id != text(c, "attempt_id")?
                || o.observation_id != text(c, "observation_id")?
                || o.phase != text(c, "phase")?
                || !matches!(o.phase.as_str(), "create" | "task" | "bootstrap" | "status")
                || o.consumption_sequence == 0
            {
                return Err(invalid("Sandbox observation attribution"));
            }
            let (_, d) = crate::worker_gate::dispatch(r, &o.attempt_id)?;
            remote::validate_sandbox_instrument(&d.transport)?;
            let k = phase_key(&o.attempt_id, &o.phase)?;
            require_precondition(c, &k)?;
            let observation_key = key("sandbox_observation", &o.observation_id);
            require_precondition(c, &observation_key)?;
            absent(r, &observation_key)?;
            if let Some(id) = &o.sandbox_id {
                validate_id(id)?;
                if !id.starts_with("sb-") {
                    return Err(invalid("Sandbox provider ID"));
                }
            }
            if let Some(id) = &o.task_id {
                validate_id(id)?;
                if !id.starts_with("ta-") {
                    return Err(invalid("Sandbox provider task ID"));
                }
            }
            if o.phase == "create" && o.prepared != d.transport.prepared_request {
                return Err(invalid("Sandbox create request differs"));
            }
            if o.phase != "bootstrap" && o.consumption_command_id != d.consumption_command_id {
                return Err(invalid(
                    "Sandbox phase is not bound to the original create consumption",
                ));
            }
            if o.phase != "create" {
                let (_, create) = phase(r, &o.attempt_id, "create")?
                    .ok_or_else(|| conflict("Sandbox create observation pending"))?;
                if o.sandbox_id.is_some() && create.sandbox_id != o.sandbox_id {
                    return Err(invalid("Sandbox observation target differs"));
                }
            }
            if o.phase == "bootstrap" {
                let i: PhaseIntent = parse_stored(
                    &required(r, &key("sandbox_bootstrap_intent", &o.attempt_id))?.data,
                )?;
                if o.prepared != i.prepared || o.consumption_command_id != i.consumption_command_id
                {
                    return Err(invalid("Sandbox bootstrap response differs"));
                }
            }
            let mut writes = vec![created(
                "sandbox_observation",
                &o.observation_id,
                to_value(o)?,
            )];
            let accepted = match o.phase.as_str() {
                "create" => o.sandbox_id.is_some() && o.raw_response.is_some(),
                "task" => o.state == "task_observed" && o.task_id.is_some(),
                "bootstrap" => o.state == "bootstrapped",
                "status" => o.state == "terminal",
                _ => false,
            };
            if accepted {
                if let Some(existing) = read(r, &k)? {
                    let old: PhaseObservation = parse_stored(&existing.data)?;
                    if old.sandbox_id != o.sandbox_id
                        || old.task_id != o.task_id
                        || old.phase != o.phase
                    {
                        return Err(conflict("Sandbox accepted phase identity changed"));
                    }
                } else {
                    writes.push(Entity {
                        key: k,
                        kind: "sandbox_phase".into(),
                        version: 1,
                        data: to_value(o)?,
                    });
                }
            }
            let mut refs = vec![&o.source_original];
            if let Some(raw) = &o.raw_response {
                refs.push(raw);
            }
            writes.extend(private(r, &refs)?);
            Ok(Transition {
                writes,
                outcome: json!({"attempt_id":o.attempt_id,"phase":o.phase,"state":o.state,"sandbox_id":o.sandbox_id,"task_id":o.task_id,"settled":false,"reservation_released":false}),
            })
        }
        _ => Err(invalid("sealed Sandbox source evidence required")),
    }
}
